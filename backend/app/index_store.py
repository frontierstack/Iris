"""The search index on disk: one compressed file per source, so a restart does not pack the pool again.

`cache/index/<hash of the source id>.seg` holds one `segment.Segment`. A saved segment is a claim about
events that are no longer in memory when it is written, so nothing about it is taken on trust:

* the file carries an HMAC under this install's key. A damaged or edited index does not fail loudly, it
  changes which events a query finds.
* it names the code that packed it (`_code_digest`), so no other build's idea of the format is read.
* it carries a checksum per ROW over everything the segment says about that event. `search._segment`
  computes the same over the live events and packs again whatever differs - a re-parsed file, a changed
  id, a message a detection pass has rewritten since.

Raw arrays and JSON, never a pickle: nothing here can run code when it is read. Any doubt is a miss and
the source is packed again. `IRIS_INDEX_CACHE=0` turns it off, clear-all wipes `cache/`, and deleting
the files is always safe.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from collections import deque
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

import numpy as np

from . import blockcodec, config, sealed
from .segment import Column, Segment, Text

INDEX_FORMAT = 2
_MAGIC = b"IRISSEG2"
_TAG = 32
_BLOCK = 4 << 20            # bytes compressed as one block
_WAITING = 16               # blocks in flight at once, which bounds the memory a save or load adds
_INLINE = 256 << 10


def enabled() -> bool:
    return os.environ.get("IRIS_INDEX_CACHE", "1").strip().lower() not in ("0", "false", "no", "off")


def _dir() -> Path:
    return config.CACHE_DIR / "index"


def _path(sid: str) -> Path:
    return _dir() / f"{hashlib.blake2b(sid.encode('utf-8', 'surrogatepass'), digest_size=16).hexdigest()}.seg"


def _log(msg: str) -> None:
    print(f"[iris] search index cache: {msg}")


_CODE: Optional[str] = None
_CODE_UNUSABLE: Optional[str] = None


def _code_digest() -> str:
    """The code that decides what a segment CONTAINS. Not the code that searches it: tuning a query must
    not cost anyone their index."""
    global _CODE, _CODE_UNUSABLE
    if _CODE is not None:
        return _CODE
    import inspect

    from . import query, segment

    try:
        text = inspect.getsource(segment) + inspect.getsource(query.fold)
    except (OSError, TypeError, AttributeError) as exc:
        # Never a constant: two different builds that cannot read their own source would both produce
        # it, and each would trust the other's files. Nothing on disk can match this one.
        if _CODE_UNUSABLE is None:
            _CODE_UNUSABLE = "unusable-" + os.urandom(8).hex()
            _log(f"cannot hash the packing code ({type(exc).__name__}: {exc}); nothing saved is used "
                 f"by this process")
        return _CODE_UNUSABLE
    _CODE = hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
    return _CODE


def signature(store: Any = None) -> str:
    """Says that the index of this pool may be read from and written to disk, and in which format."""
    return f"{INDEX_FORMAT}:{_code_digest()}"


# ------------------------------------------------------------------------- what a segment is made of
class _Out:
    """Collects a segment's arrays in a fixed order; each call returns what `_In` needs to read it back."""

    def __init__(self) -> None:
        self.items: list[tuple[bool, Any]] = []

    def array(self, a: Optional[np.ndarray], rising: bool = False) -> Optional[list]:
        """`rising`: ascending numbers, stored as their steps, which compress to almost nothing."""
        if a is None:
            return None
        self.items.append((rising, a))
        return [a.dtype.str, int(a.size), rising]

    def column(self, c: Column) -> list:
        return [c.d, self.array(np.frombuffer(c.blob, dtype=np.uint8)), self.array(c.codes), c.cells, c.rare,
                c.coded, c.in_text, c.distinct]

    def text(self, t: Optional[Text]) -> Optional[list]:
        return None if t is None else [[self.array(b) for b in t.bufs], [self.array(o, True) for o in t.offs],
                                       self.array(t.rows, True)]


def _describe(seg: Segment) -> tuple[dict, list[tuple[bool, Any]]]:
    o = _Out()
    meta = {"format": INDEX_FORMAT, "code": _code_digest(), "sid": seg.sid, "n": seg.n,
            "keys": seg.keys, "schemas": seg.schemas, "idPrefix": seg.id_prefix, "entK": seg.ent_k,
            "ascii": seg.ascii, "short": seg.short,
            "raw": o.text(seg.raw), "extra": o.text(seg.extra), "ids": o.array(seg.id_num, True),
            "schemaOf": o.array(seg.schema_of), "cols": [o.column(c) for c in seg.cols],
            "attrs": {name: o.column(c) for name, c in seg.attrs.items()}, "hasMsg": o.array(seg.has_msg),
            "ents": o.column(seg.ents), "entOff": o.array(seg.ent_off, True), "sums": o.array(seg.sums)}
    return meta, o.items


def _pool() -> ThreadPoolExecutor:
    return ThreadPoolExecutor(max_workers=max(1, min(4, (os.cpu_count() or 2) - 1)), thread_name_prefix="iris-index")


def _start(pool: ThreadPoolExecutor, size: int, work: Callable, *args: Any) -> Future:
    """A small block is done here and now: handing it to a thread takes longer than the block does, and a
    workspace of many small files is nothing but small blocks."""
    if size >= _INLINE:
        return pool.submit(work, *args)
    done: Future = Future()
    done.set_result(work(*args))
    return done


# --------------------------------------------------------------------------- save
def _write(seg: Segment, pool: ThreadPoolExecutor) -> int:
    path = _path(seg.sid)
    tmp = path.with_suffix(".tmp")
    meta, items = _describe(seg)
    head = blockcodec.compress(json.dumps(meta).encode("ascii"))
    mac = hmac.new(sealed.key(), digestmod=hashlib.sha256)
    try:
        with open(tmp, "wb") as fh:
            def put(body: bytes) -> None:
                for part in (len(body).to_bytes(8, "little"), body):
                    mac.update(part)
                    fh.write(part)

            fh.write(_MAGIC)
            fh.write(bytes(_TAG))                       # the tag lands here once the rest is known
            fh.write(hmac.new(sealed.key(), head, hashlib.sha256).digest())
            put(head)
            waiting: "deque[Future]" = deque()
            for rising, a in items:
                if rising and a.size:
                    a = np.diff(a, prepend=a.dtype.type(0))
                view = memoryview(np.ascontiguousarray(a)).cast("B") if a.size else memoryview(b"")
                for s in range(0, view.nbytes, _BLOCK):
                    part = view[s:s + _BLOCK]
                    waiting.append(_start(pool, part.nbytes, blockcodec.compress, part))
                    if len(waiting) >= _WAITING:
                        put(waiting.popleft().result())
            while waiting:
                put(waiting.popleft().result())
            fh.flush()
            fh.seek(len(_MAGIC))
            fh.write(mac.digest())
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return path.stat().st_size


def save_all(segs: Iterable[Segment]) -> int:
    """Write the segments that are not on disk yet and remove the files of every source that is not in
    `segs`. Returns how many were written. Never raises: a cache may not break a build."""
    segs = list(segs)
    fresh = [s for s in segs if s.sums is not None]
    t0 = time.perf_counter()
    done = size = 0
    try:
        _dir().mkdir(parents=True, exist_ok=True)
        if fresh:
            with _pool() as pool:
                for seg in fresh:
                    size += _write(seg, pool)
                    seg.sums = None                     # it is on disk now; the checksums live there
                    done += 1
            _log(f"saved {len(fresh)} source(s), {size / 1e6:.0f} MB, in {time.perf_counter() - t0:.1f}s")
    except Exception as exc:                            # noqa: BLE001
        _log(f"save failed ({type(exc).__name__}: {exc}); the index stays in memory only")
        for seg in fresh:
            seg.sums = None
    prune({s.sid for s in segs})
    return done


def prune(keep: Iterable[str] = ()) -> None:
    """Remove every saved segment but those of the sources in `keep`, and the single-file index that
    versions before this one wrote (gigabytes on a large workspace, and nothing reads it now)."""
    names = {_path(sid).name for sid in keep}
    for path in [*_dir().glob("*"), config.CACHE_DIR / "search-index.iris", config.CACHE_DIR / "search-index.tmp"]:
        if path.name not in names:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass                                    # held open on Windows: the next save tries again


def clear() -> None:
    prune()


# --------------------------------------------------------------------------- load
class _In:
    """`_Out` backwards. Blocks are read in order and decompressed on the pool, straight into place."""

    def __init__(self, take: Callable[[], bytes], pool: ThreadPoolExecutor) -> None:
        self.take = take
        self.pool = pool
        self.jobs: "deque[Future]" = deque()

    def array(self, spec: Optional[list]) -> Optional[np.ndarray]:
        if spec is None:
            return None
        dtype, count, rising = np.dtype(spec[0]), int(spec[1]), bool(spec[2])
        out = np.empty(count, dtype=dtype)
        if not count:
            return out
        view = memoryview(out).cast("B")

        def fill(block: bytes, s: int, size: int) -> None:
            view[s:s + size] = blockcodec.decompress(block, size)

        for s in range(0, view.nbytes, _BLOCK):
            size = min(_BLOCK, view.nbytes - s)
            self.jobs.append(_start(self.pool, size, fill, self.take(), s, size))
            if len(self.jobs) >= _WAITING:
                self.jobs.popleft().result()
        if rising:
            self.settle()
            np.cumsum(out, out=out, dtype=dtype)
        return out

    def settle(self) -> None:
        while self.jobs:
            self.jobs.popleft().result()

    def column(self, spec: list) -> Column:
        d, blob, codes, cells, rare, coded, in_text, distinct = spec
        text = self.array(blob)
        self.settle()
        return Column(d, text.tobytes(), self.array(codes), cells, rare, coded, in_text, distinct)

    def text(self, spec: Optional[list]) -> Optional[Text]:
        if spec is None:
            return None
        bufs = [self.array(b) for b in spec[0]]
        offs = [self.array(o) for o in spec[1]]
        rows = self.array(spec[2])
        self.settle()
        return Text(bufs, offs, rows)


def saved(sid: str) -> bool:
    return enabled() and _path(sid).is_file()


def load(sid: str, n: int) -> Optional[Segment]:
    """The saved segment of a source with `n` events, its row checksums on `sums`, or None. Never raises.

    The caller still has to compare those checksums with the events it has.
    """
    path = _path(sid)
    if not saved(sid):
        return None
    try:
        with open(path, "rb") as fh, _pool() as pool:
            if fh.read(len(_MAGIC)) != _MAGIC:
                return None
            tag, head_tag = fh.read(_TAG), fh.read(_TAG)
            mac = hmac.new(sealed.key(), digestmod=hashlib.sha256)
            left = path.stat().st_size

            def take() -> bytes:
                size = int.from_bytes(fh.read(8), "little")
                if not 0 < size <= left:
                    raise ValueError("a block runs past the end of the file")
                body = fh.read(size)
                if len(body) != size:
                    raise ValueError("the file is cut short")
                mac.update(size.to_bytes(8, "little"))
                mac.update(body)
                return body

            head = take()
            # its own tag, checked before anything it says is acted on
            if not hmac.compare_digest(head_tag, hmac.new(sealed.key(), head, hashlib.sha256).digest()):
                _log("a saved source was not written by this install; packing it again")
                return None
            meta = json.loads(blockcodec.decompress(head))
            if (meta["format"], meta["code"], meta["sid"], meta["n"]) != (INDEX_FORMAT, _code_digest(), sid, n):
                return None
            src = _In(take, pool)
            seg = Segment(sid, n)
            seg.keys, seg.schemas = meta["keys"], [tuple(ks) for ks in meta["schemas"]]
            seg.id_prefix, seg.ent_k = meta["idPrefix"], meta["entK"]
            seg.ascii, seg.short = meta["ascii"], meta["short"]
            seg.raw, seg.extra = src.text(meta["raw"]), src.text(meta["extra"])
            seg.id_num, seg.schema_of = src.array(meta["ids"]), src.array(meta["schemaOf"])
            seg.cols = [src.column(c) for c in meta["cols"]]
            seg.attrs = {name: src.column(c) for name, c in meta["attrs"].items()}
            seg.has_msg, seg.ents = src.array(meta["hasMsg"]), src.column(meta["ents"])
            seg.ent_off, seg.sums = src.array(meta["entOff"]), src.array(meta["sums"])
            src.settle()
            if fh.read(1) or not hmac.compare_digest(tag, mac.digest()):
                _log("a saved source is damaged; packing it again")
                return None
        return seg
    except Exception as exc:                            # noqa: BLE001 — unreadable = a miss
        _log(f"unreadable ({type(exc).__name__}: {exc}); packing the source again")
        return None
