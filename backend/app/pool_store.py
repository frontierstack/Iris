"""Persist the PARSED POOL so a restart does not re-read and re-interpret every log.

The analyst's question was "why does it have to reparse every single time", and the honest answer was
that nothing about the pool was persisted — only the entity graph was. Every start re-read the staged
library (1.76 GB across 680 files on their machine), ran phase 1 over all of it, and then — because a
re-parsed source comes back `raw` — `autoEnrich` re-queued all 680 for phase 2. Hours of work whose
inputs had not changed, after every restart and every crash-restart. It also blocked the graph:
derived builds are paused while that queue runs, so the Graph screen said "waiting for source
enrichment" for as long as it took.

The unit is the staged file's MEMBER SOURCE, and the layout is a manifest plus one file per member:

    cache/pool/<hash(name)>.manifest      {format, sig, sids, unparsed}
    cache/pool/<hash(name)>.<sid>.pkl     the events + {format, sig, source, errors, chunks}

Both are a run of FRAMES, each pickled, compressed (`blockcodec`) and tagged on its own, so a file is
read once: a frame is checked, then unpacked, and nothing is unpickled before its bytes are proven ours.
The header is the LAST frame, because a big log's events are written while the rest of it is still being
parsed (`Spool`): the blocks the parse workers return are the frames, as they are. What is only known at
the end - the ids, and what the detection pass changed - is in the frame before it.

Two reasons for that shape, both about not paying for the cache twice:
* a member is saved with the event list the caller ALREADY HAS (the enrichment result, the parse
  result), so nothing ever scans the pool to collect a source's events — that scan is O(pool) per
  file, which on this workspace is the very cost being removed;
* a staged archive with many members rewrites one small file per member instead of a large one per
  member. A hit needs the manifest AND every member it names: a partially cached archive parses.

The manifest also carries `unparsed` — the sources that have no events to store and never will, i.e.
the ERROR source reporting what could not be expanded. They belong there because they can never be
written as members (`save_member` refuses an ERROR source), and a manifest naming a source that
can never be written is a manifest that can never be satisfied: one refused member made the whole
container re-parse on every restart, forever. See `save_manifest`.

What makes it safe rather than merely fast:

* **The key is the file's own identity plus the pipeline's** — name, size, mtime_ns and
  `POOL_FORMAT`. Bump `POOL_FORMAT` whenever `Event`'s slots, the parsers, normalization or detection
  stamping change what a file produces. A stale entry is not a slow answer, it is fabricated
  evidence: events that no parser in this build would produce.
* **Ids come back identical**, which is what makes this legal at all: library sids and event ids are
  derived from the staged file name (`Store.library_sid` / `_member_sid` / the `l<sid>` prefix), so
  the cached ids are the ones a re-parse would have produced, and case sets, notes and indicators
  that cite them still resolve.
* **Events are packed into plain tuples**, not pickled as objects (`eventpack`), and come back with
  every attribute exactly as it was.
* **A source comes back as what it was**: interpreted, or `raw` lines that say so. An entry of raw
  lines is written once they are in the pool and replaced by the interpreted one; one being written
  when that happens is thrown away. `queued`/`enriching` is never stored: whether a raw source is
  skipped or waiting is the analyst's decision, and is kept apart (`skipped.json`, below).
* **It is a cache.** A corrupt file, a foreign HMAC tag, a signature miss, a missing member or any
  exception is a MISS that falls back to parsing. `IRIS_POOL_CACHE=0` disables it, `clear-all` wipes
  the tree, and deleting `cache/` by hand is always safe.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import pickle
import struct
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable, Iterator, Optional

from . import blockcodec, config, eventpack, sealed
from .models import Event, Source

# Bump when what is stored, or how, changes. The file magic carries the layout too: a reader must never
# take one layout for another (a v1 entry read as v2 once put raw tuples into the pool).
POOL_FORMAT = 4
_MAGIC = b"IRISPOL4"
_FRAME = struct.Struct("<QQ32s")   # compressed bytes, pickled bytes, tag
_END = struct.Struct("<Q")         # the file's last bytes: where its header frame starts
FINISHED = ("enriched", "skipped")
KEPT = FINISHED + ("raw",)          # raw: phase 1 is all there is so far, and it comes back as just that


def enabled() -> bool:
    return os.environ.get("IRIS_POOL_CACHE", "1").strip().lower() not in ("0", "false", "no", "off")


def _dir() -> Path:
    return config.CACHE_DIR / "pool"


def _stem(name: str) -> str:
    # The staged name is `<8 hex>_<sanitized>`, but it comes from an uploaded file name and can be
    # long, so it is hashed rather than trusted as a path component.
    return hashlib.sha256(name.encode("utf-8")).hexdigest()[:32]


_PIPELINE: Optional[str] = None
_PIPELINE_UNUSABLE: Optional[str] = None
# Files whose CONTENT decides what a parsed event looks like. A digest of them is part of every cache
# key, so changing a parser, the normalizer or the Event shape invalidates the cache automatically —
# `POOL_FORMAT` is a manual bump and the failure mode of forgetting it is serving events that no code
# in this build would produce. Content, not mtime: rebuilding the image without touching the code
# must NOT throw away a 1.7 GB pool's cache.
# What actually decides the CONTENT of a parsed event, and nothing else. This list is deliberately
# narrow, because it is the difference between "a relevant change invalidates the cache" and "every
# deploy costs a full re-parse of the library".
#
# It used to be the whole of `models.py`, `detect.py` and `enrich.py`. Adding one field to
# `EventDetail` — an API RESPONSE model that no parser touches — therefore threw away a 9.5 GB cache
# and re-parsed 11 M events, which is exactly the cost this cache exists to avoid. So:
#   * `parsers/*.py` and `normalize.py` — yes: they produce the fields, the timestamps and the
#     severities, so a change there changes what a cached event would be.
#   * `models.Event` / `models.Detection` — by SOURCE OF THE CLASS, not the whole module: those two
#     shapes are what is stored.
#   * `detect.py` — deliberately NOT included. Detections are re-stamped by the `_run_detections()`
#     pass that follows every library load, so a rule or detector change corrects itself without
#     re-parsing anything.
#   * `enrich.py` — NOT included either: it orchestrates when phase 2 runs, not what a parse yields.
_PIPELINE_FILES = ("normalize.py",)
_PIPELINE_CLASSES = ("Event", "Detection")


def pipeline_digest() -> str:
    """A short digest of the code that decides what a parsed event contains. Once per process (~ms)."""
    global _PIPELINE
    if _PIPELINE is not None:
        return _PIPELINE
    h = hashlib.sha256()
    here = Path(__file__).resolve().parent
    try:
        for p in sorted((here / "parsers").glob("*.py")) + [here / f for f in _PIPELINE_FILES]:
            h.update(p.name.encode("utf-8"))
            h.update(p.read_bytes())
        import inspect

        from . import models as _models
        for name in _PIPELINE_CLASSES:
            h.update(name.encode("utf-8"))
            h.update(inspect.getsource(getattr(_models, name)).encode("utf-8"))
    except (OSError, TypeError, AttributeError) as exc:
        return _unusable_digest(exc)
    _PIPELINE = h.hexdigest()[:16]
    return _PIPELINE


def _unusable_digest(exc: BaseException) -> str:
    """The pipeline could not be hashed. Answer with something nothing on disk can ever match.

    It used to answer with the CONSTANT "unknown", under a comment claiming that made every entry
    miss. It did the opposite. The digest is one field of `signature()`, and a constant is a value
    two DIFFERENT builds both produce: an entry written by a build that could not read its own
    sources is a HIT for any other build that also cannot read them, because the rest of the key —
    `POOL_FORMAT`, the staged file's size and its mtime — describes the EVIDENCE, which does not
    change between builds. Nothing in the key is left saying what parsed it.

    That is not a freak coincidence, it is the steady state of the machine it happens on. Every
    reachable cause is install-wide and survives a restart: a bytecode-only or frozen deployment
    where `parsers/*.py` and `normalize.py` are not on disk and `inspect.getsource` raises
    `OSError: could not get source code`, or an install hardened until the app cannot read its own
    package. Such a machine fails the digest on every boot, so every boot writes and reads under
    the same constant — and an upgrade changes the parsers underneath it while the key says
    nothing happened. The result is this module's own definition of the unsafe outcome: fields,
    timestamps, severities and detections produced by a different version of the parsing code,
    restored silently as this build's parse.

    A per-process random token is what the old comment thought it was writing. Reads and writes
    inside ONE process agree, so a process that cannot hash itself still caches for its own
    lifetime; nothing another process wrote can match it, and nothing it writes can be matched
    later. It is kept apart from `_PIPELINE` so that a digest which becomes computable again is
    still preferred — the token degrades this run, it does not condemn the process.

    And it is said out loud, once. A cache that quietly stops working is only slow, which is the
    trade being made here on purpose — but "the library re-parses on every restart" with nothing
    in the log is a mystery with no thread to pull, and the fix (put the sources back, or the read
    permission) is named by the exception.
    """
    global _PIPELINE_UNUSABLE
    if _PIPELINE_UNUSABLE is None:
        _PIPELINE_UNUSABLE = "unusable-" + os.urandom(8).hex()
        _log(f"cannot hash the parsing pipeline ({type(exc).__name__}: {exc}); nothing cached by "
             "another run will be restored, and what this run caches will be re-parsed next time")
    return _PIPELINE_UNUSABLE


def signature(name: str) -> str:
    """What the cached events were built FROM. Same string -> same file, same pipeline."""
    try:
        st = (config.LIBRARY_DIR / name).stat()
    except OSError:
        return ""
    return f"{POOL_FORMAT}:{pipeline_digest()}:{st.st_size}:{st.st_mtime_ns}"


# --------------------------------------------------------------------------- packing
CHUNK = 50_000            # events per frame; bounds peak memory during save AND load


def _write(path: Path, payload: dict) -> bool:
    """Small payloads (the manifest) in one frame."""
    return _write_frames(path, payload, None)


def _tag(nonce: bytes, index: int, size: int, block: bytes) -> bytes:
    """What proves a frame is ours AND in its place: the file's nonce and the frame's number are in it,
    so a frame cannot be moved, repeated or taken from another entry."""
    mac = hmac.new(sealed.key(), nonce + struct.pack("<QQ", index, size), hashlib.sha256)
    mac.update(block)
    return mac.digest()


_WRITING: set[Path] = set()    # half-written files of this process; any other `.tmp` is left from a crash
_PUBLISH = threading.Lock()    # "is this still what the source is?" and the replace are one step


class _Writer:
    """One cache file, a frame at a time: the events, then the header. It replaces `path` when closed."""

    def __init__(self, path: Path) -> None:
        self.path, self.tmp = path, path.with_suffix(f".{os.urandom(4).hex()}.tmp")
        self.chunks = 0
        self._nonce = os.urandom(16)
        path.parent.mkdir(parents=True, exist_ok=True)
        _WRITING.add(self.tmp)
        self._fh = open(self.tmp, "wb")
        self._fh.write(_MAGIC + self._nonce)

    def _put(self, index: int, block: bytes, size: int) -> None:
        self._fh.write(_FRAME.pack(len(block), size, _tag(self._nonce, index, size, block)))
        self._fh.write(block)

    def add(self, block: bytes, size: int) -> None:
        self.chunks += 1
        self._put(self.chunks, block, size)

    def close(self, header: dict, still: Optional[Callable[[], bool]] = None) -> bool:
        at = self._fh.tell()
        blob = pickle.dumps({**header, "chunks": self.chunks}, protocol=pickle.HIGHEST_PROTOCOL)
        self._put(0, blockcodec.compress(blob), len(blob))
        self._fh.write(_END.pack(at))
        self._fh.close()
        with _PUBLISH:
            if still is not None and not still():
                self.drop()
                return False
            os.replace(self.tmp, self.path)
        _WRITING.discard(self.tmp)
        return True

    def drop(self) -> None:
        try:
            self._fh.close()
            self.tmp.unlink(missing_ok=True)
        except OSError:
            pass
        _WRITING.discard(self.tmp)


def _write_frames(path: Path, header: dict, events: Optional[list],
                  progress: Optional[Callable[[int, int], None]] = None,
                  still: Optional[Callable[[], bool]] = None, lines: bool = False) -> bool:
    """The events `CHUNK` at a time, then the header. One frame is held at a time: a million packed
    events in one pickle is gigabytes on top of the pool. `still` is asked just before the entry replaces
    the one that is there. With `lines` the events are (nearly all) uninterpreted lines, and are kept so
    if their ids simply count up."""
    out = None
    try:
        out = _Writer(path)
        n = len(events) if events is not None else 0
        last: Optional[dict] = None
        if lines and n:
            events = sorted(events, key=lambda e: (len(e.id), e.id))        # hex numbers: the order of the file
            run = _id_run(events)
            more = {k: e.__getstate__() for k, e in enumerate(events) if not eventpack.is_line(e)}
            if run is not None and len(more) * 4 <= n:
                last = {"ids": run, "ts": [], "changed": more}
        for i in range(0, n, CHUNK):
            chunk = events[i:i + CHUNK]
            block = None
            with eventpack.gc_paused():
                if last is not None:
                    block = eventpack.pack_lines(chunk)
                out.add(*(block or eventpack.pack(chunk)))
            if progress is not None:
                progress(min(n, i + CHUNK), n)     # a 2 M-event cache write is minutes; say so
        if last is not None:
            blob = pickle.dumps(last, protocol=pickle.HIGHEST_PROTOCOL)
            out.add(blockcodec.compress(blob), len(blob))
            header = {**header, "spooled": True}
        return out.close(header, still)
    except Exception as exc:                      # noqa: BLE001 — a cache never breaks its caller
        _log(f"write failed for {path.name} ({type(exc).__name__}: {exc})")
        if out is not None:
            out.drop()
        return False


def _frame(fh, nonce: bytes, index: int, end: int) -> bytes:
    """The pickled bytes of the next frame, proven ours. Raises on anything else."""
    size, raw, tag = _FRAME.unpack(fh.read(_FRAME.size))
    if size > end - fh.tell():
        raise ValueError(f"frame {index} is cut short")
    block = fh.read(size)
    if not hmac.compare_digest(tag, _tag(nonce, index, raw, block)):
        raise ValueError(f"frame {index} was not written by this install")
    return blockcodec.decompress(block, raw)


def _read(path: Path, sig: str) -> Optional[dict]:
    """The header frame only (manifest, or a member's metadata). None on any doubt."""
    return _read_frames(path, sig, with_events=False)


def _read_frames(path: Path, sig: str, with_events: bool) -> Optional[dict]:
    if not path.is_file():
        return None
    try:
        end = path.stat().st_size
        with open(path, "rb") as fh:
            start = fh.read(len(_MAGIC) + 16)
            if start[:len(_MAGIC)] != _MAGIC:
                return None                       # an older layout; `prune` removes it
            nonce = start[len(_MAGIC):]
            fh.seek(end - _END.size)
            at = _END.unpack(fh.read(_END.size))[0]
            if not len(start) <= at < end:
                raise ValueError("no header frame")
            fh.seek(at)
            header = pickle.loads(_frame(fh, nonce, 0, end))
            if (not isinstance(header, dict) or header.get("format") != POOL_FORMAT
                    or header.get("sig") != sig):
                return None
            if not with_events:
                return header
            fh.seek(len(start))
            chunks = int(header.get("chunks") or 0)
            spooled = bool(header.get("spooled"))
            events: list[Event] = []
            with eventpack.gc_paused():
                for k, rows in enumerate(_ahead(lambda k: _frame(fh, nonce, k, end), chunks), 1):
                    if spooled and k == chunks:
                        _finish(events, pickle.loads(rows))
                    else:
                        events.extend(eventpack.unpack(rows))
            return {**header, "events": events}
    except Exception as exc:                      # noqa: BLE001 — corrupt cache = miss, never a crash
        _log(f"{path.name} unreadable ({type(exc).__name__}: {exc}); re-parsing")
        return None


def _ahead(read: Callable[[int], bytes], n: int) -> Iterator[bytes]:
    """read(1) ... read(n), each on a thread while the one before is being used: checking and unpacking a
    frame leaves the interpreter free for the other half of the work."""
    if n < 3:
        yield from map(read, range(1, n + 1))
        return
    with ThreadPoolExecutor(1) as pool:
        waiting = deque(pool.submit(read, k) for k in (1, 2))
        for k in range(3, n + 3):
            yield waiting.popleft().result()
            if k <= n:
                waiting.append(pool.submit(read, k))


# --------------------------------------------------------------------------- events written as they are parsed
class Spool:
    """The cache entry of one source, written while the source is still being parsed.

    `add` takes the parse's batches in file order and writes the block each came in. `finish` adds what
    was not known then: every event's id, the timestamps carried over from an earlier piece of the file,
    and the events the detection pass changed. Dropping the object without `finish` leaves nothing behind.
    """

    def __init__(self, name: str, sid: str) -> None:
        self.name, self.sid, self.sig = name, sid, signature(name)
        self.count = 0
        self._fills: list[tuple[int, int]] = []         # events that had no timestamp in their piece
        self._out: Optional[_Writer] = None
        try:
            if self.sig:
                self._out = _Writer(_dir() / f"{_stem(name)}.{sid}.pkl")
        except OSError as exc:
            _log(f"cannot write ({type(exc).__name__}: {exc})")

    def add(self, batch: Any) -> None:
        if self._out is None:
            return
        if batch.lead_blank:
            self._fills.append((self.count, self.count + batch.lead_blank))
        self.count += batch.count
        try:
            self._out.add(batch.block, batch.size)
        except Exception as exc:                  # noqa: BLE001 — a full disk must not stop the parse
            _log(f"write failed for {self.name} ({type(exc).__name__}: {exc})")
            self.drop()

    def finish(self, src: Source, events: list[Event], errors: int, member: str) -> bool:
        """`events` are the source's, in FILE order, as they are in the pool now."""
        out, self._out = self._out, None
        if out is None:
            return False
        try:
            if (src.enrich in FINISHED and len(events) == self.count == src.events
                    and self.sig == signature(self.name)):
                last = {"ids": _id_run(events) or [e.id for e in events],
                        "ts": [(a, b, events[a].ts) for a, b in self._fills],
                        "changed": {k: e.__getstate__() for k, e in enumerate(events) if e.detections}}
                blob = pickle.dumps(last, protocol=pickle.HIGHEST_PROTOCOL)
                out.add(blockcodec.compress(blob), len(blob))
                out.close({**_member_header(self.sig, src, errors, member), "spooled": True})
                return True
        except Exception as exc:                  # noqa: BLE001 — a cache never breaks its caller
            _log(f"write failed for {self.name} ({type(exc).__name__}: {exc})")
        out.drop()
        return False

    def drop(self) -> None:
        out, self._out = self._out, None
        if out is not None:
            out.drop()

    __del__ = drop


def _id_run(events: list[Event]) -> Optional[tuple[str, int]]:
    """(prefix, first number) when the ids simply count up, as they do unless a file was re-mapped."""
    if not events:
        return None
    sid = events[0].sourceId
    prefix = f"l{sid}" if events[0].id.startswith(f"l{sid}") else "e"
    try:
        first = int(events[0].id[len(prefix):], 16)
    except ValueError:
        return None
    return (prefix, first) if all(e.id == f"{prefix}{k:x}" for k, e in enumerate(events, first)) else None


def _finish(events: list[Event], last: dict) -> None:
    """Make them what `Spool.finish` was given."""
    ids = last["ids"]
    if isinstance(ids, tuple):
        prefix, first = ids
        for k, e in enumerate(events, first):
            e.id = f"{prefix}{k:x}"
    else:
        for e, eid in zip(events, ids, strict=True):
            e.id = eid
    for a, b, ts in last["ts"]:
        for e in events[a:b]:
            e.ts = ts
    for k, state in last["changed"].items():
        events[k].__setstate__(state)


# --------------------------------------------------------------------------- save
def save_manifest(name: str, sids: list[str], unparsed: Optional[list[dict]] = None) -> bool:
    """Which member sources a staged file expands into. Written when it is first parsed.

    `unparsed` carries the sources that have NO cacheable payload and never will: the ERROR source
    that reports what could not be expanded (a password-protected member, a zip-slip entry, a member
    the parser blew up on). Each is `{"sid", "source": <model_dump>, "member"}`, and it lives in the
    manifest rather than in a member file because there is nothing to put in a member file — the
    source has no events and can never reach `enriched`/`skipped`, so `save_member` refuses it
    forever.

    That refusal used to make the WHOLE container permanently uncacheable: `load()` needs the
    manifest and every member it names, so a manifest naming a source that can never be written is a
    manifest that can never be satisfied, and every good member inside the archive was re-expanded
    and re-parsed on every single restart. On the analyst's library (1.76 GB across 680 staged files,
    single archives over 3 GB) that is the entire cost this module exists to remove, paid in full,
    forever, with no way to recover it.

    Leaving the ERROR source OUT of the manifest instead would be worse: on a cache hit the container
    is never opened, so nothing re-derives the refusal and a password-protected archive stops being
    reported one restart after it was uploaded. A source that is absent from the Sources table is
    indistinguishable from one that ingested cleanly.
    """
    if not enabled() or not sids:
        return False
    sig = signature(name)
    return bool(sig) and _write(_dir() / f"{_stem(name)}.manifest",
                                {"format": POOL_FORMAT, "sig": sig, "sids": list(sids),
                                 "unparsed": list(unparsed or []), "at": time.time()})


def save_member(name: str, src: Source, events: list[Event], errors: int, member: str = "",
                progress: Optional[Callable[[int, int], None]] = None,
                sig: str = "", still: Optional[Callable[[], bool]] = None) -> bool:
    """Cache ONE member source, interpreted or not, with the event list the caller already holds.
    `sig`: the file's signature from before `events` were read out of it."""
    if not enabled() or not name or src is None:
        return False
    if getattr(src, "enrich", "") not in KEPT:
        return False
    # The entry must not disagree with its own row. `_parse_source` caches an event list only for an
    # ENRICHED source - a `skipped` one holds raw lines that are not worth megabytes of disk, which
    # is deliberate - but `skipped` is FINISHED, so a skipped source that was then field-mapped
    # arrived here with `src.events = N` and an EMPTY list. That entry is a HIT on the next boot:
    # the Sources table reports N events and search, the timeline, the graph and every citation have
    # none. A miss costs one re-parse; this costs the evidence, silently, one restart later.
    if len(events) != int(getattr(src, "events", 0) or 0):
        return False
    now = signature(name)
    if not now or now != (sig or now):
        return False
    return _write_frames(_dir() / f"{_stem(name)}.{src.id}.pkl", _member_header(now, src, errors, member),
                         events, progress=progress, still=still, lines=src.enrich != "enriched")


def _member_header(sig: str, src: Source, errors: int, member: str) -> dict:
    """`member`: which member of the container these events came from. Without it a restored source cannot
    find its own bytes and every read falls back to the whole archive."""
    return {"format": POOL_FORMAT, "sig": sig, "source": src.model_dump(), "member": member, "errors": int(errors)}


# --------------------------------------------------------------------------- load
def has_member(name: str, sid: str) -> bool:
    """Is there already a cache entry for this member? Existence only — not validity.

    The guard on re-saving a corrected stamp (`Store._resave_pool_cache`): rewriting an entry that is
    already there is the point, MINTING one as a side effect of a detection pass is not. A stale or
    foreign entry still counts as present — it is about to be overwritten with a good one.
    """
    if not enabled() or not name or not sid:
        return False
    try:
        return (_dir() / f"{_stem(name)}.{sid}.pkl").exists()
    except OSError:
        return False


def load(name: str) -> Optional[list[tuple[Source, list[Event], int, str]]]:
    """Every member of a staged file as it was parsed last time, or None on ANY doubt.

    The fourth element is the archive member this source came from (empty for a plain file). An
    entry written before that was recorded reads back as "" — which is what it was doing before,
    so an older cache degrades to the previous behaviour instead of failing to load."""
    if not enabled():
        return None
    sig = signature(name)
    if not sig:
        return None
    stem = _stem(name)
    man = _read(_dir() / f"{stem}.manifest", sig)
    if not man:
        return None
    # Sources with nothing to store — see `save_manifest`. Keyed by sid so the manifest's own order
    # still decides the order the members come back in.
    unparsed = {str(r.get("sid") or ""): r for r in (man.get("unparsed") or []) if isinstance(r, dict)}
    out: list[tuple[Source, list[Event], int, str]] = []
    for sid in man.get("sids") or []:
        path = _dir() / f"{stem}.{sid}.pkl"
        payload = _read_frames(path, sig, with_events=True)
        if not payload and sid in unparsed and not path.exists():
            # An ERROR source, restored from the manifest. The `not path.exists()` half is the part
            # that matters: a member that was ERROR when the manifest was written can be REMAPPED
            # later (`remap_source` keeps the sid), and that writes a real entry. The member file is
            # therefore the authority whenever there is one, and a member file that exists but will
            # not read is still a MISS — degrading to "this source failed" would report a parse
            # failure on evidence that parsed.
            try:
                src = Source.model_validate(unparsed[sid]["source"])
            except Exception as exc:   # noqa: BLE001
                _log(f"{name}: member {sid} did not rebuild ({type(exc).__name__}: {exc}); re-parsing")
                return None
            # It must still be the thing it claimed to be. An entry that says ERROR but carries an
            # event count would restore a row promising N events and hand over none — the same
            # disagreement `save_member`'s length check refuses, and it costs the evidence silently.
            if src.state != "ERROR" or int(getattr(src, "events", 0) or 0):
                return None
            out.append((src, [], 0, str(unparsed[sid].get("member") or "")))
            continue
        if not payload:
            return None            # a partially cached archive is a miss, never a partial pool
        try:
            src = Source.model_validate(payload["source"])
            if src.enrich not in KEPT:
                return None
            out.append((src, payload.get("events") or [], int(payload.get("errors") or 0),
                        str(payload.get("member") or "")))
        except Exception as exc:   # noqa: BLE001
            _log(f"{name}: member {sid} did not rebuild ({type(exc).__name__}: {exc}); re-parsing")
            return None
    return out or None


# --------------------------------------------------------------------------- the skip decision
# "Leave this file raw" is a decision the ANALYST made — the escape hatch on a screen blocked by the
# derived-build pause is exactly that, in bulk. The DECISION must survive a restart whether or not the
# lines were cached, or the next boot re-queues every source the analyst just declined and the pause
# they escaped starts again.
def _skips_path() -> Path:
    return _dir() / "skipped.json"


def _skips() -> set[str]:
    import json
    try:
        data = json.loads(_skips_path().read_text(encoding="utf-8"))
        return set(data) if isinstance(data, list) else set()
    except (OSError, ValueError):
        return set()


def remember_skip(sid: str, skipped: bool = True) -> None:
    import json
    if not enabled() or not sid:
        return
    cur = _skips()
    if skipped:
        cur.add(sid)
    else:
        cur.discard(sid)
    try:
        _dir().mkdir(parents=True, exist_ok=True)
        tmp = _skips_path().with_suffix(".tmp")
        tmp.write_text(json.dumps(sorted(cur)), encoding="utf-8")
        os.replace(tmp, _skips_path())
    except OSError:
        pass


def was_skipped(sid: str) -> bool:
    return bool(sid) and enabled() and sid in _skips()


# --------------------------------------------------------------- the enrich request
# The mirror image of the skip, and it was missing. `ingest.autoEnrich` ships OFF, so on a raw-first
# workspace phase 2 runs only because someone ASKED. After a restart a source that was not finished
# comes back `raw`, so a file sitting
# in the queue when the process stopped came back raw and `requeue_unenriched` left it alone - which
# is right on its own terms, "a restart is not a request", but the request had been made and nothing
# on any screen said it had been dropped. The file reads `raw` again, exactly as it did before the
# click. Both directions are the analyst's decision and both are one line of JSON.
def _requests_path() -> Path:
    return _dir() / "enrich-requested.json"


def _requests() -> set[str]:
    import json
    try:
        data = json.loads(_requests_path().read_text(encoding="utf-8"))
        return set(data) if isinstance(data, list) else set()
    except (OSError, ValueError):
        return set()


def remember_request(sid: str, requested: bool = True) -> None:
    """Record (or clear) "phase 2 was asked for on this source". Cleared when it settles."""
    import json
    if not enabled() or not sid:
        return
    cur = _requests()
    if requested:
        cur.add(sid)
    elif sid not in cur:
        return                      # the common case: nothing to write
    else:
        cur.discard(sid)
    try:
        _dir().mkdir(parents=True, exist_ok=True)
        tmp = _requests_path().with_suffix(".tmp")
        tmp.write_text(json.dumps(sorted(cur)), encoding="utf-8")
        os.replace(tmp, _requests_path())
    except OSError:
        pass


def was_requested(sid: str) -> bool:
    return bool(sid) and enabled() and sid in _requests()


def reconcile_requests(still_outstanding: "set[str]") -> None:
    """Keep only the requests that still have something to do. One write, at startup.

    A request is cleared by the source SETTLING, and doing that per completion would put a file read
    and a file write on the enrichment worker's hot path for a set that is almost always empty. The
    only moment staleness can matter is the next boot, so that is where it is reconciled - which
    also collects requests for staged files that were deleted while the app was down.
    """
    import json
    if not enabled():
        return
    cur = _requests()
    keep = cur & set(still_outstanding)
    if keep == cur:
        return
    try:
        _dir().mkdir(parents=True, exist_ok=True)
        if keep:
            tmp = _requests_path().with_suffix(".tmp")
            tmp.write_text(json.dumps(sorted(keep)), encoding="utf-8")
            os.replace(tmp, _requests_path())
        else:
            _requests_path().unlink(missing_ok=True)
    except OSError:
        pass


def forget(name: str) -> None:
    """Drop a staged file's entries (its bytes are going away, or its events were replaced)."""
    _unlink(f"{_stem(name)}.*")


def _unlink(pattern: str) -> None:
    """Each on its own: Windows refuses the one that is being written, and the others still have to go."""
    for p in list(_dir().glob(pattern)):
        try:
            p.unlink(missing_ok=True)
        except OSError:
            pass


def keep_only_members(name: str, keep: "set[str]") -> bool:
    """Prune a staged file's cache down to the members that are still in the pool.

    `forget()` is right when the BYTES are going away — every entry keyed on them is unreachable for
    good. It is wrong for the other delete: one member of a staged archive removed while its siblings
    stay. `Store.delete_sources` deliberately refuses to unlink a file a surviving sibling still reads
    from, so the container is still staged, still expanded into the pool, and still worth its cache —
    but `forget()` unlinked the manifest and EVERY member `.pkl`, so one click threw away the cached
    parse of all the others and the next restart re-expanded the container and re-parsed every member
    of it. On a 200-member bundle that is the whole of its ingest cost, paid again.

    It was not only slow. A re-expansion re-parses from the bytes, which are still there, so the
    member the analyst deleted came straight back into the pool — same sid, same events. The delete
    did not survive a restart at all. Rewriting the manifest without that sid is what makes it stick.

    The invariant `load()` rests on is untouched: it needs the manifest AND every member the manifest
    names, and "a partially cached archive is a miss, never a partial pool". A manifest that no longer
    names the deleted member is fully satisfied by the members that remain — this narrows what the
    manifest CLAIMS, it never serves a claim it cannot meet.

    Order is manifest first, member files second. Interrupted the other way round the manifest would
    name a `.pkl` that is gone, which is a miss and a re-parse; this way an interruption leaves a
    manifest that is already consistent with what is on disk.
    """
    if not name:
        return False
    if not enabled():
        # Nothing will read these entries. Behave exactly as `forget()` did rather than leaving a
        # half-pruned tree behind a switch that may be turned back on.
        forget(name)
        return False
    d = _dir()
    stem = _stem(name)
    try:
        sig = signature(name)
        man = _read(d / f"{stem}.manifest", sig) if sig else None
        if not man:
            # No manifest, a stale one, or the file itself has changed: the siblings could not be
            # served from this entry anyway, so there is nothing to protect and it is pure disk.
            forget(name)
            return False
        listed = [str(s) for s in (man.get("sids") or [])]
        sids = [s for s in listed if s in keep]
        dropped = [s for s in listed if s not in keep]
        if not dropped:
            return True                       # nothing left the pool; leave the entry exactly as it is
        if not sids:
            forget(name)                      # the last member went — same case as the whole file going
            return True
        unparsed = [r for r in (man.get("unparsed") or [])
                    if isinstance(r, dict) and str(r.get("sid") or "") in keep]
        if not _write(d / f"{stem}.manifest",
                      {"format": POOL_FORMAT, "sig": sig, "sids": sids,
                       "unparsed": unparsed, "at": time.time()}):
            # A manifest that could not be narrowed still names the deleted member, so it would
            # restore it on the next boot. Losing the cache is the safe direction; keeping a manifest
            # that resurrects deleted evidence is not.
            forget(name)
            return False
        for sid in dropped:
            (d / f"{stem}.{sid}.pkl").unlink(missing_ok=True)
        return True
    except OSError:
        forget(name)
        return False


def prune() -> int:
    """Delete cache entries whose staged file is gone. Returns the number of files removed.

    Every entry is keyed on a staged library file, so an entry whose file no longer exists can never
    be read again — it is pure disk. `forget()` handles the deletes Iris performs itself; this catches
    everything else: a file removed while the app was down, a rename, a half-written entry from a
    crash, and any entry left by an older key scheme. On this workspace one entry is 3.3 GB, so
    "cannot be read again" is not a rounding error.
    """
    d = _dir()
    if not d.is_dir():
        return 0
    try:
        live = {_stem(p.name) for p in config.LIBRARY_DIR.iterdir() if p.is_file()}             if config.LIBRARY_DIR.is_dir() else set()
    except OSError:
        return 0
    removed = 0
    # The bookkeeping files are not cache entries: they hold the analyst's DECISIONS, they are not
    # keyed on a staged file name, and deleting one silently undoes a choice. A name check per file
    # was how the skip was protected; a set, because the next one added is otherwise deleted on the
    # first prune and the symptom is a decision that quietly stops sticking.
    reserved = {_skips_path().name, _requests_path().name}
    old = [0, 0]
    for f in list(d.glob("*")):
        if f.name in reserved or f in _WRITING:
            continue
        if f.suffix == ".tmp":
            try:
                f.unlink()                  # the process that was writing it died
            except OSError:
                pass
            continue
        stem = f.name.split(".", 1)[0]
        if stem in live:
            if f.suffix in (".pkl", ".manifest"):
                try:
                    with open(f, "rb") as fh:
                        ours = fh.read(len(_MAGIC)) == _MAGIC
                    if not ours:
                        size = f.stat().st_size
                        f.unlink()
                        old = [old[0] + 1, old[1] + size]
                except OSError:
                    pass
            continue
        try:
            size = f.stat().st_size
            f.unlink()
            removed += 1
            _log(f"dropped {f.name} ({size >> 20} MB): its staged file is gone")
        except OSError:
            pass
    if old[0]:
        _log(f"removed {old[0]} file(s) an older version wrote ({old[1] >> 20} MB); they are parsed again once")
    return removed


def clear() -> None:
    _unlink("*")


def _log(msg: str) -> None:
    print(f"[iris] pool cache: {msg}")
