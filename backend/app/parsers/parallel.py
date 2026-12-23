"""Normalization batching, and the multi-process parse path for large line-oriented files.

Two things live here, and they are deliberately in one module because the second is only correct if it
shares the first:

  * ``normalize_batch`` / ``merge_batches`` — the per-record work that turns ``ParsedEvent``s into
    ``Event``s, split so it can run on a SLICE of a file and be stitched back together afterwards.
    ``Store._normalize`` calls it with one batch; the parallel path calls it with one batch per chunk.
    One implementation, so single-worker and parallel output cannot drift.
  * ``run_parallel`` — a text log parsed in pieces across ``ProcessPoolExecutor`` workers.

Why processes and not threads: parsing is pure-Python and CPU bound (measured on a 67 MB CSV: 7.8 s
tokenizing, 25.3 s building Events — regex entity extraction is the single biggest item), so the GIL
makes ``threading`` strictly slower. Processes cost a round trip of the resulting Events (`eventpack`,
~4 s per million on the parent side), and that overlaps with the workers.

The file is never held whole. The parent reads it a block at a time (from disk, or out of the
decompressor), cuts it where no record is open, and hands the pieces to the workers.

Correctness rules the design has to keep:

  * **Order and ids.** Workers return their events in RECORD order with a blank id; the parent
    concatenates the pieces in file order, assigns ids over the whole file exactly as the single-worker
    path does, and only then sorts by timestamp (a stable sort). Ids are load-bearing — case sets
    reference them.
  * **Parser warm-up.** Line parsers resolve their delimiter / header / column names from the first
    ~100-200 filled lines. The parent parses the head of the file and sends each worker the warmed
    parser, which continues with ``resume``.
  * **Cuts.** A piece ends after a line break, and at a point the parser itself calls the end of a
    record (``BaseParser.unfinished``): a quoted CSV cell or a JSON document may span lines.
  * **Timestamps.** ``normalize_batch`` forward-fills missing timestamps. A piece can only fill its own;
    it reports how many LEADING records it could not fill plus its first/last known timestamp, and
    ``merge_batches`` carries the fill across the seam. Same for the clock-skew estimate.

Only ``workers + 2`` pieces are ever in flight. Everything degrades to the single-worker path: a small
file, a parser that is not ``chunkable``, a head too short to warm a parser on, ``IRIS_PARSE_WORKERS=1``,
or a process pool that will not start.
"""
from __future__ import annotations

import codecs
import copy
import os
import pickle
from collections import deque
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from multiprocessing import get_context
from typing import BinaryIO, Callable, Iterable, Iterator, Optional

from .. import blockcodec, cold, eventpack
from ..models import Event
from ..normalize import decodes_field, extract_entities, infer_severity, pct_decode, to_iso
from .base import BaseParser, ParsedEvent

UTC = timezone.utc

# Filled lines the parent warms the parser on. At least twice the biggest per-parser warm-up buffer
# (DelimitedParser reads 200, CsvParser 100): `_head` may hand back half.
HEAD_LINES = 400
# Small chunks on purpose: a chunk's events live in the worker AND as a pickled blob in flight, so the
# chunk size is what bounds the transient memory of the parallel path (~27x the chunk in Event objects).
CHUNK_BYTES = 4 * 1024 * 1024
# A medium file is cut finer than that, so that the workers all have something to do until the end.
MIN_CHUNK_BYTES = 1024 * 1024
# Below this starting the processes costs about what they save: a 10 MB log takes as long either way.
MIN_PARALLEL_BYTES = 16 * 1024 * 1024
# Several files queued together keep the workers busier with a whole one each, up to this size.
WHOLE_FILE_BYTES = 32 * 1024 * 1024
MAX_WORKERS = 6


# --------------------------------------------------------------------------- worker priority
def background_worker_init() -> None:
    """Runs in every spawned worker before it takes work: drop its scheduling priority.

    Measured on the analyst's machine during a 44 MB ingest: `GET /api/health` — which touches nothing —
    took 7.2 s and 3.3 s at the moments six spawn workers were starting up and parsing flat out. That is
    not lock contention, it is CPU starvation: the parse and graph pools sized themselves to
    `cpu_count - 1` at normal priority, and uvicorn's one process competed for time slices with six
    saturated interpreters. The API must win that contest every time — a parse that finishes 10 % later
    is invisible; a UI that freezes for seven seconds is "the app locked up".

    `os.nice` is a no-op on Windows (no such call); there the pool size cap does the work.
    """
    try:
        os.nice(10)  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        pass
    try:
        # Windows: BELOW_NORMAL_PRIORITY_CLASS via psutil when it is around (it is a base requirement)
        import psutil  # noqa: PLC0415
        p = psutil.Process()
        if hasattr(psutil, "BELOW_NORMAL_PRIORITY_CLASS"):
            p.nice(psutil.BELOW_NORMAL_PRIORITY_CLASS)
    except Exception:  # noqa: BLE001
        pass


def default_worker_count(cap: int) -> int:
    """Leave TWO logical cores to the parent: one for the request thread, one for the parent's own
    share of the work (unpickling results, merging). `cpu_count - 1` left uvicorn fighting the workers
    for the last core, and it lost."""
    return max(1, min(cap, (os.cpu_count() or 2) - 2))


def parallel_workers() -> int:
    """How many parse workers to use. 1 (or 0) disables the parallel path entirely.

    Sized by `resources.profile()` from the cores this process may use and the memory it has — the
    old `MAX_WORKERS = 6` was one host's measurement and left a 50-core machine running six."""
    env = os.environ.get("IRIS_PARSE_WORKERS", "").strip()
    if env:
        try:
            return max(0, int(env))
        except ValueError:
            pass
    try:
        from ..resources import profile
        return profile().parseWorkers
    except Exception:
        return default_worker_count(MAX_WORKERS)


def min_parallel_bytes() -> int:
    return _mb_env("IRIS_PARSE_MIN_MB", MIN_PARALLEL_BYTES)


def whole_file_bytes() -> int:
    return _mb_env("IRIS_PARSE_MIN_MB", WHOLE_FILE_BYTES)


def chunk_bytes() -> int:
    return max(64 * 1024, _mb_env("IRIS_PARSE_CHUNK_MB", CHUNK_BYTES))


def _mb_env(name: str, default: int) -> int:
    env = os.environ.get(name, "").strip()
    if env:
        try:
            return max(0, int(float(env) * 1024 * 1024))
        except ValueError:
            pass
    return default


# --------------------------------------------------------------------------- normalization batching
@dataclass
class Batch:
    """One slice of a file, normalized. Ids are blank — the parent assigns them over the whole file."""
    events: list[Event]
    lead_blank: int = 0                     # leading events whose timestamp the chunk could not fill
    first_ts: Optional[datetime] = None     # first KNOWN timestamp in the chunk
    last_ts: Optional[datetime] = None      # last known timestamp (carried across the seam)
    max_back: float = 0.0                   # largest backward jump inside the chunk, seconds
    unmapped: int = 0
    nbytes: int = 0                         # source bytes this chunk covered (progress accounting)
    count: int = 0                          # how many events `block` holds
    block: bytes = b""                      # `events` as bytes (eventpack): how they leave a worker
    size: int = 0                           # of `block`, unpacked

    def pack(self, piece: bool = False) -> "Batch":
        """`piece`: these events are part of a bigger file."""
        self.count = len(self.events)
        cold.freeze(self.events, piece=piece)          # here, so that no process ever holds the file unpacked
        self.block, self.size = eventpack.pack(self.events)
        self.events = []
        return self

    def unpack(self) -> "Batch":
        """The events again; `block` stays, for the parsed-file cache."""
        with eventpack.gc_paused():
            self.events = eventpack.unpack(blockcodec.decompress(self.block, self.size))
        return self


# Values at or under this length are ALWAYS shared: short enough that the dict entry is worth it
# whatever the column's cardinality. Longer ones go through `_shared_long`.
_SHARE_MAX_LEN = 64
# A long value is never shared past this. Nothing this big repeats often enough to pay for hashing it,
# and it is the guard against a parser handing back a whole embedded document as one field.
_SHARE_LONG_MAX_LEN = 4096
# Long values of ONE column examined before that column is judged. Small, because the judgement is
# cheap to be wrong about in either direction and the cost of probing is paid on every long column.
_SHARE_PROBE = 512


def _shared(v: str, cache: dict[str, str]) -> str:
    """The canonical instance of `v` within this batch, so repeats cost a pointer instead of an object."""
    got = cache.get(v)
    if got is None:
        cache[v] = got = v
    return got


def _shared_long(v: str, key: str, cache: dict[str, str], stat: dict[str, list[int]],
                 off: set[str]) -> str:
    """`_shared` for a value over `_SHARE_MAX_LEN` — but only while its own COLUMN keeps repeating.

    The old rule was a flat 64-character cutoff, on the reasoning that a longer value "is assumed
    unique (a URL, a user agent) and sharing it costs a dict entry to save nothing". Half of that is
    right and half of it is backwards, and the half that is backwards is expensive:

      * A URL, a request id, a signature IS unique, and sharing it does cost a dict entry for nothing.
      * A **user agent** is the opposite. Measured on a 20-column proxy CSV: eight distinct 110-character
        agent strings across 20,000 rows, and the cutoff refused every one of them — **160 bytes per
        event**, 1.6 GB on a 10 M-event pool, on a machine that segfaults under allocation pressure and
        where pool memory is the ceiling on how much evidence Iris can hold. A Windows event message,
        a category path, a policy name, a TLS cipher suite and a referrer are all the same shape:
        LONG and LOW-CARDINALITY, which is exactly what sharing exists for.

    So length is the wrong question; CARDINALITY is the question, and cardinality is a property of the
    COLUMN, not of the value. Simply raising the cutoff asks neither: measured on a corpus whose long
    columns are all unique, `_SHARE_MAX_LEN = 512` saved **zero** bytes and cost **17 %** wall clock
    (64.3 -> 75.0 us/event), because every one of those values still has to be hashed end to end before
    the dict can report a miss. Capping the cache would not have helped — the cost is the lookup, not
    the entry.

    Each key therefore gets `[examined, hits]`. After `_SHARE_PROBE` long values it is judged once: a
    hit rate under half puts the column in `off` and it is left alone for the rest of the batch. A
    low-cardinality column keeps ~100 % and keeps sharing; a unique one pays 512 lookups and stops.
    The state is per BATCH and dies with it, exactly like `cache` — still never `sys.intern`, which is
    immortal and would turn a high-cardinality column into a leak.
    """
    st = stat.get(key)
    if st is None:
        stat[key] = st = [0, 0]
    got = cache.get(v)
    if got is None:
        cache[v] = v
    else:
        v = got
        st[1] += 1
    st[0] += 1
    if st[0] >= _SHARE_PROBE and st[1] * 2 < st[0]:
        # Judged, once. The caller tests `off` BEFORE calling, so a dead column costs one set
        # membership on a key whose hash is already cached — not a call and a dict walk per value.
        off.add(key)
    return v


@eventpack.gc_paused()
def normalize_batch(parsed: list[ParsedEvent], sid: str, filename: str, family: str) -> Batch:
    """ParsedEvents -> Events for ONE slice. `parsed` is consumed entry by entry (see below)."""
    n = len(parsed)
    times: list[Optional[datetime]] = [None] * n
    last: Optional[datetime] = None
    for i in range(n):
        t = parsed[i].ts
        if t is not None:
            last = t
        elif getattr(parsed[i], "undated", False):
            continue                # it has no time and says so: it does not take its neighbour's
        times[i] = last
    first_ts = next((t for t in times if t is not None), None)
    last_ts = last
    lead_blank = 0
    while lead_blank < n and times[lead_blank] is None and not getattr(parsed[lead_blank], "undated", False):
        lead_blank += 1
    for i in range(lead_blank, n):              # `merge_batches` fills a run at the start, not past such a record
        if times[i] is not None:
            break
        if not getattr(parsed[i], "undated", False):
            times[i] = first_ts
    # Skew estimate: the largest backward jump. The leading blank run is skipped because every one of
    # those records ends up at the same filled value, which is also times[lead_blank] — no jump there.
    max_back = 0.0
    prev: Optional[datetime] = None
    for i in range(lead_blank, n):
        t = times[i]
        if t is None:
            continue
        if prev is not None and t < prev:
            back = (prev - t).total_seconds()
            if back > max_back:
                max_back = back
        prev = t

    unmapped = 0
    # One entry per DISTINCT string in this batch. Scoped to the batch, never `sys.intern`:
    # interning is immortal, and a high-cardinality column (a URL, a request id) would then be a leak.
    shared: dict[str, str] = {}
    # per-COLUMN [examined, hits] for values over `_SHARE_MAX_LEN`, and the columns already judged
    # not to repeat — see `_shared_long`
    long_stat: dict[str, list[int]] = {}
    long_off: set[str] = set()
    events: list[Event] = []
    # `dict.setdefault(v, v)` IS `_shared(v, shared)` - the existing instance when there is one, else
    # `v` inserted and returned - as one C call instead of a Python frame. Measured on a 30-field
    # k8s audit line: 55 sharing calls per event, ~14 us of the 91 the field loop cost.
    share = shared.setdefault
    # to_iso of the previous event, reused while the timestamp does not move. Consecutive events share
    # a second on nearly every corpus and the forward-fill above makes the runs longer still; two
    # aware datetimes that compare equal are the same instant and format to the same UTC string.
    prev_t: Optional[datetime] = None
    prev_iso = ""
    for i in range(n):
        pe = parsed[i]
        # release each ParsedEvent as soon as it becomes an Event: holding the parser's output AND the
        # normalized events for a whole file doubled peak RSS on a big upload
        parsed[i] = None  # type: ignore[call-overload]
        if "parse_error" in pe.fields:
            unmapped += 1
        t = times[i]
        if t is None:
            iso = ""
        elif t == prev_t:
            iso = prev_iso
        else:
            iso = prev_iso = to_iso(t)
            prev_t = t
        # Shared for the same reason as the fields: a log has a handful of hosts and accounts and it
        # repeats them on every line, and the entities extracted from those lines (addresses, users,
        # domains) repeat just as hard. Each unshared repeat is a fresh string object — ~49 bytes of
        # header before a single character of content.
        # decoded: an account or host taken out of a URL is percent-encoded (normalize.pct_decode)
        host = user = ""
        if pe.host:
            host = pct_decode(pe.host)
            host = share(host, host)
        if pe.user:
            user = pct_decode(pe.user)
            user = share(user, user)
        ents = [share(e, e) if len(e) <= _SHARE_MAX_LEN else e for e in extract_entities(pe)]
        for ent in (host, user):
            if ent and ent not in ents and ent not in ("-", "—"):
                ents.append(ent)
        # `fields`/`entities` are passed as None when empty so the Event shares the frozen empty
        # containers instead of allocating a dict and a list per log line (models.py, rule 1).
        #
        # And the strings inside are SHARED. Every row of a CSV repeats the same column names, and a
        # log's interesting columns are mostly low-cardinality — method, status, action, verdict,
        # category, device, policy. Without sharing, one million rows of a 20-column proxy export
        # allocate twenty million string objects that are mostly the same handful of values, at ~49
        # bytes of object header each before the characters. Measured on a 20-column corpus: 3,377
        # bytes per event, of which the fields are the bulk.
        fields = {}
        for k, v in pe.fields.items():
            if v is None or v == "":
                continue
            # a url / email value is searched by what it says: `email=a%40b.com` is `a@b.com`. The raw
            # line keeps the encoding (normalize.decodes_field / pct_decode)
            if "%" in v and decodes_field(k):
                v = pct_decode(v)
            k = share(k, k)
            n_v = len(v)
            if n_v <= _SHARE_MAX_LEN:
                v = share(v, v)
            elif n_v <= _SHARE_LONG_MAX_LEN and k not in long_off:
                # long: shared only while THIS column keeps repeating (`_shared_long`)
                v = _shared_long(v, k, shared, long_stat, long_off)
            fields[k] = v
        events.append(Event(
            id="", ts=iso, source=family, sourceId=sid, file=filename,
            host=host, user=user, msg=pe.msg or pe.raw[:200], sev=infer_severity(pe),  # type: ignore[arg-type]
            raw=pe.raw, fields=fields or None, entities=ents or None,
        ))
    return Batch(events=events, lead_blank=lead_blank, first_ts=first_ts, last_ts=last_ts,
                 max_back=max_back, unmapped=unmapped)


def merge_batches(batches: Iterable[Batch]) -> tuple[list[Event], Optional[float], int]:
    """Stitch chunks back into one file: fill timestamps across the seams, total the skew and the
    unmapped count. Ids are NOT assigned here — that needs the store's counter."""
    all_rows = list(batches)
    rows = [b for b in all_rows if b.events]
    # an empty chunk still carries its parse_error tally
    unmapped = sum(b.unmapped for b in all_rows if not b.events)
    if not rows:
        return [], None, unmapped
    # A file with NO parseable timestamp anywhere used to have every event stamped `datetime.now()` —
    # the moment of INGEST, presented as the moment of the event. Leaving it blank is the honest answer:
    # `ts=""` renders as "no timestamp" and sorts last, and nothing downstream may claim otherwise.
    global_first = next((b.first_ts for b in rows if b.first_ts is not None), None)
    events: list[Event] = []
    max_back = 0.0
    carry: Optional[datetime] = None
    for b in rows:
        fill = carry if carry is not None else global_first
        if b.lead_blank and fill is not None:
            # forward-fill across a chunk seam is a REAL timestamp from this same file (a stack trace
            # continues the line above it). With no real timestamp anywhere, `fill` is None and the
            # events stay unstamped rather than being given the ingest clock.
            stamp = to_iso(fill)
            for ev in b.events[:b.lead_blank]:
                ev.ts = stamp
        eff_first = b.first_ts if (b.lead_blank == 0 and b.first_ts is not None) else fill
        eff_last = b.last_ts if b.last_ts is not None else fill
        if carry is not None and eff_first is not None and eff_first < carry:
            max_back = max(max_back, (carry - eff_first).total_seconds())
        if b.max_back > max_back:
            max_back = b.max_back
        carry = eff_last
        events.extend(b.events)
        unmapped += b.unmapped
        b.events = []  # release the chunk's reference as we go
    return events, (max_back if max_back > 0 else None), unmapped


# ------------------------------------------------------------------------------------- pieces
class LogFile:
    """One source's bytes, read a block at a time. `len()` is its size (an estimate for .bz2 and .xz)."""

    def __init__(self, open_: Callable[[], BinaryIO], size: int) -> None:
        self._open, self._size = open_, size

    def __len__(self) -> int:
        return self._size

    def blocks(self, size: int = CHUNK_BYTES) -> Iterator[bytes]:
        with self._open() as fh:
            while block := fh.read(size):
                yield block


def _cut(buf: bytes, parser: BaseParser) -> tuple[bytes, bytes]:
    """`buf` as (whole records, the rest)."""
    end = buf.rfind(b"\n") + 1
    body, rest = buf[:end], buf[end:]
    if not body or type(parser).unfinished is BaseParser.unfinished or (parser.quoted and b'"' not in body):
        return body, rest
    text = body.decode("utf-8", errors="replace")
    keep = parser.unfinished(text.splitlines())
    if not keep:
        return body, rest
    lines = text.splitlines(keepends=True)
    at = len(lines) - keep
    return "".join(lines[:at]).encode(), "".join(lines[at:]).encode() + rest


def _head(buf: bytes, parser: BaseParser) -> Optional[tuple[list[str], bytes]]:
    """(the lines to warm the parser on, the bytes after them), or None when `buf` is too short."""
    end = buf.rfind(b"\n") + 1
    lines = buf[:end].decode("utf-8", errors="replace").splitlines(keepends=True)
    trial = copy.deepcopy(parser)
    next(iter(trial.parse([l.rstrip("\r\n") for l in lines])), None)   # finds the delimiter and the header
    n = filled = 0
    want = HEAD_LINES
    while n < len(lines):
        while n < len(lines) and filled < want:
            filled += bool(lines[n].strip())
            n += 1
        head = "".join(lines[:n]).splitlines()
        head = head[:len(head) - trial.unfinished(head)]
        if sum(1 for l in head if l.strip()) >= HEAD_LINES // 2:
            return head, "".join(lines[len(head):]).encode() + buf[end:]
        want *= 4
    return None


# ------------------------------------------------------------------------------------- the workers
def _run_piece(parser: bytes, piece: bytes, sid: str, filename: str, family: str) -> Batch:
    """Worker entry point. Module level and picklable so it works under `spawn` (Windows AND Linux)."""
    with eventpack.gc_paused():
        lines = piece.decode("utf-8", errors="replace").splitlines()
        batch = normalize_batch(list(pickle.loads(parser).resume(lines)), sid, filename, family)
        batch.nbytes = len(piece)
        return batch.pack(piece=True)


def parse_whole(path, member: str, parser: BaseParser, sid: str, filename: str, family: str) -> list:
    """WORKER ENTRY POINT: parse one WHOLE small file and return its normalized batches, packed.

    The chunked path above splits a big file across processes. This is the other shape of the
    problem: a queue of many small files, each parsed in a second, one after another on the single
    enrichment worker — pure-Python, GIL-bound, so threads could not help and the queue drained one
    core wide. Here each small file IS the unit of work: one process per file, the parent only
    commits. The bytes are read here, in the worker, so the parent never holds them.
    """
    from pathlib import Path as _P
    from . import archives
    p = _P(path)
    data = archives.read_member(p, member) if member else p.read_bytes()
    with eventpack.gc_paused():
        parsed = list(parser.parse_bytes(data))
        del data
        return [normalize_batch(parsed, sid, filename, family).pack()]


def run_parallel(parser: BaseParser, log: LogFile, sid: str, filename: str, family: str,
                 progress: Optional[Callable[[int, int], None]] = None,
                 keep: Optional[Callable[[Batch], None]] = None) -> Optional[list[Batch]]:
    """Parse `log` in pieces across processes. Returns batches in FILE ORDER, or None for "use one
    worker", with `parser` untouched. On success `parser` has read the head, so the store finds
    `guessed`/`delimiter` on it exactly as in the single-worker path. `progress` gets (bytes done, workers).
    `keep` sees every batch in file order while it still has its `block`.
    """
    callers = parser
    workers = parallel_workers()
    if workers < 2 or not parser.chunkable or len(log) < min_parallel_bytes():
        return None
    size = min(chunk_bytes(), max(MIN_CHUNK_BYTES, len(log) // (workers * 4)))
    workers = min(workers, -(-len(log) // size))
    if workers < 2:
        return None
    parser = copy.deepcopy(parser)
    blocks = log.blocks(size)
    pool = None
    inflight: deque = deque()
    out: list[Batch] = []
    try:
        buf = next(blocks, b"")
        while len(buf) < chunk_bytes() and (extra := next(blocks, b"")):    # long lines: the head needs hundreds
            buf += extra
        buf = buf.removeprefix(codecs.BOM_UTF8)
        warm = _head(buf, parser)
        if warm is None:
            return None
        head, buf = warm
        pool = ProcessPoolExecutor(max_workers=workers, mp_context=get_context("spawn"),
                                   initializer=background_worker_init)
        first = normalize_batch(list(parser.parse(head)), sid, filename, family)
        first.nbytes = sum(map(len, head))
        out.append(first)
        if keep is not None:
            keep(first.pack().unpack())
            first.block = b""
        blob = pickle.dumps(parser)
        moves = type(parser).advance is not BaseParser.advance
        done, more = first.nbytes, True
        while more or inflight:
            while more and len(inflight) < workers + 2:
                block = next(blocks, b"")
                more = bool(block)
                buf += block
                if more:
                    piece, rest = _cut(buf, parser)
                    if not piece:
                        # one record longer than a block: read on, twice as far each time
                        while len(block) < len(buf) and (extra := next(blocks, b"")):
                            block += extra
                            buf += extra
                        continue
                    buf = rest
                else:
                    piece, buf = buf, b""
                if piece:
                    inflight.append(pool.submit(_run_piece, blob, piece, sid, filename, family))
                    if moves:
                        parser.advance(piece)
                        blob = pickle.dumps(parser)
            if inflight:
                batch = inflight.popleft().result().unpack()
                if keep is not None:
                    keep(batch)
                batch.block = b""
                out.append(batch)
                done += batch.nbytes
                if progress is not None:
                    progress(done, workers)
    except Exception as exc:
        print(f"[iris] {filename}: parsing in one process ({type(exc).__name__}: {exc})", flush=True)
        for f in inflight:
            f.cancel()
        return None
    finally:
        blocks.close()
        if pool is not None:
            pool.shutdown(wait=True, cancel_futures=True)
    callers.__dict__.update(parser.__dict__)
    return out
