"""Two-phase ingest: land the log RAW and searchable at once, understand it afterwards.

The analyst's question was "wouldn't it be better to just import the logs raw and have them readily
available" — and the measurement behind it (on their own corpus, per file, this machine):

    file                      parser         format parse      normalize
    ...1164eed.jsonl          JSONL           0.21s (15%)    1.18s (85%)
    apt-eipp.log              plain text      0.05s (17%)    0.24s (83%)
    pi-strace-trace.log       delimited       0.03s (11%)    0.27s (89%)

Pulling FIELDS out of a line is 11-17% of ingest. The other 83-89% is normalization: timestamp parsing,
severity inference, entity extraction and building the pydantic `Event`. That cost is paid identically
whether the file yields 26 useful fields or none, and 99% of the events in that pool had none.

So the split is not "parse vs raw", it is WHEN:

* **Phase 1 (`raw_events`)** — split the container into records and build the plainest possible Event:
  the raw text, its file, its id. No timestamp, no severity, no entities, no fields. It is a few string
  operations per line, and the result is in the pool and in the search index immediately.
* **Phase 2 (`enrich_source`)** — the real parser and the full normalization, on a background worker,
  one source at a time, replacing that source's events in place. This is what the timeline, the entity
  graph, the detections and field filters need, and it is exactly the work that can wait.

What must stay true, and why each one is load-bearing:

* **Event ids may not move.** Case sets, notes and indicators cite them. When the parse produces one
  record per raw line (nginx, syslog, CSV, JSONL — the common case) the ids are reused positionally and
  nothing moves at all. When it does not (multi-line stitching, a container that is not line-oriented),
  the ids are reassigned and `remap` reports the old -> new mapping so curation can follow. A citation
  that cannot be remapped is REPORTED, never silently dropped.
* **Raw is never a lie.** An unenriched event carries `ts=""`, `sev="info"` and no fields — not a guessed
  timestamp and not an inferred severity. Everything that reads the pool can already handle an unstamped
  event (it sorts last and matches no time window); what it must NOT do is present "info" as a judgement.
  `Source.enrich` is how a screen knows the difference.
* **Binary and structured containers do not have a raw phase.** An EVTX record, a SQLite row or a PDF
  page has no readable text until its parser has run, so "import it raw" would mean importing nothing.
  Those parse fully on ingest, exactly as before, and are born `enriched`.
"""
from __future__ import annotations

import codecs
import contextlib
import logging
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Callable, Iterable, Optional

from . import cold, eventpack, jobs, resources
from .models import Event
from .normalize import leading_ts

if TYPE_CHECKING:  # pragma: no cover - typing only
    from .store import Store

log = logging.getLogger("iris.enrich")

# How often the raw phase publishes progress is `jobs.PROGRESS_EVERY_RECORDS` — the one knob, owned by
# the tracker both phases publish into. This module used to declare its own copy with a comment claiming
# it "matches" that one, which nothing enforced. `import jobs` is safe here and stays that way: jobs.py
# imports config only, and reaches the store lazily inside functions.


# How much of the file phase 1 decodes at a time. Big enough that the per-chunk bookkeeping is noise,
# small enough that a 1.9 GB capture never exists in this process as one Python str. See `_iter_lines`.
CHUNK_BYTES = 4 * 1024 * 1024
# Every character `str.splitlines` treats as a line break (its documented list). A chunk ending on one
# of these ends on a complete line; `_iter_lines` reads it off the last character instead of splitting
# the chunk twice. `tests/test_raw_stream.py` and `test_parse_speed.py` pin the equivalence.
_LINE_BREAKS = frozenset("\n\r\x0b\x0c\x1c\x1d\x1e\x85  ")


def _iter_lines(chunks: Iterable[bytes]) -> Iterable[str]:
    """Decode a byte stream and yield its lines, preserving `str.splitlines()` semantics exactly.

    Phase 1 used to hold the file THREE times over: `data` itself, `data.decode()` as one Python str,
    and `text.splitlines()` as a list holding every line as its own object. On the analyst's 639 MB
    binetflow export that is roughly 2 GB of transient allocation just to produce the events, on a VM
    that segfaults under exactly that kind of pressure — and all of it is avoidable, because nothing in
    phase 1 ever looks at more than one line at a time.

    Two things make the chunked version give the SAME answer as the whole-buffer one, and both have to
    be right or this is an evidence bug rather than a memory optimisation:

      * **Decoding.** A UTF-8 sequence can straddle a chunk boundary, and decoding the halves separately
        would put two replacement characters where the whole buffer produces one character. An
        incremental decoder carries the partial sequence across, so the text is identical.
      * **Line breaks.** `splitlines()` breaks on far more than LF — CR, VT, FF, the file/group/record
        separators, NEL, LINE SEPARATOR, PARAGRAPH SEPARATOR — and treats CRLF as ONE break. So the last
        element of each chunk's split is held back as a remainder, because only the next chunk can say
        whether it was a whole line or the start of one; and a chunk ending in a bare CR is held back
        too, or a CRLF straddling the boundary would become two line breaks instead of one.
    """
    # utf-8-sig: phase 1 drops a byte-order mark exactly as phase 2 does, so the raw text agrees
    decoder = codecs.getincrementaldecoder("utf-8-sig")("replace")
    rest = ""
    for chunk in chunks:
        text = rest + decoder.decode(chunk)
        rest = ""
        if not text:
            continue
        if text.endswith("\r"):
            # may be the first half of a CRLF; only the next chunk can say
            text, rest = text[:-1], "\r"
        parts = text.splitlines()
        if parts:
            # `splitlines()` cannot tell "ended on a break" from "ended mid-line", and only the first
            # means the final part is a complete line. The chunk's LAST character answers it: the final
            # part is terminated exactly when the text ends on one of the characters `splitlines`
            # breaks on (this used to split the chunk a second time with keepends=True to compare the
            # last elements - the same answer for the price of a second full split).
            if text[-1] not in _LINE_BREAKS:
                rest = parts.pop() + rest
        yield from parts
    rest += decoder.decode(b"", final=True)
    if rest:
        yield from rest.splitlines()


def raw_events(sid: str, filename: str, family: str, data: bytes, prefix: str,
               first_id: int = 1, progress: Optional[Callable[[int, int], None]] = None) -> list[Event]:
    """Phase 1: bytes -> the plainest events that are still true.

    `family` is the sniffer's guess and is recorded so source chips and per-parser filters work before
    enrichment; it does NOT mean the file has been parsed. Nothing here inspects the line's content.
    """
    return _raw_events(sid, filename, family, (data,), len(data), prefix, first_id, progress)


def raw_events_from_file(sid: str, filename: str, family: str, path: Path, prefix: str,
                         first_id: int = 1, progress: Optional[Callable[[int, int], None]] = None,
                         total: int = 0, codec: str = "") -> list[Event]:
    """`raw_events` over a file on disk, never holding more than one chunk of it in memory.

    This is the point of streaming phase 1: the EVENTS are memory an evidence tool is supposed to spend,
    and the file they were read from is not. Output is identical to `raw_events` over the same bytes —
    `tests/test_raw_stream.py` pins that on the cases where a chunked reader usually goes wrong (a
    multi-byte character on the boundary, a CRLF on the boundary, no trailing newline, a lone CR).
    """
    if not total:
        try:
            total = path.stat().st_size
        except OSError:
            total = 0

    def chunks() -> Iterable[bytes]:
        # `codec` = the file is ONE compressed payload (parsers/archives.stream_single): read it through
        # the decompressor, so the payload never exists in memory whole. `total` is then the payload's
        # size, which is what the progress bar measures against.
        from .parsers import archives
        with (archives.open_single(path, codec) if codec else open(path, "rb")) as fh:
            while True:
                block = fh.read(CHUNK_BYTES)
                if not block:
                    return
                yield block

    return _raw_events(sid, filename, family, chunks(), total, prefix, first_id, progress)


TS_CACHE_MAX = 4096
MEMORY_CHECK_EVERY = 200_000


def memory_floor_bytes() -> int:
    """Free memory below which a raw read gives up: 1.5 GB, or 8 % of the machine if that is more.
    `IRIS_MEMORY_FLOOR_MB` pins it (0 disables the check)."""
    env = os.environ.get("IRIS_MEMORY_FLOOR_MB")
    if env is not None:
        try:
            return max(0, int(env)) << 20
        except ValueError:
            pass
    total = 0
    try:
        total = resources.resources().memTotalMB << 20
    except Exception:  # noqa: BLE001
        pass
    return max(1536 << 20, int(total * 0.08))


class OutOfMemoryForSource(MemoryError):
    """A raw read stopped because the machine was about to run out — said in the analyst's terms."""

    def __init__(self, lines: int, done: int, total: int, free: int) -> None:
        self.lines, self.done, self.total, self.free = lines, done, total, free
        share = f" ({done / total:.0%} of the file)" if total else ""
        super().__init__(
            f"stopped after {lines:,} lines{share}: only {free / 1e9:.1f} GB of memory was left, and "
            f"reading on would have crashed Iris. Its events are NOT searchable. Give the machine more "
            f"memory (on Windows: .\\wsl.ps1 -Apply, or raise memory in .wslconfig), or split the file, "
            f"then load it again.")


@eventpack.gc_paused()
def _raw_events(sid: str, filename: str, family: str, chunks: Iterable[bytes], total: int, prefix: str,
                first_id: int, progress: Optional[Callable[[int, int], None]]) -> list[Event]:
    out: list[Event] = []
    raws: list[str] = []          # lines read since `out` last grew, and their timestamps
    stamps: list[str] = []
    source = (sid, family, filename)
    n = first_id
    done = 0
    # The ONE thing worth reading out of a line up front. Everything else a parse would produce —
    # fields, entities, severity — costs a per-event dict and a fistful of string objects and can be
    # done later, per source, on demand. A timestamp cannot: without it an event has no place in a
    # time window, a timeline or a burst rule, and no later question can put it there. It is READ,
    # never inferred: a line whose time cannot be recognised keeps ts="".
    #
    # The cache matters more than it looks: an export is mostly runs of lines sharing one second, so
    # this turns the parse into a dict hit for nearly every line after the first of each second.
    ts_cache: dict[str, str] = {}
    # ...and it must be BOUNDED: it holds an entry per distinct second (or per refused stamp), and the
    # runs it exists for are consecutive, so a small window keeps every hit that matters.
    ts_cap = TS_CACHE_MAX
    lead = leading_ts
    # The read stops BEFORE the machine runs out, rather than at it. Past the floor the next
    # allocation is not a MemoryError on this VM: it is SIGSEGV inside the garbage collector, which
    # kills every other loaded source and — because startup re-reads the library — does it again on
    # the next start. Checked every MEMORY_CHECK_EVERY lines; a reading of 0 means "unknown" and
    # never stops a read.
    floor = memory_floor_bytes()
    next_check = MEMORY_CHECK_EVERY
    flush_at = cold.READ_STEP                          # events are made in steps: a big log is never held twice
    every = max(1, int(jobs.PROGRESS_EVERY_RECORDS))   # read once per call, so a test can turn it down
    # ...and a BYTE step as well, because a record count alone never fires on a small file: at
    # 20,000 records a 5,000-line log published nothing at all and its bar read 0 % start to
    # finish. Whichever comes first wins. See jobs.progress_step.
    step = jobs.progress_step(total)
    next_at = step
    pre = prefix or "e"
    for line in _iter_lines(chunks):
        done += len(line) + 1
        if not line.strip():
            continue
        if len(ts_cache) > ts_cap:
            ts_cache.clear()
        if n - first_id >= next_check:
            next_check += MEMORY_CHECK_EVERY
            free = resources.available_bytes()
            if free and free < floor:
                raise OutOfMemoryForSource(n - first_id, done, total, free)
        raws.append(line)          # whole, however long: cutting evidence is not this layer's decision
        stamps.append(lead(line, ts_cache))
        n += 1
        if done >= flush_at:
            flush_at = done + cold.READ_STEP
            out += cold.lines_as_events(source, pre, n - len(raws), raws, stamps, piece=True)
            raws, stamps = [], []
        # the raw phase is fast but not instant on a gigabyte, and a progress bar that only ever reads
        # 0% or 100% is the same "is it hung?" question this whole change exists to answer
        if progress is not None and (done >= next_at or not (n - first_id) % every):
            next_at = done + step
            progress(min(done, total) if total else done, n - first_id)
    out += cold.lines_as_events(source, pre, n - len(raws), raws, stamps, piece=bool(out))
    return out


@dataclass
class EnrichResult:
    """What one enrichment did, in the terms the analyst needs to trust it."""
    sid: str
    ok: bool = False
    raw_events: int = 0
    events: int = 0
    one_to_one: bool = False
    remap: dict[str, str] = field(default_factory=dict)
    lost_citations: list[str] = field(default_factory=list)
    error: str = ""
    took_ms: int = 0


class MergeProgress:
    """What `Store._swap_many` is doing, readable WHILE it does it.

    Deliberately its own small lock and nothing else: `Store.enrichment()` reads this from a request
    thread, and making that wait on the STORE lock (which the merge takes to swap) would freeze the
    status in exactly the window it is worth having.
    """

    # `detecting` is the per-event rule pass over the NEWCOMERS (proportional to the batch); the rest
    # are the merge itself. The pool-wide burst correction runs afterwards in the background
    # and is not a stage of this — it does not hold anything up.
    STAGES = ("detecting", "filtering", "sorting", "curation")

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.active = False
        self.sources = 0        # interpreted sources in this batch
        self.events = 0         # events in the pool being rebuilt
        self.stage = ""
        self.stage_i = 0
        self.started = 0.0

    def start(self, sources: int, events: int, keep_clock: bool = False) -> None:
        with self._lock:
            already = self.active
            self.active = True
            self.sources = max(0, int(sources))
            self.events = max(0, int(events))
            if not (already and keep_clock):
                self.stage = self.STAGES[0]
                self.stage_i = 1
                self.started = time.time()

    def step(self, stage: str, events: int = -1) -> None:
        with self._lock:
            if not self.active:
                return
            self.stage = stage
            if stage in self.STAGES:
                self.stage_i = self.STAGES.index(stage) + 1
            if events >= 0:
                self.events = int(events)

    def finish(self) -> None:
        with self._lock:
            self.active = False
            self.stage = ""
            self.stage_i = 0

    def snapshot(self) -> dict:
        with self._lock:
            if not self.active:
                return {}
            return {"sources": self.sources, "events": self.events, "stage": self.stage,
                    "stageIndex": self.stage_i, "stageCount": len(self.STAGES),
                    "elapsedSec": int(max(0.0, time.time() - self.started))}


MERGE = MergeProgress()

class EnrichQueue:
    """One background worker, one source at a time, oldest first.

    Deliberately serial. Enrichment is the same work the old inline ingest did, and running several at
    once would recreate the problem this whole change exists to fix: the API starving while the machine
    parses. It also yields while the library is still loading (`Store.derived_builds_paused`), for the
    same reason the derived caches do.
    """

    def __init__(self) -> None:
        self._committing = False        # a parsed batch is waiting for its shared merge
        self._q: list[str] = []
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._current: str = ""
        # What the worker is doing, and since when. "queued" with nothing else said is exactly the state
        # the analyst reported: a 16.9 MB file waiting, with no way to see it was waiting on a pool merge
        # that had been running for minutes.
        self._phase: str = "idle"
        self._phase_since: float = time.time()
        self._stop = False
        self._warned_no_worker = False
        self.last: dict[str, EnrichResult] = {}

    # ---------------------------------------------------------------- queue
    def _alive(self) -> bool:
        """Is there a worker that could ever service this queue? Call under `self._lock`."""
        return self._thread is not None and self._thread.is_alive() and not self._stop

    def submit(self, sid: str) -> None:
        with self._lock:
            if sid in self._q or sid == self._current:
                return
            self._q.append(sid)
            orphaned = not self._alive() and not self._warned_no_worker
            if orphaned:
                self._warned_no_worker = True
        self._wake.set()
        if orphaned:
            # A submit with no worker is a source that will sit in the pool as raw lines forever: no
            # timestamps, no fields, no detections, and nothing left that would ever give it any. It
            # used to be completely silent — the only symptom was `drain()` burning its whole timeout.
            log.warning(
                "enrichment queued for source %s but no enrichment worker is running — it will stay "
                "raw until EnrichQueue.start() is called (the FastAPI lifespan normally does this)", sid)

    def wake(self) -> None:
        """What the queue was waiting for may be over: look again now, not at the next timeout."""
        self._wake.set()

    def cancel(self, sid: str) -> bool:
        with self._lock:
            if sid in self._q:
                self._q.remove(sid)
                return True
        return False

    def _set_phase(self, phase: str) -> None:
        with self._lock:
            if self._phase != phase:
                self._phase = phase
                self._phase_since = time.time()

    def status(self) -> dict:
        with self._lock:
            phase = self._phase
            # A queue nobody is servicing is ABANDONED, not busy, and that is a different sentence:
            # those sources will stay raw until someone restarts the worker. `submit()` already logs it;
            # this is the same fact where the analyst can see it.
            if self._q and not self._alive():
                phase = "noWorker"
            return {"running": self._current, "queued": list(self._q),
                    "pending": len(self._q) + (1 if self._current else 0),
                    "phase": phase,
                    "phaseElapsedSec": int(max(0.0, time.time() - self._phase_since)),
                    # A finished batch waiting for its shared merge is REAL work — `_swap_many` is
                    # O(the whole pool), tens of seconds at 16 M events — but the sources in it are
                    # already `enriched`, so nothing in `counts` describes it. Without this the screen
                    # has to choose between naming a file that has finished ("Interpreting
                    # capture20110811" long after it was interpreted) and saying nothing at all.
                    "committing": self._committing}

    def working(self) -> bool:
        """True while a LIVE worker still has phase-2 work to do.

        The live-worker requirement is the whole point. A queue nobody is servicing is abandoned, not
        busy — `submit()` logs a warning for exactly that case — and anything that waits on this
        (`Store.derived_builds_paused`) would otherwise wait forever, leaving the Graph, Timeline and
        Anomalies screens reporting `building` for the rest of the process's life.
        """
        with self._lock:
            return self._alive() and bool(self._q or self._current or self._committing)

    def drain(self, timeout: float = 60.0) -> bool:
        """Block until the queue is empty. Tests only — nothing in a request path may call this.

        A queue with no live worker is ABANDONED, not busy: nothing will ever pop it, so waiting on it
        can only ever cost the full timeout. That is exactly what happened between tests — the FastAPI
        lifespan starts the worker and stops it again, so any test that ingested outside a
        `with TestClient(app)` block left a queue nobody was servicing, and the autouse teardown paid
        30 s for it. Every one of those. The suite went from ~2 min to 68 min.

        So: drop the abandoned entries (they cannot complete, and carrying them into the next test is
        how one test's enrichment lands in the middle of another) and return at once. Callers that
        need the work to actually HAPPEN start the worker first — `tests/conftest.drain_enrichment`
        does, and that path still blocks until the queue is genuinely empty.
        """
        deadline = time.time() + timeout
        while True:
            with self._lock:
                # `_committing` too: a batch that has parsed its sources but not merged them yet is
                # still work in flight, and a caller that treats it as finished races the commit.
                if not self._q and not self._current and not self._committing:
                    return True
                if not self._alive():
                    self._q.clear()
                    return True
            if time.time() >= deadline:
                return False
            time.sleep(0.01)

    def _peel_small(self, first: str, store: "Store") -> list[str]:
        """Take the run of small queued sources (the current one included) for parallel parsing, or nothing
        when together they are too little work to start processes for."""
        try:
            from .graph_parts import workers_by_memory
            from .parsers.parallel import WHOLE_FILE_BYTES, min_parallel_bytes, whole_file_bytes
            width = small_parallel_max()
            cap = min(width, workers_by_memory(width))
        except Exception:
            return []
        if cap < 2:
            return []
        limit = whole_file_bytes()

        def small(sid: str) -> int:
            """Its size, or 0 when it is not one to share out (or was deleted meanwhile)."""
            src = getattr(store, "sources", {}).get(sid)
            ok = src is not None and 0 < src.size < limit and src.enrich in ("queued", "raw", "error")
            return src.size if ok else 0

        out, total = [first], small(first)
        if not total:
            return []
        with self._lock:
            for sid in self._q[:PEEL_MAX - 1]:
                size = small(sid)
                if not size or total + size > cap * WHOLE_FILE_BYTES:
                    break
                out.append(sid)
                total += size
            if len(out) < 2 or total < min_parallel_bytes():
                return []
            del self._q[:len(out) - 1]
        return out

    def _parse_small_parallel(self, sids: list[str], store: "Store", batching) -> None:
        """Parse `sids` in worker processes; commit each in the parent, in completion order."""
        import contextlib
        from concurrent.futures import ProcessPoolExecutor, as_completed
        from multiprocessing import get_context
        from .parsers.parallel import background_worker_init, parse_whole
        tasks = {}
        for sid in sids:
            t = store.enrich_task(sid)
            if t is not None:
                tasks[sid] = t
                self.last.pop(sid, None)      # an earlier run's result would hide that this one never ran
        if not tasks:
            return
        with self._lock:
            self._committing = True
        self._set_phase("parsing")
        try:
            width = small_parallel_max()
            pool = ProcessPoolExecutor(max_workers=min(len(tasks), width),
                                       mp_context=get_context("spawn"), initializer=background_worker_init)
        except Exception as exc:
            log.warning("parallel enrichment unavailable (%s); parsing one at a time", exc)
            with (batching() if batching else contextlib.nullcontext()):
                for sid in tasks:
                    self.last[sid] = store.enrich_source(sid)
            with self._lock:
                self._committing = False
            return
        t0 = time.time()
        try:
            futs = {pool.submit(parse_whole, *t): sid for sid, t in tasks.items()}
            with (batching() if batching else contextlib.nullcontext()):
                for fut in as_completed(futs):
                    sid = futs[fut]
                    with self._lock:
                        self._current = sid
                    try:
                        batches = fut.result()
                    except Exception as exc:          # a worker failed on this file: parse it here
                        log.warning("parallel parse of %s failed (%s); parsing in-process", sid, exc)
                        batches = None
                    try:
                        self.last[sid] = store.enrich_source(sid, batches=batches)
                    except Exception as exc:  # one bad file must not lose the batch
                        msg = f"{type(exc).__name__}: {exc}"
                        self.last[sid] = EnrichResult(sid=sid, ok=False, error=msg)
                        # NOTHING may leave a source at `enriching` (see the module docstring): it is
                        # never re-queued, the banner counts it forever. Fail it properly — retryable.
                        fail = getattr(store, "enrich_failed", None)
                        if fail is not None:
                            fail(sid, msg)
        finally:
            pool.shutdown(wait=True)
            with self._lock:
                self._current = ""
                self._committing = False
            self._set_phase("idle")
            # A submit that raised, or a commit that never ran, leaves the OTHER peeled sources at
            # `enriching` with nothing in flight. Fail every one that did not get a result.
            fail = getattr(store, "enrich_failed", None)
            for s in tasks:
                if self.last.get(s) is None:
                    msg = "parallel enrichment did not complete for this file (retry with Enrich)"
                    self.last[s] = EnrichResult(sid=s, ok=False, error=msg)
                    if fail is not None:
                        fail(s, msg)
            res = [self.last.get(s) for s in tasks]
            ok = sum(1 for r in res if r is not None and r.ok)
            bad = [f"{r.sid}: {r.error}" for r in res if r is not None and not r.ok]
            print(f"[iris] enrichment: parsed {len(tasks)} small sources in parallel "
                  f"({min(len(tasks), width)} workers, {time.time() - t0:.1f}s; "
                  f"{ok} committed{', ' + '; '.join(bad) if bad else ''})", flush=True)

    # --------------------------------------------------------------- worker
    def start(self, store: "Store") -> None:
        if self._thread and self._thread.is_alive():
            if not self._stop:
                return
            # A stop() is in flight and the old worker has not noticed yet. Clearing `_stop` and
            # returning here would leave the queue looking live while that thread exits — the drain
            # would then wait for a worker that is already gone. Let it finish, then replace it.
            self._wake.set()
            self._thread.join(timeout=5.0)
        self._stop = False
        self._warned_no_worker = False
        self._committing = False
        self._thread = threading.Thread(target=self._run, args=(store,), name="iris-enrich", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop = True
        self._wake.set()

    def _run(self, store: "Store") -> None:
        while not self._stop:
            with self._lock:
                sid = self._q.pop(0) if self._q else ""
                self._current = sid
            if not sid:
                self._set_phase("idle")
                self._wake.wait(timeout=1.0)
                self._wake.clear()
                continue
            try:
                if store.pool_loading or getattr(store, "bulk_loads", 0):
                    # A load is still running; put it back and wait rather than competing with it.
                    # This asks `pool_loading` DIRECTLY and must keep doing so: `derived_builds_paused()`
                    # now also covers this queue, so calling it here would make the worker yield to
                    # itself forever and nothing would ever be enriched.
                    with self._lock:
                        self._q.append(sid)
                        self._current = ""
                    self._set_phase("waitingForPool")
                    self._wake.wait(timeout=2.0)
                    self._wake.clear()
                    continue
                # One MERGE for a run of sources, not one per source. `_swap_many` is O(the whole
                # pool) whatever changed, so on a large workspace it dominated: ~45 s per source, and
                # a queue of forty small files took half an hour with almost no time spent parsing.
                # The batch is bounded two ways — a count and a wall clock — because the sources only
                # become searchable when it commits, and an analyst watching the queue should see it
                # move rather than jump once at the end.
                # `nullcontext` when the store cannot batch: the queue drives whatever store it was
                # given, and a store without the batch API simply commits per source as it always did.
                # Only batch when there is something to batch WITH. A lone source gains nothing from
                # a deferred merge and pays for it: its events reach the pool one step later, which
                # widens the window in which a search (or a caller reading the case straight after an
                # upload) still sees the raw lines. Batching is for a QUEUE — that is where the
                # O(pool) merge is being amortised.
                with self._lock:
                    more_waiting = bool(self._q)
                batching = getattr(store, "enrich_batch", None) if more_waiting else None
                # Many SMALL files waiting: parse them side by side in worker processes and commit each
                # as it lands. The parse is pure-Python and GIL-bound, so on one worker a queue of
                # forty one-second files took forty seconds a core; across processes it takes about
                # forty divided by the workers the machine can hold.
                small = self._peel_small(sid, store) if more_waiting else []
                if small:
                    self._parse_small_parallel(small, store, batching)
                    continue
                pending = getattr(store, "enrich_batch_size", None)
                # A batch holds finished parses that are NOT in the pool yet, and the inner loop
                # clears `_current` as soon as the queue runs dry — so without this flag `working()`
                # and `drain()` can both say "done" while the commit is still to come. Anything that
                # acts on that answer (a test that wipes memory, `derived_builds_paused` releasing,
                # the post-run index warm) then races the commit, and the events it was holding are
                # dropped on the floor.
                with self._lock:
                    self._committing = True
                with (batching() if batching else contextlib.nullcontext()):
                    self._set_phase("parsing")
                    self.last[sid] = store.enrich_source(sid)
                    started = time.time()
                    while (pending is not None and pending() and pending() < BATCH_MAX
                           and (time.time() - started) < BATCH_SECONDS):
                        with self._lock:
                            nxt = self._q.pop(0) if self._q else ""
                            self._current = nxt
                        if not nxt:
                            break
                        if store.pool_loading or getattr(store, "bulk_loads", 0) or self._stop:
                            with self._lock:
                                self._q.insert(0, nxt)
                                self._current = ""
                            break
                        try:
                            self._set_phase("parsing")
                            self.last[nxt] = store.enrich_source(nxt)
                        except Exception as exc:   # one bad file must not lose the whole batch
                            msg = f"{type(exc).__name__}: {exc}"
                            self.last[nxt] = EnrichResult(sid=nxt, ok=False, error=msg)
                            # ...and must not stay at `enriching` either — the outer handler only
                            # ever failed the FIRST source of the batch
                            fail = getattr(store, "enrich_failed", None)
                            if fail is not None:
                                fail(nxt, msg)
            except Exception as exc:  # a bad file may never take the worker down
                # ...but it must never be SILENT either: an exception here left four sources at
                # `enriching` with nothing in flight and no message anywhere. Log the traceback and
                # fail the source properly so the state is retryable and visible.
                log.exception("enrichment of %s failed", sid)
                msg = f"{type(exc).__name__}: {exc}"
                self.last[sid] = EnrichResult(sid=sid, ok=False, error=msg)
                fail = getattr(store, "enrich_failed", None)
                if fail is not None:
                    fail(sid, msg)
            finally:
                with self._lock:
                    self._current = ""
                    self._committing = False
                    drained = not self._q
                # The batch (and its merge) is over. Anything still queued is now waiting on the worker
                # itself rather than on work in flight, and the phase has to say so or the next source
                # looks like it is being interpreted when nothing is.
                self._set_phase("idle")
                if drained:
                    # The storm is over: this is the ONE index warm that matters. Every bump during the
                    # run skipped it (Store.warm_search_async), because a ~75 s pure-Python rebuild that
                    # is discarded on the next source's bump is what starves the GIL and makes every
                    # other request slow. Failing here must never take the worker down — a search will
                    # warm it too.
                    #
                    # It lives INSIDE this `finally` because the batch has more than one way out and
                    # they must all reach it. It used to sit after the try/finally, which the parallel
                    # small-source path never reached: `_parse_small_parallel` is followed by
                    # `continue`, and `continue` runs the `finally` and then goes straight back to the
                    # top of the loop, skipping everything after it. A library of many small files is
                    # peeled by `_peel_small` and drains through exactly that path, so the compensating
                    # warm this whole design leans on never fired — the index stayed stale after a run
                    # that may have taken hours, and the analyst's next search paid the scan path
                    # (35-45 s per query at 11 M events) before anything rebuilt it. Every `continue`
                    # in this loop is therefore safe by construction now, including the `pool_loading`
                    # one: that path puts its source back on the queue, so `drained` is False.
                    try:
                        store.warm_search_async()
                    except Exception:
                        log.debug("post-enrichment index warm failed", exc_info=True)


# How much phase-2 work shares one pool merge. Bounded by BOTH a count and a wall clock: the merge is
# what the batch exists to amortise, but nothing in the batch is searchable until it commits, so a
# long batch trades one kind of waiting for another.
BATCH_MAX = 25
BATCH_SECONDS = 30.0
PEEL_MAX = 100          # small files parsed side by side for one merge
# Small sources are parsed in PARALLEL processes (one file per worker) and committed here in order.
# Big ones keep the chunked pool. Bound is the memory-aware worker count, never more than this.
PARALLEL_SMALL_MAX = 6


def small_parallel_max() -> int:
    """Workers for the small-source parallel parse: `resources.profile().enrichWorkers` (cores, memory
    and the IRIS_ENRICH_WORKERS pin), never more than HARD_MAX. The constant above is the fallback."""
    try:
        from .resources import profile
        return max(1, profile().enrichWorkers)
    except Exception:
        return PARALLEL_SMALL_MAX

QUEUE = EnrichQueue()
