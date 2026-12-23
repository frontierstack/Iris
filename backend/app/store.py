"""In-memory WORKSPACE store: parsed sources, normalized events, and the optional active case.

The event pool is NOT owned by a case. It holds two kinds of source:

  * origin='case'    — uploaded into (or attached to) the active case; bytes live in cases/<id>/uploads/
  * origin='library' — staged in $IRIS_DATA_DIR/library/, belonging to NO case; they survive every case
                       delete and every case switch

Search, timeline, detections, the entity graph, IOC extraction and event detail all read the whole pool,
so analysis works with zero cases on disk. A case adds curation on top: the case set, notes, manual IOCs,
accepted graph links, findings and the report.
"""
from __future__ import annotations

import hashlib
import io

import json
import os
import re
import shutil
import sys
import threading
import time
import traceback
import uuid
from collections import Counter, OrderedDict, defaultdict, deque
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional

import numpy as np

from . import config, enrich, metrics, pool, pool_store, resources
from .detect import RULES, run_rules
from .exclusions import EXCLUSIONS
from .rules import RULES_STORE
from .models import (Case, CaseEnrichment, CaseNote, CaseSetEntry, CaseSnapshot, EnrichActivity, EnrichCounts, Event,
                     ParseProgressInfo, PoolFileProgress, PoolProgress, PoolSkip, Posture, QueueItem,
                     Source, max_sev)
from .pool import epochs as _epochs, iso_to_epoch as _iso_to_epoch, sort_events as _sort_events
from .normalize import to_iso   # the per-record normalization itself lives in parsers/parallel.py
from .parsers import archives
from .parsers.base import BaseParser, ParsedEvent
from .parsers.delimited import DelimitedParser
from .parsers.parallel import LogFile
from .parsers.registry import fingerprint, state_for

SYNC_LIMIT = 50 * 1024 * 1024
# How much of a file the SNIFFER is shown when the bytes are being streamed rather than held. Every
# fingerprint rule reads a magic number, an extension or the first few lines; `probe_upload` has always
# passed a 2 MB prefix for the same reason. Reading a 1.9 GB capture to decide it is a pcap is exactly
# the cost the streaming path exists to remove.
SNIFF_HEAD_BYTES = 2 * 1024 * 1024
# Line-oriented text families that can be shown RAW before they are parsed (see app/enrich.py). A parser
# marked `chunkable` already qualifies by definition — it can be split on newlines — and these are the
# line formats that are not chunkable for other reasons. Anything binary or container-shaped is absent on
# purpose: it has no readable raw form, so a raw-first import of it would import nothing.
_RAW_FIRST_FAMILIES = {"text", "syslog", "nginx", "delimited", "csv", "jsonl", "json"}


def settings_auto_enrich() -> bool:
    """Should an ingested source be queued for enrichment automatically?

    Default yes: raw-first is about WHEN the interpretation happens, not about doing without it. Turning
    it off makes enrichment strictly on demand, per source, which is the mode for someone who only wants
    grep over raw lines.
    """
    try:
        return bool(getattr(config.get_settings().ingest, "autoEnrich", True))
    except Exception:
        return True
# During a bulk (library) load, parsed events are merged into the pool in batches of this many, not once
# per file: every merge is a sort + full reindex of the WHOLE pool, so per-file merges were quadratic in
# the number of files and an allocation storm (34 files -> 34 rebuilds of a 1.3 M-entry dict). A batch
# still lands within a file or two, so search fills in as the load runs.
BULK_FLUSH_EVENTS = 250_000
# Total staged bytes the STARTUP path is allowed to parse inline. The case-less pool has no size ceiling —
# a real library held 589 MB across ~40 files — and cases.startup() runs inside the FastAPI lifespan, so
# parsing it there kept /api/health from ever answering. Anything above this loads in a background thread
# and the API comes up immediately; `Case.poolLoading` / `poolPending` say it is still filling.
LIBRARY_SYNC_LIMIT = 8 * 1024 * 1024
# A LAST-RESORT default, used only when the workspace is empty and there is nothing to measure.
#
# The old value, 50, was quoted at the analyst about every file regardless of what was in it, and it
# lied by 2.3x on the one that mattered: "1149 MB needs 57.5 GB". The cost is not a property of Iris,
# it is a property of the LOG. Measured on this machine after the slotted-Event work, on the analyst's
# own DNS_Logs.csv (a 67 MB slice, 582,530 rows, process RSS delta):
#
#     raw (phase 1 — in the pool and searchable at once)   462 B/event    4.0x source bytes
#     enriched (phase 2 — 10 parsed columns per row)     ~1513 B/event   ~9-13x source bytes
#
# and on a 124-byte synthetic DNS line with no parsed fields, 409 B/event / 3.1x. That spread IS the
# point: `Store.pool_bytes_per_source_byte()` measures the live pool rather than guessing, and says
# whether the number it returns was measured. This constant only fills in for an empty workspace, and
# sits at the top of the observed range because over-quoting an empty workspace is a warning while
# under-quoting it is an OOM kill.
POOL_BYTES_PER_SOURCE_BYTE = 16


def _obj_bytes(x: object) -> int:
    """`sys.getsizeof` rounded up to CPython's 16-byte allocation quantum."""
    return (sys.getsizeof(x) + 15) & ~15


def _str_bytes(s: str) -> int:
    """A string's cost, PER EVENT. Empty and single-character strings are CPython singletons (the
    latin-1 cache), so a column full of `-` costs nothing per row — counting it was most of why the
    first version of this estimator overshot the real RSS by half on a 10-column DNS CSV."""
    return _obj_bytes(s) if len(s) > 1 else 0


# The fixed per-event cost of being IN THE POOL, not just of existing: the slotted object with shared
# empty containers, its slot in `Store.events`, its `event_index` entry (dict table ~27 B + the int
# value ~32 B) and its slot in the float64 `Store.ts` array.
_EVENT_BASE_BYTES = _obj_bytes(Event(id="x", raw="y")) + 8 + 27 + 32 + 8
# A models.Detection is a small pydantic model; events carrying one are a minority, so a flat figure is
# enough and avoids walking pydantic internals per event.
_DETECTION_BYTES = 400


def event_bytes(e: Event) -> int:
    """Bytes of RAM one pooled `Event` retains — counted, not assumed.

    Only what the event OWNS is counted, because only that scales with the event count:

      * `source` / `file` / `sourceId` are ONE string per source, shared by every one of its events;
      * `msg` is the same object as `raw` wherever it was derived from it (see models.Event);
      * `fields` KEYS are the parser's header — one set of strings per source, not per row. The caller
        (`Store.pool_bytes_per_source_byte`) adds them once, which is why they are skipped here;
      * empty and one-character values are interpreter singletons (`_str_bytes`).

    Validated against process RSS on the analyst's own DNS_Logs.csv (67 MB, 582,530 rows): 454 B/event
    calculated vs 459 measured raw, and 1,435 vs 1,514 once enriched with 10 parsed columns.
    """
    n = _EVENT_BASE_BYTES + _str_bytes(e.raw) + _str_bytes(e.id)
    m = e._msg
    if m is not None and m is not e.raw:
        n += _str_bytes(m)
    n += _str_bytes(e.ts) + _str_bytes(e.host) + _str_bytes(e.user)
    f = e.fields
    if f:
        n += _obj_bytes(f) + sum(_str_bytes(v) for v in f.values())
    ents = e.entities
    if ents:
        n += _obj_bytes(ents) + sum(_str_bytes(x) for x in ents)
    dets = e.detections
    if dets:
        n += _obj_bytes(dets) + _DETECTION_BYTES * len(dets)
    return n


# How many events a ratio measurement walks. Strided across the whole pool so it is not a picture of
# whichever source happens to be first.
POOL_RATIO_SAMPLE = 20_000
UTC = timezone.utc


def pool_budget_bytes() -> int:
    """How many bytes of staged log the pool may load at startup. **0 = unlimited, and that is the
    default.**

    There used to be a machine-derived cap here (40 % of RAM / the measured cost per source byte), and it
    silently left the two largest files of a 61-file library out of the pool. The analyst's judgement,
    which is the right one: *"there should be no budget limit — data gets uploaded, it becomes
    searchable."* A file that was uploaded as evidence and is not in search is worse than a slow or
    memory-hungry Iris, because nothing about a search tells you it was answered over part of the
    corpus. Everything staged is loaded.

    `IRIS_POOL_MAX_MB` still sets a cap for anyone who deliberately wants one (a shared box, a small VM);
    unset means no limit at all.
    """
    env = os.environ.get("IRIS_POOL_MAX_MB", "").strip()
    if env:
        try:
            return max(0, int(float(env) * 1024 * 1024))
        except ValueError:
            pass
    return 0


# Below this, a file is never refused for memory: the check exists for the handful of files that can
# take the process down, and a library of small logs must not turn into a wall of skip notices.
_MEMORY_CHECK_MIN = 64 << 20


def pool_headroom_bytes() -> int:
    """Bytes of source log this machine can still afford to hold as Events, RIGHT NOW.

    The budget above is a static per-machine guess; this is the live figure, and it is what an explicit
    "load it anyway" is checked against. Honest refusal beats an OOM kill that takes the whole workspace
    (and every other loaded source) with it.

    The cost per source byte is MEASURED on the pool that is already loaded (see
    `Store.pool_bytes_per_source_byte`) and only falls back to the constant on an empty workspace.
    """
    try:
        import psutil
        return max(0, int(psutil.virtual_memory().available * 0.8 / STORE.pool_bytes_per_source_byte()[0]))
    except Exception:
        return 0


# --------------------------------------------------------------------------- how much LOG a file holds
# Bytes on disk are not bytes of log. A 549 MB `conn.log.gz` is 2.7 GB of Zeek lines, and the memory
# check below was handed the 549: it judged the file a fifth of its real size, let it load, and the
# process died. These are the sizes the pool will actually have to hold.
_COMPRESSED_GUESS = 6     # bz2 / xz carry no cheap size field; a text log compresses about this much


def _zstd_content_size(path: Path) -> int:
    """What the first frame of a .zst says it holds (RFC 8878, 3.1.1.1), 0 when it does not say."""
    with open(path, "rb") as fh:
        head = fh.read(18)
    if head[:4] != b"\x28\xb5\x2f\xfd" or len(head) < 6:
        return 0
    flags = head[4]
    single = flags >> 5 & 1                 # one segment: no window size, and a size is always written
    at = 6 - single + (0, 1, 2, 4)[flags & 3]
    width = (single, 2, 4, 8)[flags >> 6]
    return int.from_bytes(head[at:at + width], "little") + (256 if width == 2 else 0)


def source_bytes_estimate(path: Path) -> int:
    """Bytes of LOG in a staged file: uncompressed for .gz (its trailer), .zst (its header) and .zip (its
    directory), a conservative multiple for .bz2/.xz, the file size for everything else. Never below the
    size on disk, and never raises — an unreadable file is the caller's to report."""
    try:
        size = path.stat().st_size
    except OSError:
        return 0
    low = path.name.lower()
    try:
        if low.endswith((".gz", ".tgz")) and size >= 18:
            with open(path, "rb") as fh:
                fh.seek(-4, 2)
                isize = int.from_bytes(fh.read(4), "little")
            # ISIZE is the length modulo 2**32: a multi-gigabyte log wraps. Text compresses, so the
            # real length is at least the compressed one — add whole wraps until it is.
            for _ in range(64):
                if isize >= size:
                    break
                isize += 1 << 32
            return max(size, isize)
        if low.endswith(".zip"):
            import zipfile
            with zipfile.ZipFile(path) as zf:
                return max(size, sum(i.file_size for i in zf.infolist()))
        if low.endswith(".zst"):
            said = _zstd_content_size(path)
            return said if said >= size else size * _COMPRESSED_GUESS     # less than the file: there are more frames
        if low.endswith((".bz2", ".xz", ".tbz2", ".txz")):
            return size * _COMPRESSED_GUESS
    except Exception:  # noqa: BLE001 — an estimate may never fail a load
        pass
    return size


# --------------------------------------------------------------------------- the crash-loop guard
# Startup re-reads every staged library file. A file whose read KILLS the process (SIGSEGV when the VM
# runs out — it is not a catchable MemoryError) was therefore read again on the next start, killed it
# again, and so on: "conn.log.gz keeps restarting and not finishing", with a 15 GB crash dump in the
# host's temp directory per round. The guard is a small file naming the library file being read; it
# is written BEFORE the read and removed after, so it only survives a process that died mid-read.
# After CRASH_SKIP_AFTER such deaths the file is skipped (reason 'memory', with "Load anyway"), and an
# explicit Load anyway re-arms it — the analyst's request outranks the guess, and if it dies again the
# next start is protected again.
CRASH_SKIP_AFTER = 2


def _guard_path() -> Path:
    return config.DATA_DIR / "cache" / "pool-loading.json"


def guard_read() -> dict[str, int]:
    try:
        raw = json.loads(_guard_path().read_text(encoding="utf-8"))
        return {str(k): int(v) for k, v in raw.items()} if isinstance(raw, dict) else {}
    except (OSError, ValueError, TypeError):
        return {}


def _guard_write(state: dict[str, int]) -> None:
    path = _guard_path()
    try:
        if not state:
            path.unlink(missing_ok=True)
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
        tmp.write_text(json.dumps(state), encoding="utf-8")
        tmp.replace(path)
    except OSError as exc:
        print(f"[iris] could not update the pool-load guard: {config.safe_os_error(exc)}")


def guard_begin(name: str, *, reset: bool = False) -> int:
    """About to read `name`: count the attempt BEFORE it can kill the process. Returns the count."""
    state = guard_read()
    state[name] = 1 if reset else state.get(name, 0) + 1
    _guard_write(state)
    return state[name]


def guard_end(name: str) -> None:
    """`name` was read to the end (or failed in Python, which the process survived)."""
    state = guard_read()
    if state.pop(name, None) is not None:
        _guard_write(state)


def guard_mark(name: str) -> None:
    """Skip `name` from the next start on, without waiting for a second death."""
    state = guard_read()
    state[name] = max(state.get(name, 0), CRASH_SKIP_AFTER)
    _guard_write(state)


def _plain_name(name: str) -> str:
    """A file name as staging writes it on disk."""
    return re.sub(r"[^A-Za-z0-9._-]", "_", name)


def _member_ref(own: str, name: str) -> str:
    """`<container>!<path inside it>`, the shape `archives.read_member` takes. It drops everything up to
    the first `!`, so a container whose own name holds one is written without it."""
    if "!" not in own:
        return name if "!" in name else f"{own}!{name}"
    payload = archives.single_payload_name(own)
    for head in (own, payload):
        if name.startswith(f"{head}!"):
            name = name[len(head) + 1:]
            break
    return f"{own.replace('!', '_')}!{name.replace('!', '_') if name == payload else name}"


def _under_data_dir(path: Path) -> bool:
    """True when `path` resolves inside $IRIS_DATA_DIR. Used to decide whether a path READ OUT OF
    case.json may be opened as-is; a stray or planted absolute path is resolved by basename instead."""
    try:
        return config.DATA_DIR.resolve() in path.resolve().parents
    except (OSError, ValueError):
        return False


def _wipe_tree(path: Path) -> int:
    """Delete a whole directory tree, returning how many FILES it held. Missing tree = 0."""
    n = 0
    try:
        for p in path.rglob("*"):
            if p.is_file():
                n += 1
    except OSError:
        pass
    shutil.rmtree(path, ignore_errors=True)
    return n


FAMILY_HINTS = {
    "delimited": ("firewall.edge", ("fw", "firewall", "pipe", "flow", "pan", "asa", "fortigate")),
}


def raw_hash(raw: str) -> str:
    """A stable fingerprint of one log line — the anchor a curated entry keeps.

    sha1 truncated to 16 hex: short enough to sit in case.json for thousands of entries, wide enough
    that two DIFFERENT lines colliding is not a practical concern, and it never stores the line twice.
    """
    if not raw:
        return ""
    return hashlib.sha1(raw.encode("utf-8", "replace")).hexdigest()[:16]


def _why(exc: BaseException, name: str) -> str:
    """What an ERROR source shows. `str(MemoryError())` is empty, so it named nothing at all."""
    if isinstance(exc, MemoryError):
        return (f"{name} did not fit in the memory that is free, so it is not loaded. Free some memory "
                f"or give Iris more, then load it again.")
    return f"{type(exc).__name__}: {exc}"


class Store:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.case_id = "CASE-0001"
        # A PENDING case has an id reserved but nothing on disk: no folder, no case.json, and it is not
        # listed by /api/cases. It exists so the UI always has something to render after the last case is
        # deleted, without resurrecting a phantom "Untitled case" the analyst never asked for. Any real
        # write (ingest, rename, note) materialises it — see _materialise().
        self.pending = False
        self.name = "Untitled case"
        # one-paragraph description of the investigation. Analyst-editable; also what the AI
        # investigator's update_case tool sets. Persisted in case.json alongside the name.
        self.summary = ""
        self.analyst = config.get_settings().analyst
        self.created_at = datetime.now(UTC)
        self.sources: dict[str, Source] = {}
        self.source_paths: dict[str, Path] = {}
        # sid -> the member's provenance path INSIDE its container ("bundle.zip!var/log/auth.log"),
        # for the sources whose `source_paths` entry is a container rather than their own bytes. That
        # only happens for a library-staged archive, where every member shares the one staged file —
        # and it is exactly what made phase 2 re-read the ARCHIVE and replace a parsed syslog member
        # with lines of decoded zip binary, reporting the source `enriched` afterwards. Absent means
        # the path IS the source; `source_bytes()` is the one place that has to know the difference.
        self.source_member: dict[str, str] = {}
        # case.json entries whose file could not be read back on restore, kept word for word: written
        # out again as they were, so the source comes back the day its file does
        self.source_unread: dict[str, dict[str, Any]] = {}
        self.source_parsers: dict[str, BaseParser] = {}
        self.source_order: list[str] = []
        # sid -> 'case' | 'library'. A library source belongs to no case: it is parsed into the pool but
        # is never written into case.json and is never dropped when the active case changes.
        self.source_origin: dict[str, str] = {}
        # sid -> the on-disk name in $IRIS_DATA_DIR/library/ this source came from. Kept after a source is
        # ATTACHED to a case (origin flips to 'case'), because it is the only thing that stops
        # restore_library() re-parsing the same bytes a second time into the same pool.
        self.source_library: dict[str, str] = {}
        # sid -> stable event-id prefix. "" keeps the legacy global counter (e1, e2, …) so case ids that
        # are already persisted in case.json case sets never move. Library sources use "l<sid>", which is
        # derived from the file name, so their event ids survive a restart AND an attach.
        self.source_prefix: dict[str, str] = {}
        self.events: list[Event] = []
        self.event_index: Mapping[str, int] = pool.IdIndex()     # id -> position in `events`
        self.ts: np.ndarray = np.zeros(0, dtype=np.float64)
        # curated events that ARE the case (replaces pins). Ordered by insertion; keyed by event id.
        self.case_set: "OrderedDict[str, CaseSetEntry]" = OrderedDict()
        self.notes: list[CaseNote] = []
        # indicators the analyst entered by hand; extracted ones are derived from events each time
        self.manual_iocs: list[dict[str, str]] = []
        self.skews: dict[str, float] = {}
        # sid -> events of that source that carry a `parse_error` field. Kept per source so parse
        # COVERAGE (a headline number on /api/case) is a sum over ~60 sources instead of a scan of
        # millions of events on every poll — that scan, under the store lock, was a big part of why the
        # endpoint took 15 s during ingest.
        self.source_parse_errors: dict[str, int] = {}
        # sid -> case-set event ids this source's phase 2 could not carry over AND that re-anchoring
        # could not heal. `_swap_many` already worked this out — it is what decides to KEEP the entry
        # instead of dropping it — and then threw it away into `EnrichResult.lost_citations`, which
        # nothing in the tree ever read. A curated timeline entry that quietly stops resolving is the
        # silent-omission failure refused everywhere else here, so it is reported on the source that
        # dropped it, on the row `GET /api/case` already builds (`Source.lostCitations`).
        # In memory only: it describes the LAST phase-2 merge against the case set as it is now, and a
        # restart must not replay a warning about curation that has since been re-anchored or removed.
        self.source_lost_citations: dict[str, list[str]] = {}
        self.unmapped_fields = 0
        self.rules_fired = 0
        self._rule_hits: dict[str, int] = {}      # see rule_hit_counts()
        self._rule_hits_version = -1
        self._snapshot: Optional[CaseSnapshot] = None      # see snapshot()
        self._snapshot_key: tuple = ()
        # background detection refresh after a delete (see _refresh_detections_async)
        self._detect_busy = False
        self._detect_again = False
        # Serialises detection PASSES against each other without holding the store lock. run_rules
        # mutates `Event.detections` in place, so two concurrent passes would double every hit — but the
        # pass is O(pool) (~10 s at 1.2 M events) and holding `self.lock` for it blocked /api/case, every
        # delete and every write for the duration: that was the 4.9 s stall measured on `/api/case` at
        # the start of an ingest. Readers never needed the lock for this; only other passes do.
        self._detect_lock = threading.Lock()
        # save_meta() serialisation. It builds `meta` under `self.lock` and then writes the file
        # OUTSIDE it (the write must not hold the store lock), so two concurrent saves could land in
        # the opposite order to the one they were built in and the OLDER snapshot would win —
        # silently reverting case.json to a state before the edit that triggered the newer save.
        # That is not theoretical: every `bump()` calls save_meta, and the enrichment worker bumps
        # once per source it finishes, so a background save routinely overlaps a case-set / note /
        # IOC write on a request thread. `_meta_seq` stamps each build, `_meta_written` records the
        # newest stamp that has actually reached disk, and a save carrying an older stamp is dropped.
        # A counter rather than one big lock because callers may already hold `self.lock` here, and
        # taking a second lock underneath it while another thread takes them the other way round is
        # how this would deadlock instead.
        self._meta_seq = 0
        self._meta_written: dict[str, int] = {}
        self._meta_write_lock = threading.Lock()
        self.version = 0
        # The correlation analysis and the typed graph are NOT cached on the store any more: they live in
        # derived.AsyncCache (correlate.ANALYSIS_CACHE / graph.GRAPH_CACHE), keyed on `version` +
        # `case_set_rev`, built in the background. See the "derived structures" section below.
        # Bumped on every case-set mutation, so a scope='case' key changes even when an edit leaves the
        # set the same SIZE (relabelling one entry used to leave a stale case analysis behind).
        self.case_set_rev = 0
        # cached distinct-entity count for /api/case (see _entity_count)
        self._entities_count = 0
        self._entities_version = -1
        self._entities_busy = False
        # measured RAM-per-source-byte for THIS pool (see pool_bytes_per_source_byte), cached per version
        self._pool_ratio: Optional[tuple[float, bool]] = None
        self._pool_ratio_version = -1
        # links accepted from the AI reviewer or drawn by hand - persisted in case.json
        self.graph_links: list[dict[str, Any]] = []
        # Nodes the ANALYST or the AGENT put on the graph, as opposed to the ones extraction found.
        # A raw-first workspace extracts nothing at all, so without these an investigation graph could
        # not be drawn: `add_graph_link` had to refuse every endpoint because no node existed to name.
        # Same shape and same lifecycle as `graph_links` — persisted in case.json, overlaid per request,
        # never part of the built structure.
        self.graph_nodes: list[dict[str, Any]] = []
        # AUTHORED EVENT LINKS: "these two timeline events are related, and here is why" — drawn by the
        # analyst or the assistant between two case-set events (either may come from a different log).
        # Persisted in case.json like `graph_links`, and for the same reason: what someone CONCLUDED,
        # kept apart from what the logs say. The replay draws them dashed and lets them outrank an
        # inferred link for the same pair. {id, source, target, verb, kind, why, ai, runId, createdAt}
        self.event_links: list[dict[str, Any]] = []
        # Charts Iris computed for this case (app/charts.py) — persisted in case.json like the graph
        # links, and for the same reason: they are what someone CONCLUDED from the evidence, not part
        # of the evidence. Each one carries the queries it was built from, so it can be re-derived.
        self.charts: list[dict[str, Any]] = []
        self._event_seq = 0
        # True while `activate` has cleared memory and not yet read the new case back off disk. A
        # save_meta() landing in that window writes an EMPTY case over a real one — see save_meta.
        self._switching = False
        # sid -> the number its first event id was assigned from. See `_assign_ids`; persisted so a
        # reload reproduces the ids a case set already cites.
        self.source_id_base: dict[str, int] = {}
        # sid -> the highest number ever given to a line of this library source; see `_hand_back_ids`
        self._id_top: dict[str, int] = {}
        self._library_loading = self._library_again = False      # see load_library
        self._landing = threading.local()   # .rev: the catalogue this thread checked its new events with
        self._remapping: dict[str, tuple[list[str], list[Optional[str]]]] = {}   # ids and lines before a remap
        self._library_reading: set[str] = set()     # staged files a thread is reading into the pool
        # >0 while a BULK load (restore / library restore) is running: per-source detection re-runs and
        # index warms are suppressed, because both are O(whole pool) and doing them once per file made
        # restoring 40 library files quadratic (100% CPU for minutes with the API still unreachable).
        # Bulk mode belongs to the THREAD that opened it, not to the store. It was a shared
        # counter, so an upload arriving while the background library load held it was buffered into
        # `_pending` with the load's own events and stayed invisible until the load ended — minutes
        # to hours on a 1.76 GB library. The Sources row said READY with N events the whole time,
        # while search, the timeline, the entity graph and every citation returned nothing for that
        # file: the silent-omission failure this project refuses everywhere else. The three callers
        # (`restore`, `restore_library`, `load_pool_file`) all do their work inline on the thread that
        # opens the context, so scoping it to that thread changes nothing for them and makes an
        # upload behave exactly like an upload.
        self._bulk_local = threading.local()
        # (file, rawHash) -> how many events that FILE held when a re-anchor scan last failed to find
        # it. An anchor whose line is genuinely gone — a curated CSV header that phase 2 correctly
        # drops, a line edited out of a re-uploaded file — can never be found, and treating it as
        # drift meant a full O(pool) scan on EVERY merge for ever, holding the store lock. A scan is
        # only worth repeating once that file has more events than it did when the scan failed.
        self._anchor_misses: dict[tuple[str, str], int] = {}
        # Events parsed during a bulk load that have not been merged into the pool yet, and the sources
        # they came from. See _append_events: 34 files used to mean 34 sorts + reindexes of the whole,
        # growing pool. They are merged in batches of BULK_FLUSH_EVENTS or at the end of the load.
        self._pending: list[Event] = []
        # open batch of finished phase-2 parses waiting for one shared merge (enrich_batch)
        self._enrich_batch: Optional[list[dict]] = None
        # raw library sources waiting to be written to the parsed-pool cache (_cache_raw_later)
        self._raw_cache_lock = threading.Lock()
        self._raw_cache_queue: deque[tuple[Source, list[Event], str]] = deque()
        self._raw_cache_thread: Optional[threading.Thread] = None
        self._pending_lock = threading.Lock()
        # bulk loads running on any thread. Phase 2 waits for them: a source still in `_pending` has no
        # ids in the pool to hand back, so it would be given new ones and every citation would move.
        self.bulk_loads = 0
        # Set by `_merge_into_pool` when a merge left the already-indexed positions untouched, and
        # consumed ONCE by `bump()`. None means "invalidate the search index", which is what every
        # other mutation gets by default — see search.note_append for why that default is the safe
        # one and this hint is the exception.
        self._append_hint: Optional[int] = None
        # background pool load progress — surfaced as Case.poolLoading / poolPending / poolLoaded so the
        # analysis screens can say "still loading" instead of showing zero hits and looking like data loss
        self.pool_loading = False
        self.pool_pending = 0
        self.pool_loaded = 0
        # BYTES, not just a file count: "loading 16 more sources" says nothing when one of them is 263 MB
        # and the rest are 2 MB. Total is fixed when the load is planned; done advances per finished file
        # and, within the file being parsed, from the live per-source progress (jobs.PARSE_PROGRESS).
        self.pool_bytes_total = 0
        self.pool_bytes_done = 0
        self.pool_current_file = ""
        self.pool_started_ts = 0.0
        # staged files deliberately NOT parsed because the pool budget was reached (see pool_budget_bytes),
        # keyed by on-disk library name. The AGGREGATE (pool_skipped) is derived from this, never set on its
        # own: "2 files skipped" without saying which two hid 526 MB of evidence from search.
        self.pool_skips: "OrderedDict[str, PoolSkip]" = OrderedDict()
        # library files whose raw read was stopped for memory this run (enrich.OutOfMemoryForSource)
        self._oom_files: set[str] = set()
        # The PLAN of the background pool load, on-disk name -> {file, size, state}, in library order.
        # `poolProgress` carried only an aggregate plus `currentFile`, so a load of 40 files said nothing
        # about which ones were already in the pool; this is the per-file half (PoolProgress.files).
        self.pool_plan: "OrderedDict[str, dict[str, Any]]" = OrderedDict()

    # ------------------------------------------------------- pool skip record
    @property
    def pool_skipped(self) -> int:
        """How many staged files are NOT in the pool. Derived, so the header count and the per-file list
        can never disagree — they did, and the aggregate was the only thing the analyst ever saw."""
        return len(self.pool_skips)

    def note_pool_skip(self, name: str, display: str, size: int, reason: str, detail: str,
                       budget: int = 0, used: int = 0) -> None:
        with self.lock:
            self.pool_skips[name] = PoolSkip(fileName=name, displayName=display or name, size=size,
                                             reason=reason, detail=detail, budgetBytes=budget, usedBytes=used)

    def _plan_state(self, name: str, state: str, size: int = 0, events: int = 0) -> None:
        """Advance one file of the pool-load plan. Callers hold the store lock."""
        row = self.pool_plan.get(name)
        if row is None:
            return
        row["state"] = state
        if size:
            row["size"] = size
        if events:
            row["events"] = events

    def clear_pool_skip(self, name: str) -> None:
        with self.lock:
            self.pool_skips.pop(name, None)

    # ------------------------------------------------- what a byte of log costs
    def pool_bytes_per_source_byte(self) -> tuple[float, bool]:
        """`(bytes of RAM per byte of source log, measured?)` for THIS workspace.

        `POOL_BYTES_PER_SOURCE_BYTE = 50` was a single number quoted at the analyst about every file, and
        it lied by 2.3x on the one that mattered ("1149 MB needs 57.5 GB"). The cost is not a property of
        Iris, it is a property of the LOG: a DNS row with ten parsed columns costs four times a plain
        syslog line of the same length. So measure it, on the events already in the pool, and say when
        the answer is a fallback rather than a measurement.

        Both halves of the pool's real cost are counted: the `Event` objects (`event_bytes`, strided
        sample) and the packed search index, whose size the search module reports exactly. Cached per
        store version — the walk is ~20 k events, not the pool.
        """
        with self.lock:
            version = self.version
            cached = self._pool_ratio
            if cached is not None and self._pool_ratio_version == version:
                return cached
            events = self.events
            sized = [(s.events, s.size) for s in self.sources.values() if s.events and s.size]
        src_bytes = sum(sz for _, sz in sized)
        n = len(events)
        if n < 200 or src_bytes <= 0:
            return float(POOL_BYTES_PER_SOURCE_BYTE), False
        step = max(1, n // POOL_RATIO_SAMPLE)
        sample = events[::step]
        per_event = sum(event_bytes(e) for e in sample) / len(sample)
        # field names are one set of strings per source (the header), so they are added once, not per row
        keys: set[str] = set()
        for e in sample:
            keys.update(e.fields)
        total = per_event * n + sum(_obj_bytes(k) for k in keys)
        try:
            from . import search as _search
            total += float(_search.index_status().get("bytes") or 0.0)
        except Exception:
            pass
        ratio = max(1.0, total / src_bytes)
        with self.lock:
            self._pool_ratio, self._pool_ratio_version = (ratio, True), version
        return ratio, True

    # ------------------------------------------------------------ case paths
    @property
    def case_dir(self) -> Path:
        return config.case_dir(self.case_id)

    @property
    def upload_dir(self) -> Path:
        return config.upload_dir(self.case_id)

    @property
    def case_path(self) -> Path:
        return config.case_path(self.case_id)

    # ------------------------------------------------------------- lifecycle
    # -------------------------------------------------------- pool / origins
    def case_source_ids(self) -> list[str]:
        """Sources that belong to the active case, in ingest order."""
        return [s for s in self.source_order
                if s in self.sources and self.source_origin.get(s, "case") == "case"]

    def library_source_ids(self) -> list[str]:
        """Sources staged in the library — parsed into the pool, belonging to no case."""
        return [s for s in self.source_order
                if s in self.sources and self.source_origin.get(s, "case") == "library"]

    def case_events(self) -> list[Event]:
        """The pool events that came from the active case's own sources, in timestamp order.

        Returns self.events unchanged when nothing is staged in the library — a 1.2M-event case must not
        pay for a full copy on every save_meta().
        """
        with self.lock:
            lib = {s for s in self.sources if self.source_origin.get(s, "case") == "library"}
            if not lib:
                return self.events
            mine = [s for s in self.sources if s not in lib]
        return self._events_of(mine)

    def _pool_now(self) -> tuple[list[Event], np.ndarray, pool.IdIndex]:
        """(events, epochs, index) as one coherent set, whatever put them there."""
        with self.lock:
            events, ts, index = self.events, self.ts, self.event_index
        return events, (ts if len(ts) == len(events) else _epochs(events)), pool.index_of(events, index)

    def _events_of(self, sids: Iterable[str]) -> list[Event]:
        """These sources' events, in pool order, without a walk of anyone else's."""
        events, _, index = self._pool_now()
        return [events[i] for i in index.rows(sids).tolist()]

    def case_event_count(self) -> int:
        with self.lock:
            return sum(self.sources[s].events for s in self.case_source_ids())

    def reset(self, delete_files: bool = True) -> None:
        """Clear the in-memory CASE. delete_files=True also removes the active case's uploads (POST
        /api/case/reset); False just drops the memory image (used when switching cases — files stay on
        disk). Library sources are never touched: they belong to no case, so no case operation may
        remove them from the pool."""
        with self.lock:
            self._clear_memory(delete_files, keep_library=True)
            self.name = "Untitled case"
            self.bump()

    def _clear_memory(self, delete_files: bool, keep_library: bool = False) -> None:
        """Drop the in-memory image. `keep_library` retains the case-less pool (sources + their events),
        which is what every CASE operation wants; only a full workspace reload (cases.startup) clears it,
        and it must, because restore_library() APPENDS just like restore() does."""
        with self.lock:
            keep = set(self.library_source_ids()) if keep_library else set()
            if not keep_library:
                # the whole pool is being rebuilt (startup / data-dir switch): skip records name files of
                # the OLD library, and a stale "missing from search" warning is its own kind of lie
                self.pool_skips.clear()
            if delete_files:
                for sid, path in self.source_paths.items():
                    if sid in keep:
                        continue
                    try:
                        path.unlink(missing_ok=True)
                    except OSError:
                        pass
            self._drop_pending(self.sources.keys() - keep)
            self.sources = {k: v for k, v in self.sources.items() if k in keep}
            self.source_paths = {k: v for k, v in self.source_paths.items() if k in keep}
            self.source_member = {k: v for k, v in self.source_member.items() if k in keep}
            self.source_unread = {}
            self.source_parsers = {k: v for k, v in self.source_parsers.items() if k in keep}
            self.source_origin = {k: v for k, v in self.source_origin.items() if k in keep}
            self.source_library = {k: v for k, v in self.source_library.items() if k in keep}
            self.source_prefix = {k: v for k, v in self.source_prefix.items() if k in keep}
            self.source_order = [s for s in self.source_order if s in keep]
            # Not an append: these positions are not the ones the search index describes. Clearing
            # the hint routes `bump` to invalidate(), which is the default for everything but a
            # rolling merge - see search.note_append.
            self._append_hint = None
            events, ts, index = self._pool_now()
            events, ts, index, _ = pool.remove(events, ts, index, set(index.sids) - keep)
            for sid in keep - self.source_prefix.keys():
                events, index = self._as_library_ids(sid, events, index)
            self.events, self.ts, self.event_index = events, ts, index
            self.case_set = OrderedDict()
            self.notes: list[CaseNote] = []
            self.summary = ""
            self.skews = {k: v for k, v in self.skews.items() if k in keep}
            self.source_parse_errors = {k: v for k, v in self.source_parse_errors.items() if k in keep}
            # The case set is emptied a few lines below, so every id these name is gone with it — a
            # report that outlived the curation it was about would be a warning nobody can act on.
            self.source_lost_citations = {}
            self.unmapped_fields = 0
            self.rules_fired = 0
            self._entities_count = 0
            self._entities_version = -1
            self.case_set_rev += 1
            self._drop_derived()
            self.graph_links = []
            self.graph_nodes = []
            self.event_links = []
            self.charts = []
            self._event_seq = 0
            self.source_id_base = {}

    def _as_library_ids(self, sid: str, events: list[Event], index: pool.IdIndex) -> tuple[list[Event], pool.IdIndex]:
        """(events, index) with a source taken out of a case numbered as a library file. Its `e` ids are the
        closing case's, and the next case counts from its own start."""
        rows = index.rows([sid]).tolist()
        name = self.source_library.get(sid, "")
        prefix = f"l{sid if self.source_member.get(sid) or not name else Store.library_sid(name)}"
        base = self.source_id_base.get(sid, 0)
        self.source_prefix[sid] = prefix
        if not rows:
            return events, index
        events = list(events)
        top = 0
        for i in rows:
            n = int(events[i].id[1:], 16) - base
            events[i] = events[i].model_copy(update={"id": f"{prefix}{n:x}"})
            top = max(top, n)
        self._id_top[sid] = top
        return events, pool.IdIndex.build(events)

    def clear_all(self, reset_settings: bool = False) -> dict[str, int]:
        """Wipe the whole WORKSPACE — disk AND memory — and hand back a reserved (pending) case id.

        This used to clear only the ACTIVE case: it reset the in-memory case, deleted that one case's
        uploads and its case.json, and stopped. Everything else survived and a restart brought it all
        back — other cases with their uploads/notes/attachments, the deleted-case trash, the whole
        case-less library (bytes AND their parsed events, so search still returned hits), and jobs.json.
        Under the case-optional model the pool is the workspace, so a "clear all data" that cannot see
        `library/` (a sibling of `cases/`, invisible to `case_ids()`) clears almost nothing.

        Removed: every case directory (uploads, case.json, notes, attachments, case set, manual IOCs,
        graph links), cases/index.json, the trash, the library + its index, jobs.json, ai/history.json,
        the legacy single-case layout, the whole `cache/` tree (the persisted graph and the parsed-pool
        cache — both are derived FROM the evidence and quote it), every parsed event in the pool and
        the search index built over it.
        Deliberately KEPT: settings.json (unless reset_settings) and rules.json — detection rules are
        configuration, not evidence, and are cleared from Anomalies → Rules.

        The AI conversation history goes too, and that is not an afterthought: a transcript quotes the
        evidence verbatim, so leaving it behind would mean "clear all data" left copies of the log lines
        on disk — and history.json would repopulate the assistant panel on the next restart.
        """
        from . import cases as _cases  # local import: cases imports this module
        from .ai.history import HISTORY as AI_HISTORY
        from .jobs import REGISTRY

        with self.lock:
            n_sources = len(self.sources)
            n_events = len(self.events)
            # the pool is workspace-wide: keep_library=False is the whole point here
            self._clear_memory(delete_files=False, keep_library=False)
            self.manual_iocs = []
            self.pool_loading = False
            self.pool_pending = 0
            self.pool_loaded = 0
            self.pool_bytes_total = 0
            self.pool_bytes_done = 0
            self.pool_current_file = ""
            self.pool_plan.clear()
            self.pool_skips.clear()  # the staged files those skips named are about to be deleted
            self.name = "Untitled case"
            self.created_at = datetime.now(UTC)

        n_cases = len(_cases.case_ids())
        n_trash = len(_cases.list_trash())
        files = _wipe_tree(config.CASES_DIR)
        files += _wipe_tree(config.TRASH_DIR)
        files += _wipe_tree(config.LIBRARY_DIR)
        files += _wipe_tree(config.LEGACY_UPLOAD_DIR)
        # The whole cache tree, not only the graph pickles: derived caches (the graph aggregate, the
        # parsed-pool cache) are built FROM the evidence and quote it — a wipe that left them behind
        # would leave copies of the analyst's logs on disk and repopulate a screen after the restart.
        # The HMAC key goes with them; a new one costs one rebuild and nothing else.
        n_cache = _wipe_tree(config.CACHE_DIR)
        files += n_cache
        from . import sealed
        sealed.reset_key()          # the key file went with the tree; the next write makes a new one
        try:
            config.LEGACY_CASE_PATH.unlink(missing_ok=True)
        except OSError:
            pass
        n_jobs = REGISTRY.clear_all()
        n_ai = AI_HISTORY.clear_all()
        # A fresh id is reserved but nothing is written: /api/cases is [] and the UI shows "no active case".
        _cases._go_pending(_cases.next_id())
        with self.lock:
            if reset_settings:
                config.reset_settings()
                self.analyst = config.get_settings().analyst
        self.bump()  # drops the search index and the cached analysis over the events that just went away
        return {"sources": n_sources, "events": n_events, "files": files,
                "cases": n_cases, "trash": n_trash, "jobs": n_jobs, "aiRuns": n_ai, "cache": n_cache}

    @contextmanager
    def bulk_load(self):
        """Suppress the per-file detection re-run, search warm and case.json write during a bulk load.

        Every one of those is O(the whole pool); paying them once per restored file is what turned a
        589 MB library into minutes of 100% CPU. The caller runs _run_detections() + bump() once at the end.
        """
        local = self._bulk_local
        local.depth = getattr(local, "depth", 0) + 1
        with self._pending_lock:
            self.bulk_loads += 1
        try:
            yield
        finally:
            local.depth = max(0, getattr(local, "depth", 0) - 1)
            try:
                if local.depth == 0:
                    self._flush_pending()      # whatever the last batch left behind lands now
            finally:
                with self._pending_lock:
                    self.bulk_loads -= 1
                enrich.QUEUE.wake()

    def _drop_derived(self) -> None:
        """Release the cached graph / analysis / anomaly aggregation. Version keying already makes them
        unreachable after a bump; this frees the memory at once instead of at the next build, which
        matters when the caller is a wipe or a case switch (the anomaly rows hold sample Events, which
        would otherwise keep a handful of the wiped pool's events alive)."""
        try:
            from .anomalies import ANOMALY_CACHE
            from .correlate import ANALYSIS_CACHE
            from .graph import GRAPH_CACHE
            ANALYSIS_CACHE.invalidate()
            GRAPH_CACHE.invalidate()
            ANOMALY_CACHE.invalidate()
        except Exception:
            pass

    @property
    def _bulk(self) -> int:
        """Bulk-load depth for THIS thread (see `bulk_load`). Read-only: `bulk_load` owns it."""
        return getattr(self._bulk_local, "depth", 0)

    def bump(self, pool_unchanged_since: Optional[int] = None) -> None:
        """`pool_unchanged_since`: the version the pool was last indexed at, when the caller KNOWS no
        event entered, left or moved since (a case switch over an unchanged pool) — the search index
        is then kept rather than reloaded. See `search.note_unchanged`."""
        self.version += 1
        self._drop_derived()
        if self._bulk:
            # a bulk load bumps the version (so caches miss) but skips the expensive tail
            return
        try:
            from . import search as _search  # local import to avoid a cycle
            # A merge that only APPENDED leaves the indexed positions untouched, so the index still
            # describes them and a query walks the short tail itself. Everything else - a reorder, a
            # delete, a phase-2 swap, a re-stamped detection - leaves the hint unset and retires the
            # index; the warm below then packs only the sources whose events are not the same.
            hint, self._append_hint = self._append_hint, None
            n = len(self.events)
            if pool_unchanged_since is not None:
                kept = _search.note_unchanged(pool_unchanged_since, self.version, n)
            else:
                kept = hint is not None and _search.note_append(self.version - 1, self.version, hint, n)
            if not kept:
                _search.retire(n)
            self.warm_search_async()
        except Exception:
            pass
        self.save_meta()

    def install_index_signature_provider(self) -> None:
        """Let `search` ask this store what pool it is indexing, so EVERY warm path can use the
        on-disk index cache — including the one a query kicks off, which is the path that runs after
        a restart and the reason the cache file never appeared."""
        try:
            from . import search as _search
            _search.set_signature_provider(self._index_signature)
            # And the gate: `warm_search_async` checks the pause, but the warm a QUERY starts went
            # straight to `search.warm_async`, so during an enrichment run every query kicked off a
            # full re-pack that the next finished source threw away.
            _search.set_warm_gate(lambda: not self.derived_builds_paused())
        except Exception:
            pass

    def _index_signature(self) -> str:
        """Content key for the on-disk search index (see app/index_store.py). Computed on the warm
        thread, never on a request: it walks the SOURCE table, not the pool, but it still takes the
        store lock."""
        try:
            from . import index_store
            return index_store.signature(self)
        except Exception:
            return ""

    def warm_search_async(self) -> bool:
        """Start the background index warm — unless an ingest storm is in flight.

        Same reasoning as `derived_builds_paused()`, which this deliberately reuses. Rebuilding the packed
        index is a long PURE-PYTHON loop (~8 s per 1.2 M events, so ~75 s on an 11.4 M-event pool), and
        every source phase-2 enrichment finishes bumps the version and invalidates it — so the warm was
        building for 75 s, being thrown away 30-60 s later, and starting again, for the whole length of a
        multi-file enrichment run. That loop holds the GIL, which is what made `/api/health` measure 9.4 s
        and `/api/library` 21-69 s on the analyst's pool: the process was GIL-starved, not lock-blocked.

        Skipping is SAFE because nothing depends on the index existing: `search()` calls `index_ready()`,
        which never builds and answers from the scan path (`engine: 'cpu'`) when the index is missing or
        stale. So a search during enrichment is slower, never wrong. The warm that matters is the ONE
        after the storm, which `EnrichQueue` triggers when its queue drains and any search triggers anyway.

        Returns True if a warm was scheduled.
        """
        from . import search as _search  # local import to avoid a cycle
        if self.derived_builds_paused():
            return False
        _search.warm_async(lambda: (self.events, self.ts, self.version, self._index_signature()))
        return True

    # ---------------------------------------------------------- persistence
    def snapshot(self) -> CaseSnapshot:
        """Totals for the case detail screen — the CASE's own sources only, never the library pool.
        Persisted so an INACTIVE case can still report them."""
        with self.lock:
            if not self.case_source_ids():
                # no case sources: every number below is 0 and case_events() would still walk the whole
                # pool to prove it. save_meta() calls this on every write.
                # `events` is the CASE's count, so it is 0 here. Reporting len(self.events) made a
                # brand-new case display the whole workspace pool as its own event total — the case
                # looked like it had swallowed every ingested log the moment it was created.
                return CaseSnapshot(events=0, sev={}, range=None, clusters=0,
                                    detections=0, entities=0)
        # Version-keyed, and computed WITHOUT the store lock. Both matter, for different reasons.
        #
        # The lock: every field below is derived from `events`, which `case_events()` has already
        # resolved into a local list — nothing here reads mutable store state, so holding the lock
        # bought nothing and cost everything else. Measured on 250,000 case events: 47.5 ms per
        # snapshot (~190 ms per million) with a concurrent reader waiting 16 ms for the lock, and
        # `save_meta()` calls this on every write, which means every `bump()`. The entity set is the
        # expensive part and it grows with entities-per-event, so an ENRICHED pool costs several
        # times this.
        #
        # The key: `/api/cases`, the case screen and `save_meta` can each ask within one version,
        # and recomputing per caller is the same walk again for an answer that cannot have changed.
        key = (self.version, self.case_id, self.case_set_rev)
        cached = self._snapshot
        if cached is not None and self._snapshot_key == key:
            return cached
        events = self.case_events()
        a = self.cached_analysis()   # only if already built — snapshot() must never trigger one
        sev: dict[str, int] = {}
        for e in events:
            sev[e.sev] = sev.get(e.sev, 0) + 1
        rng = (events[0].ts, events[-1].ts) if events else None
        detections = sum(len(e.detections) for e in events)
        clusters = len(a["clusters"]) if a else 0
        entities = len({x for e in events for x in e.entities})
        # len(events), not len(self.events): every other field here is computed over the case's own
        # events, so the total must be too — the pool belongs to the workspace, not to the case.
        snap = CaseSnapshot(events=len(events), sev=sev, range=rng, clusters=clusters,
                            detections=detections, entities=entities)
        self._snapshot, self._snapshot_key = snap, key
        return snap

    def _materialise(self) -> None:
        """Promote a pending case to a real one on disk (called on the first genuine write)."""
        if self.pending:
            self.pending = False
            config.upload_dir(self.case_id).mkdir(parents=True, exist_ok=True)

    def when_open(self) -> None:
        """Return once no case is being opened. Opening gives a case's own logs the event ids they had; a file
        added before that is done takes numbers from under them, and quoted ids then name other lines."""
        while self._switching:
            time.sleep(0.05)

    def save_meta(self) -> None:
        """Persist case metadata + source list so a restart (e.g. container recreate) can restore the case.

        REFUSES while a case switch is in flight. `activate` clears the in-memory case and then reads
        the new one back; anything that calls save_meta() in that window — the enrichment worker
        finishing a source, a detection pass bumping the version, an AI write — would serialise an EMPTY
        case set, empty notes and empty graph links over a case that has them, and nothing would ever
        put them back. The switch does its own save at the end, so nothing is lost by skipping here.
        """
        if self.pending:
            return  # nothing has been put in this case yet — do not create it on disk
        if self._switching:
            return  # a half-loaded store must never be allowed to overwrite the record on disk
        case_id = self.case_id
        try:
            snap = self.snapshot().model_dump()
            with self.lock:
                # Again, now that the state cannot move: a switch that began during the snapshot has
                # cleared memory and set the NEW case's id, and this would write an empty case over it.
                # The switch saves both cases itself.
                if self.pending or self._switching or self.case_id != case_id:
                    return
                # stamped while the state it describes is still locked — see _meta_seq in __init__
                self._meta_seq += 1
                seq = self._meta_seq
                meta = {
                    "case_id": self.case_id, "name": self.name, "summary": self.summary, "analyst": self.analyst,
                    "created_at": self.created_at.isoformat(), "updated_at": datetime.now(UTC).isoformat(),
                    "case_set": [e.model_dump() for e in self.case_set.values()],
                    "notes": [n.model_dump() for n in self.notes], "manual_iocs": list(self.manual_iocs), "graph_links": list(self.graph_links),
                    "graph_nodes": list(self.graph_nodes), "event_links": list(self.event_links),
                    "charts": list(self.charts), "snapshot": snap,
                    "event_count": sum(self.sources[s].events for s in self.case_source_ids()),
                    # no id up to here may name another line, even once the file that had it is deleted
                    "eventSeq": self._event_seq,
                    "sources": [
                        self.source_unread[sid] if sid in self.source_unread and not self.sources[sid].events else
                        {"id": sid, "file": self.sources[sid].file, "path": str(self.source_paths.get(sid, "")),
                         "events": self.sources[sid].events, "size": self.sources[sid].size,
                         "mapping": (list(self.source_parsers[sid].mapping)
                                     if isinstance(self.source_parsers.get(sid), DelimitedParser)
                                     and self.source_parsers[sid].mapping else None),
                         "delimiter": self.sources[sid].delimiter,
                         # where this source's event ids start — replayed on restore so the ids a case
                         # set cites are the ids the reload produces
                         "idBase": int(self.source_id_base.get(sid, 0)),
                         # the staged library file this source was attached from, and the event-id prefix
                         # it was parsed with — both must survive a restart or the same bytes would come
                         # back a second time (as a library source) with different event ids
                         "library": self.source_library.get(sid, ""),
                         "idPrefix": self.source_prefix.get(sid, ""),
                         # `path` may be a whole archive: which file in it this source is, '' = the file itself
                         "member": self.source_member.get(sid, ""),
                         "error": self.sources[sid].error or ""}
                        # An archive we REFUSED to expand (password protected, bomb cap tripped) is a
                        # notice, not a source: persisting it would re-ingest the container as binary
                        # strings on the next restart. Library sources belong to no case and are
                        # persisted by the library index instead.
                        for sid in self.case_source_ids()
                        if not (self.sources[sid].parser == "archive" and self.sources[sid].state == "ERROR")
                    ],
                }
            # The path comes from the case id CAPTURED with the state above, never from
            # `self.case_path` — that is re-read after the lock is released, so an `activate()` landing
            # in between would write this case's contents into the NEXT case's case.json.
            cid = str(meta["case_id"])
            case_path = config.case_path(cid)
            with self._meta_write_lock:
                # Per CASE, because the guarantee that is wanted is per file: a save for the case just
                # switched away from must still land even though the new case has saved since.
                if seq <= self._meta_written.get(cid, 0):
                    # A save built AFTER this one already reached disk. Writing ours now would revert
                    # case.json to the older snapshot — losing case-set entries, notes, indicators or
                    # graph links added in between until the next write happens to put them back.
                    return
                self._write_meta_file(case_path, meta)
                self._meta_written[cid] = seq
        except OSError:
            pass

    def _write_meta_file(self, case_path: Path, meta: dict[str, Any]) -> None:
        """The disk half of save_meta. Call under `_meta_write_lock`."""
        try:
            if not case_path.parent.is_dir():
                # NEVER mkdir a case into existence here. Every legitimate caller already has a case
                # directory — `_materialise()` and `cases.create_case()` both create it — so a missing
                # one means the case was DELETED (its folder is in .trash/). This runs from background
                # threads too (`bump()` calls it, and phase-2 enrichment calls `bump()`), so a save
                # landing just after `delete_case` moved the folder brought `cases/<id>/case.json` back
                # and the deleted case reappeared in /api/cases. A delete is on purpose; honour it.
                return
            tmp = case_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(meta, indent=1), encoding="utf-8")
            for wait in (0.02, 0.05, 0.1, 0.2, 0.4, 0):
                try:
                    tmp.replace(case_path)
                    return
                except PermissionError:      # Windows, while anything has case.json open: it passes
                    if not wait:
                        raise
                    time.sleep(wait)
        except OSError as exc:
            print(f"[iris] WARNING: {case_path.parent.name} could not be saved "
                  f"({config.safe_os_error(exc)}); its latest changes are only in memory", flush=True)

    def restore(self, case_id: Optional[str] = None) -> bool:
        """Rebuild the case from cases/<id>/case.json + saved uploads. Returns True if anything was restored."""
        with self.lock:
            if case_id:
                self.case_id = case_id
            case_path = self.case_path
        try:
            meta = json.loads(case_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return False
        with self.lock:
            self.name = meta.get("name", self.name)
            self.summary = str(meta.get("summary") or "")
            self.analyst = meta.get("analyst", self.analyst)
            self.notes = _load_notes(meta.get("notes"))
            raw_links = meta.get("graph_links")
            self.graph_links = [l for l in raw_links if isinstance(l, dict) and l.get("source") and l.get("target")] if isinstance(raw_links, list) else []
            raw_nodes = meta.get("graph_nodes")
            self.graph_nodes = ([n for n in raw_nodes if isinstance(n, dict) and n.get("id")]
                                if isinstance(raw_nodes, list) else [])
            raw_ev = meta.get("event_links")
            self.event_links = ([l for l in raw_ev if isinstance(l, dict) and l.get("source") and l.get("target")]
                                if isinstance(raw_ev, list) else [])
            raw_charts = meta.get("charts")
            self.charts = ([c for c in raw_charts if isinstance(c, dict) and c.get("id")]
                           if isinstance(raw_charts, list) else [])
            raw_iocs = meta.get("manual_iocs")
            self.manual_iocs = [i for i in raw_iocs if isinstance(i, dict) and i.get("value")] if isinstance(raw_iocs, list) else []
            try:
                self.created_at = datetime.fromisoformat(meta["created_at"])
            except (KeyError, ValueError):
                pass
            # All of the curation before any log: reading the logs back can take minutes, and what is added
            # to the case meanwhile belongs beside this and may not be replaced by it afterwards.
            #
            # An entry is kept even when its event is not (yet) in the pool: it is the analyst's record, not
            # a view of the pool. Dropping it here and saving below deleted timelines for good.
            self.case_set = OrderedDict()
            for raw in meta.get("case_set") or []:
                try:
                    entry = CaseSetEntry.model_validate(raw)
                except Exception:
                    continue
                self.case_set[entry.eventId] = entry
            self.case_set_rev += 1
        restored = False
        # ONE detection pass and ONE index warm for the whole case, not one per file
        opened: dict[str, Any] = {}
        # In the order they took their ids, which is not the order they are listed in when uploads ran side
        # by side: the counter below only moves up, so out of order a file would start at another number.
        saved = [s for s in meta.get("sources", []) if isinstance(s, dict)]
        order = [str(s.get("id") or "") for s in saved]
        saved.sort(key=_id_base)
        with self.bulk_load():
            for src in saved:
                raw = str(src.get("path") or "")
                path = Path(raw)
                # case.json is data, not code: an absolute path in it is only trusted when it stays
                # inside the data dir. Nothing in the API writes this field today, but one write
                # primitive away it would be "read any file on the host into the searchable pool".
                # Outside the data dir it falls through to the by-basename resolve below, which can
                # only ever land in this case's own uploads/ directory.
                if path.is_absolute() and not _under_data_dir(path):
                    path = Path("")
                if not path.is_file():
                    # Resolve by file name instead. Split on BOTH separators: a case.json written on Windows
                    # holds "D:\...\uploads\x.log", and Path(...).name on Linux would return that whole string,
                    # so the same data dir bind-mounted into the container would restore zero sources.
                    name = raw.replace("\\", "/").rsplit("/", 1)[-1]
                    path = self.upload_dir / (name or _plain_name(str(src.get("file") or "-")))
                    staged = config.LIBRARY_DIR / (Path(str(src.get("library") or "")).name or "-")
                    if not path.is_file() and staged.is_file():
                        path = staged         # attaching could not copy it, or the copy is gone
                # Replay the id base this source was parsed with, so `e4` comes back as `e4`. Restore
                # is sequential and holds no other writer, so setting the counter here is enough — the
                # assignment itself takes the store lock a moment later.
                if id_base := _id_base(src):
                    with self.lock:
                        self._event_seq = max(self._event_seq, id_base)
                got = self._restore_source(src, path, opened)
                if ("eventSeq" not in meta and got.enrich in ("raw", "queued") and got.events != src.get("events")
                        and not self.source_prefix.get(got.id)):
                    # Written by a build that numbered the parsed records from scratch: these ids meant
                    # other lines, so they may not come back.
                    self._renumber_pending(got.id)
                if src.get("mapping") and got.id not in self.source_unread:
                    try:
                        self.remap_source(src["id"], src["mapping"], src.get("delimiter"))
                    except Exception:
                        pass
                restored = True
            opened.clear()
        with self.lock:
            here = set(order)
            self.source_order = ([s for s in self.source_order if s not in here]
                                 + [s for s in order if s in self.sources])
            self._event_seq = max(self._event_seq, _whole(meta.get("eventSeq")))
            # migrate the pre-case-set format: a bare list of pinned event ids
            for eid in meta.get("pinned") or []:
                if isinstance(eid, str) and eid in self.event_index and eid not in self.case_set:
                    self.case_set[eid] = CaseSetEntry(eventId=eid, addedAt=to_iso(self.created_at))
        self._reanchor_case_set()
        self.save_meta()
        return restored

    def _renumber_pending(self, sid: str) -> None:
        """Fresh ids for a source `restore` has just read, before its lines reach the pool."""
        self._flush_pending()
        evs = [e.model_copy() for e in self._events_of([sid])]
        with self.lock:
            base = self.source_id_base[sid] = self._event_seq
            self._event_seq += len(evs)
        fresh = {old: f"e{n:x}" for n, old in enumerate(self._raw_ids_in_record_order(sid), base + 1)}
        for e in evs:
            e.id = fresh[e.id]
        self._remove_events_of_many({sid}, keep_curation=True)
        self._append_events(evs, sid)

    def _restore_source(self, src: dict[str, Any], path: Path, opened: dict[str, Any]) -> Source:
        """Put one case.json source back. What cannot be read becomes an ERROR source naming the file:
        skipping it would drop it from case.json, and an archive's own bytes are never its log."""
        sid = str(src.get("id") or "") or uuid.uuid4().hex[:8]
        library = str(src.get("library") or "")
        with self.lock:
            here = self.sources.get(sid)
            if here is not None:
                # Its events are in the pool already: leaving this case put the file back in the library,
                # with these same ids. Claim it, as attaching does; reading it again would list it twice.
                self.source_origin[sid] = "case"
                if path.is_file():
                    self.source_paths[sid] = path
                return here
        cached = self._restore_from_cache(src, sid, library, path, opened)
        if cached is not None:
            return cached
        kw = {"sid": sid, "path": path, "library_name": library}
        try:
            data, member, codec = self._saved_bytes(src, sid, path, opened)
        except (OSError, LookupError, ValueError, MemoryError) as exc:
            if isinstance(exc, MemoryError):
                why = _why(exc, src["file"])
            else:
                why = config.safe_os_error(exc) if isinstance(exc, OSError) else str(exc.args[0] if exc.args else exc)
                why = why if why == src.get("error") else f"{src['file']}: {why}"
            got = self._failed_source(filename=src["file"], message=why, size=int(src.get("size") or 0), **kw)
        else:
            got = self._add_member(src["file"], data, background_ok=False, member=member, stream_codec=codec,
                                   id_prefix=str(src.get("idPrefix") or ""), **kw)
        if got.state == "ERROR" and not got.events:
            with self.lock:
                self.source_unread[sid] = src
        return got

    def _restore_from_cache(self, src: dict[str, Any], sid: str, library: str, path: Path,
                            opened: dict[str, Any]) -> Optional[Source]:
        """An attached library file from the parsed-file cache. None = it has to be read.

        The case's copy is the staged file byte for byte, so the size settles that both are still whole.
        A mapping accepted in the case is in case.json, not in the cache."""
        if not library or src.get("mapping") or str(src.get("idPrefix") or "") != f"l{sid}":
            return None
        try:
            if path.stat().st_size != (config.LIBRARY_DIR / Path(library).name).stat().st_size:
                return None
            if opened.get("cached") != library:
                opened["cached"], opened["events"] = library, {m[0].id: m for m in pool_store.load(library) or []}
        except OSError:
            return None
        found = opened["events"].pop(sid, None)
        if found is None or found[0].file != src["file"]:
            return None
        return (self._install_cached([found], library, path, "case") or [None])[0]

    def _saved_bytes(self, src: dict[str, Any], sid: str, path: Path,
                     opened: dict[str, Any]) -> tuple[Optional[bytes], str, str]:
        """(bytes, member, codec) of a case.json source; bytes None = stream the file at `path`.

        `opened` keeps the last archive expanded, because its members come one after the other. A
        case.json from before `member` was written is matched by name; the id settles a name that is in
        the archive twice, since it was made from the member's position."""
        library, member = str(src.get("library") or ""), src.get("member")
        if not path.is_file():
            raise LookupError("the original upload is no longer on disk, so its events could not be loaded.")
        if library and sid == self._refusal_sid(library):
            raise ValueError(src.get("error") or "part of this archive could not be opened when it was added.")
        if member == "" or (member is None and not library):
            big = path.stat().st_size > SYNC_LIMIT
            return (None if big else path.read_bytes()), "", ""
        if opened.get("path") != path:
            opened.clear()
            own = path.name.partition("_")[2] or path.name
            expanded = archives.expand_path(own, path)
            opened.update(path=path, rows=self._member_rows(own, expanded), errors=" ".join(expanded.errors))
        rows = opened["rows"]
        if len(rows) == 1 and (not rows[0][1] or rows[0][3]):
            hits = [0]                    # no archive, or one compressed log: there is nothing to choose
        elif member:
            want = _plain_name(member.partition("!")[2])
            hits = [i for i, r in enumerate(rows) if _plain_name(r[1].partition("!")[2]) == want]
        else:
            hits = [i for i, r in enumerate(rows) if _plain_name(r[0]) == _plain_name(src["file"])]
        if len(hits) > 1:
            hits = [i for i in hits if self._member_sid(library, i) == sid]
        if len(hits) != 1:
            raise LookupError(f"Iris could not tell which file in the archive {path.name} this source is, so "
                              f"nothing was loaded for it. {opened['errors']}".rstrip())
        _name, member, data, codec = rows[hits[0]]
        return data, member, codec

    def _file_event_count(self, file: str) -> int:
        """Events currently in the pool from `file`. O(sources), never O(events)."""
        return sum(src.events for src in self.sources.values() if src.file == file)

    def _reanchor_case_set(self) -> int:
        """Re-point curated entries at the LINE they were anchored to, whenever their id has drifted.

        Event ids are assigned from a counter that depends on what else is in the pool, so the same
        file re-parsed in a different order comes back with different ids. Two things go wrong, and the
        second is worse than the first:
          • the id no longer exists — the timeline entry points at nothing (and used to be silently
            deleted, and the deletion written back: "the timeline events disappear and do not show up
            again");
          • the id exists but now belongs to a DIFFERENT line. Measured in the reproduction: the entry
            cited `e4`, the reload gave `e4` to the CSV header row, and the entry resolved cleanly to
            the wrong evidence. In a forensics tool that is the worse failure by far — nothing looks
            broken.
        So the anchor is authoritative: `file` + a hash of the raw text is what the entry MEANS, and
        the id is a pointer that may go stale or be reused. Every entry whose pointer disagrees with
        its anchor is re-pointed. One pass over the pool, only when something actually disagrees.

        An entry whose line is genuinely gone (its source was deleted) is LEFT ALONE — the analyst
        curated it, and the screens say "event not in the pool" rather than dropping it.
        """
        # Deciding WHETHER to scan is cheap (one dict lookup and one hash per curated entry, and a
        # case set is dozens of entries) and needs the lock. The scan itself is O(the whole pool) and
        # must not hold it — `self.events` is only ever REPLACED, never mutated in place, so a
        # snapshot taken here stays coherent while a merge lands underneath.
        with self.lock:
            live_files = {src.file for src in self.sources.values()}
            drifted = []
            for entry in self.case_set.values():
                if not entry.rawHash:
                    continue                      # written before anchors existed; nothing to check
                ev = self.event(entry.eventId)
                if ev is None or raw_hash(ev.raw) != entry.rawHash:
                    # An entry whose FILE is no longer in the pool cannot be healed by any amount of
                    # scanning: the source was deleted and the analyst's curation is deliberately kept
                    # as "event not in the pool". Counting it as drift is what made this pathological —
                    # it can never be resolved, so every future merge rescanned the whole pool for it,
                    # for ever, and every one of those scans held the store lock. That is the "the app
                    # locks up while logs are ingesting" report: one deleted source with one curated
                    # line in it was enough.
                    if entry.file not in live_files:
                        continue
                    # ...and an anchor a scan has already failed to find is not worth finding again
                    # until that file has actually grown. Without this, a curated line that no longer
                    # exists (a CSV header phase 2 correctly drops) rescanned the whole pool on every
                    # merge, for ever.
                    seen_at = self._anchor_misses.get((entry.file, entry.rawHash))
                    if seen_at is not None and seen_at == self._file_event_count(entry.file):
                        continue
                    drifted.append(entry)
            if not drifted:
                return 0
            snapshot = self.events
        wanted = {(e.file, e.rawHash) for e in drifted}
        files = {e.file for e in drifted}
        found: dict[tuple[str, str], str] = {}
        for ev in snapshot:                       # WITHOUT the lock
            if ev.file not in files:
                continue
            key = (ev.file, raw_hash(ev.raw))
            if key in wanted and key not in found:
                found[key] = ev.id
                if len(found) == len(wanted):
                    break
        with self.lock:
            # Remember what could not be found, against the size the file is now, so the next merge
            # does not pay for the same scan again.
            for key in wanted:
                if key not in found:
                    self._anchor_misses[key] = self._file_event_count(key[0])
        if not found:
            return 0
        drifted_set = {id(e) for e in drifted}
        with self.lock:
            rebuilt: "OrderedDict[str, CaseSetEntry]" = OrderedDict()
            healed = 0
            for entry in self.case_set.values():
                new_id = found.get((entry.file, entry.rawHash)) if id(entry) in drifted_set else None
                if new_id and new_id != entry.eventId and new_id not in rebuilt:
                    rebuilt[new_id] = entry.model_copy(update={"eventId": new_id})
                    healed += 1
                elif entry.eventId not in rebuilt:
                    rebuilt[entry.eventId] = entry
            self.case_set = rebuilt
            self.case_set_rev += 1
        if healed:
            print(f"[iris] case timeline: re-anchored {healed} entr{'y' if healed == 1 else 'ies'} "
                  f"whose event ids had moved", flush=True)
        return healed

    @staticmethod
    def library_sid(file_name: str) -> str:
        """The source id of a staged library file.

        Library files are stored as "<8 hex>_<sanitized name>", so the id is DERIVED from the name rather
        than allocated: the same file gets the same sid (and therefore the same event ids) on every
        restart, which is what makes restore_library() idempotent and an attach non-duplicating.
        """
        head = file_name.partition("_")[0]
        if len(head) == 8 and all(ch in "0123456789abcdef" for ch in head.lower()):
            return head.lower()
        return uuid.uuid5(uuid.NAMESPACE_URL, f"iris-library/{file_name}").hex[:8]

    @classmethod
    def _member_sid(cls, file_name: str, index: int) -> str:
        """Source id of the index-th member of a staged container (index 0 == the file itself)."""
        if index == 0:
            return cls.library_sid(file_name)
        return uuid.uuid5(uuid.NAMESPACE_URL, f"iris-library/{file_name}#{index}").hex[:8]

    @staticmethod
    def _refusal_sid(file_name: str) -> str:
        """Source id of the ERROR notice for what a staged container refused to give up."""
        return uuid.uuid5(uuid.NAMESPACE_URL, f"iris-library/{file_name}#error").hex[:8]

    @staticmethod
    def _member_rows(own: str, expanded: "archives.Expanded") -> list[tuple[str, str, Optional[bytes], str]]:
        """(source name, member, bytes, codec) for each source a file becomes, in the order their ids are
        numbered. Bytes None = read the file at its path, through `codec` when there is one; member '' =
        the source is the file itself."""
        if expanded.passthrough:
            return [(own, "", None, "")]
        if expanded.stream is not None:
            inner, codec = expanded.stream
            return [(inner, _member_ref(own, inner), None, codec)]
        members = expanded.members
        if expanded.errors:
            # A container that could not be opened comes back as its own member; the refusal is reported
            # instead. Everything else that came out is evidence.
            members = [(n, b) for n, b in members if n != own]
        if len(members) == 1 and members[0][0] == own:
            ref = _member_ref(own, archives.transcode_member(expanded.codec)) if expanded.transcoded else ""
            return [(own, ref, members[0][1], "")]
        codecs = expanded.codecs
        return [(n, _member_ref(own, n) + (f"!{archives.transcode_member(codecs[n])}" if n in codecs else ""), b, "")
                for n, b in members]

    def _add_library_members(self, name: str, display: str, data: Optional[bytes],
                             background_ok: bool) -> list[Source]:
        """Parse a staged library file (expanding containers) into the pool as library-origin sources.

        Deterministic: member order and per-member ids come from the file name + index, so a restart
        rebuilds exactly the same sources with exactly the same event ids — which is what lets
        restore_library() skip work instead of duplicating it.

        `data=None` is the streaming path and the one that matters for a big upload: the container is
        expanded FROM DISK (`archives.expand_path`), and a file that is not a container at all is never
        read here — it comes back `passthrough` and `add_file` streams it. The 3.35 GB capture bundle is
        why: `expand(filename, data)` cannot look at the first member without the whole archive in RAM.
        """
        with self.lock:
            if name in self._library_reading:
                return []           # another request, or the startup load, is putting it in the pool
            self._library_reading.add(name)
        try:
            out = self._read_library_members(name, display, data, background_ok)
        finally:
            with self.lock:
                self._library_reading.discard(name)
        self._reapply_mappings(name, out)
        return out

    def _read_library_members(self, name: str, display: str, data: Optional[bytes],
                              background_ok: bool) -> list[Source]:
        path = config.LIBRARY_DIR / name
        if data is None:
            expanded = archives.expand_path(display or name, path)
        else:
            expanded = self.expand_upload_ex(display or name, data)
        own = display or name
        out: list[Source] = []
        for i, (member_name, member, blob, codec) in enumerate(self._member_rows(own, expanded)):
            sid = self._member_sid(name, i)
            with self.lock:
                if sid in self.sources:
                    continue
            out.append(self._add_member(member_name, blob, background_ok=background_ok, sid=sid, path=path,
                                        origin="library", library_name=name, id_prefix=f"l{sid}",
                                        member=member, stream_codec=codec))
        if expanded.stream is not None and archives.damage_in(path):
            expanded.errors.append(f"{own}: {archives.damage_in(path)}")     # known once it has been read
        if expanded.errors:
            # the refusal is a SOURCE, in state ERROR, naming the file the analyst uploaded — never a
            # silent skip (CLAUDE.md: a password-protected archive is reported, not skipped)
            err_sid = self._refusal_sid(name)
            with self.lock:
                have = err_sid in self.sources
            if not have:
                out.append(self._failed_source(err_sid, own, " ".join(expanded.errors)[:2000],
                                               path=path, origin="library", library_name=name))
        if out:
            # Which members this file expands into. Written here because this is the only place that
            # knows: an archive's member list needs the archive expanded, which is what a cache HIT
            # exists to avoid doing again.
            #
            # The ERROR source above rides IN the manifest, because there is nothing else to put it
            # in. It has no events, so it can never be `enriched`/`skipped`, so `save_member` refuses
            # it forever — and `pool_store.load` needs every sid the manifest names. One refused
            # member therefore made the whole container permanently uncacheable: the archive was
            # re-expanded and every GOOD member inside it re-parsed on every restart, which on this
            # library (1.76 GB / 680 staged files, single archives over 3 GB) is the entire cost the
            # cache exists to remove. Dropping the ERROR source from the manifest instead is the
            # obvious fix and it is wrong: a cache hit never opens the container (`restore_library`
            # goes straight past this method), so nothing re-derives the refusal and a
            # password-protected archive stops being reported one restart later — silent omission,
            # which is the one thing this project will not trade for speed.
            #
            # Only `events == 0`: a source that is ERROR but holds lines (a phase-2 failure keeps its
            # raw events, deliberately) has a payload, so it stays an ordinary member and the
            # container misses until that payload is cached. A manifest row promising events it does
            # not hold is the disagreement `save_member`'s length check already refuses.
            with self.lock:
                unparsed = [{"sid": s.id, "source": s.model_dump(),
                             "member": self.source_member.get(s.id, "")}
                            for s in out if s.state == "ERROR" and not s.events]
            pool_store.save_manifest(name, [s.id for s in out], unparsed)
        return out

    def source_bytes(self, sid: str) -> bytes:
        """The bytes of THIS source — never its container's.

        Everything that re-reads a source (phase 2, a remap, the raw viewer, field suggestions) used to
        do `source_paths[sid].read_bytes()`, which is right for every source except one: a member of a
        library-staged archive, whose recorded path is the archive. `tests/test_archive_members.py`
        pins what that cost — 20 clean syslog lines replaced by 21 lines of decoded zip binary, on a
        source still reporting READY / enriched.

        Reading the member back out of the container is also the BOUNDED thing to do: one member is
        capped at `archives.MAX_MEMBER_BYTES`, while the container it lives in is not capped at all.
        """
        with self.lock:
            path = self.source_paths.get(sid)
            member = self.source_member.get(sid, "")
        if path is None:
            raise FileNotFoundError(f"source {sid} has no file on disk")
        if not member:
            return path.read_bytes()
        return archives.read_member(path, member)

    def source_log(self, sid: str, parser: BaseParser) -> "bytes | LogFile":
        """`source_bytes` for a parser: a line parser gets the file to read a block at a time, so a
        multi-gigabyte log is never in memory whole."""
        with self.lock:
            path = self.source_paths.get(sid)
            member = self.source_member.get(sid, "")
        if path is not None and parser.chunkable:
            if not member:
                return LogFile(lambda: open(path, "rb"), path.stat().st_size)
            stream = archives.open_member_stream(path, member)
            if stream is not None:
                stream.close()
                return LogFile(lambda: archives.open_member_stream(path, member), source_bytes_estimate(path))
        return self.source_bytes(sid)

    def source_head(self, sid: str, limit: int) -> bytes:
        """A bounded prefix of `source_bytes`, for callers that only sniff (field suggestions, a binary
        check). A member is still read whole — a container cannot be sliced — but it is one member."""
        with self.lock:
            path = self.source_paths.get(sid)
            member = self.source_member.get(sid, "")
        if path is None:
            raise FileNotFoundError(f"source {sid} has no file on disk")
        if member:
            stream = archives.open_member_stream(path, member)
            if stream is not None:
                with stream:
                    return stream.read(limit)
            return archives.read_member(path, member)[:limit]
        with open(path, "rb") as fh:
            return fh.read(limit)

    def _memory_skip_detail(self, size: int) -> str:
        """Why this file will not fit, and what would actually make room.

        "Free memory (or close other work)" was the old advice and it is unactionable here, because on
        a machine running nothing else the thing holding the memory IS the pool: 13.8 M interpreted
        events, 22.5 GiB, 190 MB left. An analyst reading that goes looking for another application to
        close and finds none.

        So name the pool's own share and the lever that moves it. INTERPRETING a source is what costs
        the memory — a raw line is roughly 3-4 bytes of RAM per byte of log, a parsed many-column row
        is 9-13 — so leaving a big export raw, or skipping one, frees several times its size. That is a
        decision only the analyst can make (it decides what the timeline, the graph and the field rules
        can see), which is exactly why it belongs in the message rather than in a policy.
        """
        ratio = self.pool_bytes_per_source_byte()[0]
        need_mb = int(size * ratio) // (1 << 20)
        free_mb = int(pool_headroom_bytes() * ratio) // (1 << 20)
        with self.lock:
            pool_events = len(self.events)
            interpreted = sum(1 for s in self.sources.values() if s.enrich == "enriched")
        held = ""
        if pool_events:
            held = (f" The pool itself is what is holding it: {pool_events:,} events from "
                    f"{interpreted} interpreted source{'' if interpreted == 1 else 's'}.")
        return (f"needs about {need_mb} MB of memory and this machine has {free_mb} MB free — its "
                f"events are NOT searchable.{held} Interpreting a source is what costs the memory, so "
                f"leaving a large one raw (or deleting one you are done with) frees several times its "
                f"size; more RAM for the machine is the other way. Then load it from Sources.")

    def _settle_guard(self, name: str) -> None:
        """A library read is over and the process survived it. Clear the guard — unless the read was
        stopped for memory, in which case the next start skips it rather than repeating the read."""
        if name in self._oom_files:
            self._oom_files.discard(name)
            guard_mark(name)
        else:
            guard_end(name)

    def _crash_skip_detail(self, size: int, deaths: int) -> str:
        return (f"Iris stopped while reading this file on its last {deaths} start(s) - almost certainly "
                f"out of memory: it holds about {size / 1e9:.1f} GB of log, and this machine has about "
                f"{resources.available_bytes() / 1e9:.1f} GB free. It was skipped so the rest of the "
                f"workspace could load; its events are NOT searchable. Give the machine more memory "
                f"(on Windows, raise memory in .wslconfig) or split the file, then Load anyway.")

    def _room_for(self, source_bytes: int) -> bool:
        """Is there live memory for a source of this size? Never blocks a small file.

        The estimate is MEASURED on the pool already loaded (`pool_bytes_per_source_byte`), so it
        reflects what this corpus actually costs rather than a global average — the difference
        between "this 1.1 GB export needs 57 GB" and "it needs about 4.6". Files below the floor are
        never refused: the check exists for the handful that can kill the process, and a workspace of
        small logs must not become a wall of skip notices.
        """
        if source_bytes < _MEMORY_CHECK_MIN:
            return True
        head = pool_headroom_bytes()
        if head <= 0:
            return True          # no psutil, no answer — never refuse on a number we do not have
        return source_bytes <= head

    def _install_cached_library_file(self, name: str, display: str, path: Path) -> Optional[list[Source]]:
        """Put a staged file's members straight into the pool from the cache. None = no usable entry."""
        try:
            members = pool_store.load(name)
        except Exception as exc:  # noqa: BLE001 — a cache may never break a library load
            print(f"[iris] pool cache: {name} failed to load ({type(exc).__name__}: {exc}); parsing it")
            return None
        return self._install_cached(members, name, path, "library") if members else None

    def _install_cached(self, members: list, name: str, path: Path, origin: str) -> Optional[list[Source]]:
        """Register cached members and their events. None = this build cannot use them.

        This is the whole point of `pool_store`: no read of the file, no parse, no normalization, and
        no phase-2 queue for a source that was interpreted. The registrations below mirror `add_file`
        exactly; anything it sets and this does not is a source that behaves subtly differently from a
        parsed one, which is the failure mode to watch for.
        """
        from .parsers.registry import parser_by_name

        # Decided before anything is registered: giving up half way would leave the earlier members listed
        # with a count and no events.
        for src, evs, _errors, _member in members:
            if (evs or src.events or src.state != "ERROR") and parser_by_name(src.parser) is None:
                print(f"[iris] pool cache: {name} was parsed by {src.parser!r}, which this build does "
                      f"not have; parsing it again")
                return None
        out: list[Source] = []
        events: list[Event] = []
        for src, evs, errors, member in members:
            src.origin = origin  # type: ignore[assignment]
            if src.state == "ERROR" and not evs and not src.events:
                # The refusal the container came with (see `_add_library_members`). It never had a
                # parser — `_failed_source` registers no `source_parsers` entry either — so it is
                # registered exactly as that method does it and nothing else. Restoring it is what
                # keeps "a password-protected archive is reported, never silently skipped" true
                # across a restart, now that the container is no longer re-opened to re-derive it.
                with self.lock:
                    if src.id in self.sources:
                        continue
                    self.sources[src.id] = src
                    self.source_paths[src.id] = path
                    self.source_origin[src.id] = origin
                    self.source_library[src.id] = name
                    if member:
                        self.source_member[src.id] = member
                    self.source_order.append(src.id)
                out.append(src)
                continue
            parser = parser_by_name(src.parser)
            if src.parser == "delimited (mapped)":
                # with its columns: attaching writes them to case.json, which reads the file again
                parser = DelimitedParser(fields=src.guessedFields, delimiter=src.delimiter,
                                         family=self._family_for_delimited(src.file))
            elif isinstance(parser, DelimitedParser):
                parser = DelimitedParser(family=self._family_for_delimited(src.file))
            if src.enrich == "skipped":
                src.enrich = "raw"            # `_settle_raw` below asks whether it still is
            with self.lock:
                if src.id in self.sources:
                    continue
                self.sources[src.id] = src
                self.source_paths[src.id] = path
                self.source_parsers[src.id] = parser
                self.source_origin[src.id] = origin
                self.source_library[src.id] = name
                self.source_prefix[src.id] = f"l{src.id}"
                self.source_parse_errors[src.id] = errors
                # Which member of the container this is. `add_file` sets it and this did not, so a
                # restored member could not find its own bytes: `source_bytes` fell through to the
                # whole archive and every read - the raw viewer, a re-parse - answered for the
                # wrong file. Only after a restart, on evidence that parsed correctly the first time.
                if member:
                    self.source_member[src.id] = member
                self.source_order.append(src.id)
            out.append(src)
            events.extend(evs)
        if not out:
            return None
        if events:
            self._append_events(events)
        for src in out:
            if src.enrich == "raw":
                self._settle_raw(src.id)
        return out

    def restore_library(self, entries: Optional[list[tuple[str, str]]] = None) -> int:
        """Parse staged library files into the pool. Returns the number of sources added.

        APPENDS, exactly like restore(): it is only safe because it skips every library file that is
        already represented in memory — either as a library source or as a case source it was attached
        to (`source_library` keeps the link across the attach). Calling it twice adds nothing.

        `entries` is [(on-disk name, display name)]; it defaults to reading the library index.
        """
        rows = entries if entries is not None else self._library_todo()
        added = 0
        from_cache = 0
        files_cached = 0        # staged files served from the pool cache
        files_parsed = 0        # staged files that had to be read and parsed again
        # Entries whose staged file is gone can never be read again — on this workspace one of them is
        # 3.3 GB. Swept here because this is the one place that runs when the library is known and
        # settled, and it costs a directory listing.
        try:
            dropped = pool_store.prune()
            if dropped:
                print(f"[iris] pool cache: removed {dropped} orphaned entr{'y' if dropped == 1 else 'ies'}")
        except Exception:  # noqa: BLE001 — housekeeping may never break a load
            pass
        with self.bulk_load():
            for name, display in rows:
                with self.lock:
                    if name in set(self.source_library.values()):
                        continue  # already in the pool (staged, or attached to the active case)
                    self.pool_current_file = display or name
                    self._plan_state(name, "parsing")
                path = config.LIBRARY_DIR / name
                if not path.is_file():
                    with self.lock:
                        self.pool_pending = max(0, self.pool_pending - 1)
                        self._plan_state(name, "error")
                    continue
                # Can this machine hold it AT ALL, right now? Loading a file the box cannot back does
                # not fail politely: the allocation lands, the VM cannot page it, and the process dies
                # with SIGSEGV — taking every other loaded source with it and coming back to do the
                # same thing again. Seen live on an 11.4 M-event workspace: a crash LOOP in which the
                # app was never usable long enough to delete a case. A refusal that names the file and
                # offers "load it anyway" is the honest form of the same limit.
                size = source_bytes_estimate(path)
                deaths = guard_read().get(name, 0)
                if deaths >= CRASH_SKIP_AFTER:
                    self.note_pool_skip(name, display, size, "memory", self._crash_skip_detail(size, deaths))
                    print(f"[iris] skipping {display or name}: Iris stopped while reading it on {deaths} "
                          f"previous start(s) - Load anyway from the Sources page to try again")
                    with self.lock:
                        self.pool_pending = max(0, self.pool_pending - 1)
                        self._plan_state(name, "skipped", size=size)
                    continue
                if not self._room_for(size):
                    self.note_pool_skip(name, display, size, "memory", self._memory_skip_detail(size))
                    with self.lock:
                        self.pool_pending = max(0, self.pool_pending - 1)
                        self._plan_state(name, "skipped", size=size)
                    continue
                # The parsed pool from last time, if this exact file was cached by this build. It is
                # checked BEFORE the bytes are read: on a hit the file is never opened at all, which
                # is most of the win on a 1.76 GB library. See app/pool_store.py.
                big = size >= _MEMORY_CHECK_MIN         # what fitted yesterday can kill the process today
                if big:
                    guard_begin(name)
                cached = self._install_cached_library_file(name, display, path)
                if cached is not None:
                    if big:
                        guard_end(name)
                    added += len(cached)
                    from_cache += len(cached)
                    files_cached += 1
                    with self.lock:
                        self.pool_pending = max(0, self.pool_pending - 1)
                        self.pool_loaded += 1
                        self.pool_bytes_done += self._library_size(name)
                        self.pool_current_file = ""
                        self._plan_state(name, "done", size=self._library_size(name),
                                         events=sum(s.events for s in cached))
                    continue
                try:
                    # The file is NOT read here any more — a restart used to pull every staged log into
                    # memory whole, and this library is 4.9 GB. Prove it is readable and take its size;
                    # `_add_library_members` streams the rest (or reads one archive member at a time).
                    nbytes = path.stat().st_size
                    with open(path, "rb") as probe:
                        probe.read(1)
                except OSError as exc:
                    # not a budget problem and not a parser problem — the bytes themselves are unreachable.
                    # Reported as its own reason, because the fix is on disk, not in the settings.
                    self.note_pool_skip(name, display, 0, "unreadable",
                                        f"could not be read from the library on disk ({config.safe_os_error(exc)}) — its events are NOT searchable")
                    with self.lock:
                        self.pool_pending = max(0, self.pool_pending - 1)
                        self._plan_state(name, "error")
                    continue
                if not big:                 # it counts the starts that died, so once per start
                    guard_begin(name)
                sids = self._add_library_members(name, display, None, background_ok=False)
                self._settle_guard(name)
                added += len(sids)
                files_parsed += 1
                with self.lock:
                    self.pool_pending = max(0, self.pool_pending - 1)
                    self.pool_loaded += 1
                    self.pool_bytes_done += nbytes
                    self.pool_current_file = ""
                    self._plan_state(name, "done", size=nbytes, events=sum(s.events for s in sids))
        if from_cache or files_parsed:
            # The two cheaper caches both announce themselves (`[iris] graph cache: ...`, `[iris]
            # search index cache: ...`); the one that can cost HOURS said nothing at all, so a restart
            # that silently re-parsed a 1.76 GB library was indistinguishable from one that restored
            # it in seconds. `pool_store` only ever logged failures.
            print(f"[iris] pool cache: {files_cached} of {files_cached + files_parsed} staged file(s) "
                  f"restored ({from_cache} source(s)); {files_parsed} parsed"
                  + ("" if not files_parsed else " - a changed file, or a parser/normalizer change since"
                                                 " they were cached (detect.py is deliberately not part"
                                                 " of that key)"))
        if from_cache:
            # Restored events carry the detections they were saved with, so the tally has to include
            # them. It is counted here, after the bulk buffer has flushed — inside the loop the events
            # are still in `_pending` and `self.events` would tally to zero. The caller's single
            # `_run_detections()` pass re-stamps everything anyway (that is also what corrects a
            # detection whose RULE changed since the file was cached); this keeps the count honest for
            # a caller that does not run one.
            with self.lock:
                self.rules_fired = sum(len(e.detections) for e in self.events)
        return added

    @staticmethod
    def _library_size(name: str) -> int:
        try:
            return (config.LIBRARY_DIR / name).stat().st_size
        except OSError:
            return 0

    def _library_todo(self) -> list[tuple[str, str]]:
        """Staged files that are not already in the pool, in library-index order."""
        from .routers.library import library_entries  # local import: routers import the store

        with self.lock:
            have = set(self.source_library.values())
        return [(name, display) for name, display in library_entries() if name not in have]

    def load_library(self, background_ok: bool = True) -> bool:
        """Bring the case-less pool up to date. Returns True when the work was handed to a thread.

        Startup calls this. The pool has NO size ceiling — a real library held 589 MB across ~40 files —
        and cases.startup() runs inside the FastAPI lifespan, so parsing inline there meant /api/health
        never answered and the container went `unhealthy`. Anything over LIBRARY_SYNC_LIMIT therefore
        loads in a daemon thread while the API serves requests; `pool_loading` / `pool_pending` report it.

        ONE load at a time. Opening a case asks for this too, and a second loader beside the startup one
        read the file the first was in the middle of as well: every line of it was in the pool twice. The
        running load is told to look again when it is through.
        """
        with self.lock:
            if self._library_loading:
                self._library_again = True
                return True
            self._library_loading, self._library_again = True, False
        try:
            return self._load_library(background_ok)
        except BaseException:
            self._library_done()
            raise

    def _library_done(self) -> None:
        """The load is over; start the one that was asked for meanwhile, if files are still missing."""
        with self.lock:
            self._library_loading = False
            again, self._library_again = self._library_again, False
            waiting = {sid for sid, s in self.sources.items() if s.enrich in ("queued", "enriching")}
        if again:
            self.load_library()
        else:
            pool_store.reconcile_requests(waiting)

    def _load_library(self, background_ok: bool) -> bool:
        rows = self._library_todo()
        if not rows:
            self._library_done()
            return False
        budget = pool_budget_bytes()
        total = 0
        take: list[tuple[str, str]] = []
        # WHICH files were left out, not just how many: these are usually the biggest logs in the library
        # (on the real one, 2 files of 263 MB out of 61), and a file missing from search is indistinguishable
        # from a search that legitimately found nothing.
        skips: "OrderedDict[str, PoolSkip]" = OrderedDict()
        for name, display in rows:
            try:
                size = (config.LIBRARY_DIR / name).stat().st_size
            except OSError:
                size = 0
            if budget and total + size > budget and take:
                skips[name] = PoolSkip(
                    fileName=name, displayName=display or name, size=size, reason="budget",
                    budgetBytes=budget, usedBytes=total,
                    detail=(f"{size / 1e6:.0f} MB would take the workspace pool past its {budget / 1e6:.0f} MB "
                            f"memory budget ({total / 1e6:.0f} MB already loaded). Its events are NOT searchable. "
                            f"Raise IRIS_POOL_MAX_MB (0 = unlimited) or remove other sources, then load it."))
                continue
            take.append((name, display))
            total += size
        rows = take
        with self.lock:
            self.pool_skips = skips
            self.pool_plan = OrderedDict(
                (name, {"file": display or name, "size": self._library_size(name), "state": "pending", "events": 0})
                for name, display in rows)
            self.pool_pending = len(rows)
            self.pool_loaded = 0
            self.pool_loading = True
            self.pool_bytes_total = total
            self.pool_bytes_done = 0
            self.pool_current_file = ""
            self.pool_started_ts = time.time()
        if skips:
            print(f"[iris] {len(skips)} library file(s) left unparsed: the case-less pool is capped at "
                  f"{budget / 1e6:.0f} MB of log (IRIS_POOL_MAX_MB). Not searchable until loaded: "
                  + ", ".join(f"{s.displayName} ({s.size / 1e6:.0f} MB)" for s in skips.values()))

        def run() -> None:
            try:
                self.restore_library(rows)
            except Exception as exc:  # a corrupt staged file must never take the workspace down
                print(f"[iris] library pool load failed: {exc}")
            finally:
                # The pool is COMPLETE here: every file is parsed (or reported skipped) and every
                # cached source came back carrying the detections it was saved with. The catalogue
                # pass that follows only re-stamps what a RULE change since caching would alter, and
                # it is minutes of one core on a large workspace — 9 min at 13.8 M events, measured.
                # It used to run right here, before `pool_loading` cleared, so the whole time the UI
                # said "loading", the graph stayed paused and nothing said what was actually going
                # on. Clear the load first — the workspace is usable — and run the pass where every
                # other post-commit pass now runs: in the background, visible as `detectionsRefreshing`.
                with self.lock:
                    self.pool_loading = False
                    self.pool_pending = 0
                    self.pool_current_file = ""
                    self.pool_bytes_done = self.pool_bytes_total
                self.bump()
                # `resave_cache=True` ONLY here: this is the pass that corrects a stamp the cache
                # wrote under older rules, and writing the correction back is what stops every
                # restart from rebuilding the whole derived layer twice. See _resave_pool_cache.
                # `full=True` for the same reason: a cached stamp is only corrected by re-running
                # every rule, and this is the one caller whose events were not stamped by THIS
                # catalogue on the way in.
                self._refresh_detections_async(resave_cache=True, full=True)

        def run_and_finish() -> None:
            try:
                run()
            finally:
                self._library_done()

        if background_ok and total > LIBRARY_SYNC_LIMIT:
            print(f"[iris] loading {len(rows)} library file(s) ({total / 1e6:.0f} MB) in the background")
            threading.Thread(target=run_and_finish, daemon=True).start()
            return True
        run()
        self._library_done()
        return False

    def load_pool_file(self, name: str, display: str = "") -> list[Source]:
        """Parse ONE staged library file into the pool NOW, ignoring the startup budget.

        The deliberate escape hatch behind POST /api/library/unattached/{name}/load: the budget is a
        machine-wide guess, and the analyst may need exactly the file it skipped. Callers must do the
        memory sanity check (`pool_headroom_bytes`) first — this method only refuses to pretend, so if
        the parse fails the source lands in the pool in state ERROR carrying the reason.
        """
        path = config.LIBRARY_DIR / Path(name).name
        if path.name in self._library_reading:
            return []       # clicked twice, or the startup load has reached it
        with open(path, "rb") as probe:   # OSError is the caller's to report, before anything changes
            probe.read(1)
        guard_begin(path.name, reset=True)
        with self.bulk_load():
            added = self._add_library_members(path.name, display or path.name, None, background_ok=True)
        self._settle_guard(path.name)
        self.clear_pool_skip(path.name)
        # The same shape `_parse_source` settled on, and for the reason its comment already gives:
        # this path used to run the WHOLE catalogue over the WHOLE pool, synchronously, on the
        # request thread - "minutes at parsing 100 % with nothing on screen saying why". Bulk mode
        # suppresses the per-file stamp, so the events that just arrived are stamped here (work
        # proportional to the FILE), and the only thing that can genuinely change for the events
        # already in the pool - windowed BURST rules, whose density moves when neighbours arrive -
        # is corrected on a background thread that coalesces repeated loads.
        new_sids = {src.id for src in added}
        if new_sids:
            fresh = self._events_of(new_sids)
            if fresh:
                self._stamp_detections(fresh)
        self.bump()
        self._refresh_detections_async()
        return added

    def add_library_file(self, name: str, display: str, data: "Optional[bytes]" = None) -> list[Source]:
        """Parse a freshly staged library file into the pool (the bytes are already on disk).

        Never materialises a case and never writes into cases/ — that guarantee is the whole point of
        staging: an upload must not conjure a case the analyst did not create.

        `data` is optional and callers should leave it out: the bytes ARE on disk by the time this runs,
        so handing them in as well is a second full copy of the upload for no benefit. It stays
        accepted for the callers that legitimately hold bytes with no file behind them (tests).
        """
        return self._add_library_members(name, display, data, background_ok=True)

    def attach_library_source(self, name: str) -> list[Source]:
        """Attach a staged library file to the ACTIVE case, MOVING it inside the pool rather than
        re-parsing it.

        The events already exist and keep their ids: the source's origin flips to 'case' and a copy of the
        bytes is written into the case's uploads so the case stays self-contained on disk. Re-parsing here
        is what would double-count the file, so it must never happen. Returns [] when the file is not in
        the pool (an archive, or a file staged by an older build), and the caller falls back to ingest.
        """
        with self.lock:
            mine = [s for s in self.source_order if self.source_library.get(s) == name]
            # already attached to THIS case: attaching again is a no-op, not a second copy
            if mine and all(self.source_origin.get(s) == "case" for s in mine):
                return [self.sources[s] for s in mine]
            sids = [s for s in mine if self.source_origin.get(s) == "library"]
            if not sids:
                return []
        self._materialise()
        out: list[Source] = []
        # every member of a staged container shares one file on disk, so the bytes are copied ONCE
        dest = self.upload_dir / name
        staged = config.LIBRARY_DIR / name
        try:
            self.upload_dir.mkdir(parents=True, exist_ok=True)
            if staged.is_file():
                shutil.copyfile(staged, dest)      # not read_bytes(): a multi-GB capture whole in RAM
            else:
                dest = staged
        except OSError:
            dest = staged
        for sid in sids:
            src = self.sources[sid]
            with self.lock:
                self.source_origin[sid] = "case"
                self.source_paths[sid] = dest
                # source_library[sid] stays: it is what stops restore_library() re-adding these bytes
            out.append(src)
        with self.lock:
            self.bump()
        return out

    def _stage_into_library(self, sid: str) -> str:
        """Copy a case upload into `library/` so it can be detached, and register it.

        The name follows the staging convention `<8 hex>_<sanitized>` because `library_sid()` DERIVES the
        source id from it. A source that came from the library gets its old name back (its staged copy
        went when its case was deleted), and with it the ids it has now. The bytes are copied rather than
        moved: the copy under `cases/<id>/uploads/` is removed by detach_case_source once nothing reads
        it, and a failure part-way must never leave the case pointing at a file that is no longer there.
        """
        with self.lock:
            src = self.sources.get(sid)
            path = self.source_paths.get(sid)
            member = self.source_member.get(sid, "")
            name = self.source_library.get(sid, "")
        if src is None or path is None or not Path(path).is_file():
            return ""
        # what is staged is the FILE, so a member's archive is what it is listed as
        original = member.partition("!")[0] or src.file or "upload.log"
        with self.lock:
            mine = [s for s in self.source_order if s == sid or (name and self.source_library.get(s) == name)]
            mapped = {s: p for s in mine if isinstance(p := self.source_parsers.get(s), DelimitedParser) and p.mapping}
        if not re.fullmatch(r"[0-9a-f]{8}_[A-Za-z0-9._-]+", name):
            name = f"{uuid.uuid4().hex[:8]}_{_plain_name(original)}"
            mapped = {self.library_sid(name): p for s, p in mapped.items() if s == sid}  # the id it gets there
        config.LIBRARY_DIR.mkdir(parents=True, exist_ok=True)
        target = config.LIBRARY_DIR / name
        try:
            shutil.copy2(path, target)
        except OSError:
            return ""
        # The library index is what gives a staged file its display name and upload time; without an
        # entry the Sources page would show the sanitized on-disk name instead.
        try:
            from .routers.library import _update_library_index  # lazy: routers import the store
            entry: dict[str, Any] = {"file": original, "size": target.stat().st_size,
                                     "uploadedAt": to_iso(datetime.now(UTC))}
            if mapped:
                entry["mappings"] = {s: {"fields": list(p.mapping), "delimiter": p.delimiter}
                                     for s, p in mapped.items()}
            # under the ONE index lock — an unlocked read-modify-write here raced the upload lanes
            _update_library_index(lambda idx: idx.__setitem__(name, entry) or True)
        except (OSError, ValueError):
            pass  # the file is staged either way; only its pretty name is lost
        with self.lock:
            self.source_library[sid] = name
        return name

    def detach_case_source(self, sid: str) -> list[Source]:
        """The inverse of attach_library_source: take a source back OUT of the case and leave it in the
        case-less pool.

        Scoping a case is a choice the analyst makes in both directions, so "add this pool source" needs
        an "and take it back out" that is not a delete: the events stay in the pool (same ids, no
        re-parse, nothing removed from search), only the case's claim on them goes away. The case's copy
        of the bytes is removed once no source reads from it any more; the staged library file — which is
        the copy that survives every case delete — is left alone.

        A source ATTACHED FROM the library detaches straight back: its bytes are still staged and its
        event ids carry the persisted `l<sid>` prefix, so it comes back identically after a restart.

        A file UPLOADED STRAIGHT INTO the case has no case-less copy, and refusing there left the analyst
        with only one way out of a mis-filed upload: delete the evidence. So the bytes are STAGED into
        the library first (`_stage_into_library`) and the same detach then runs. Nothing is re-parsed and
        no event id changes in this process; on the next restart the file is restored as a library source
        and its ids take the `l<sid>` form, exactly as if it had been uploaded to the library — which is
        what it now is. Returns [] only when the bytes are gone.
        """
        with self.lock:
            if sid not in self.sources or self.source_origin.get(sid) != "case":
                return []
            name = self.source_library.get(sid) or ""
        if not name or not (config.LIBRARY_DIR / name).is_file():
            name = self._stage_into_library(sid)
        if not name or not (config.LIBRARY_DIR / name).is_file():
            return []
        # every member of an expanded container shares one staged file — detach them together, or the
        # case would keep half a container and restore_library() would find the other half already in memory
        with self.lock:
            sids = [s for s in self.source_order
                    if self.source_library.get(s) == name and self.source_origin.get(s) == "case"]
        staged = config.LIBRARY_DIR / name
        out: list[Source] = []
        for s in sids:
            with self.lock:
                old = self.source_paths.get(s)
                self.source_origin[s] = "library"
                self.source_paths[s] = staged
                out.append(self.sources[s])
            if old is not None and old != staged:
                with self.lock:
                    still_used = any(p == old for p in self.source_paths.values())
                if not still_used:
                    try:
                        old.unlink(missing_ok=True)
                    except OSError:
                        pass
        with self.lock:
            # curated entries pointing at events that are no longer the case's own sources are still
            # valid — the case set is a selection over the whole pool — so it is deliberately untouched
            self.bump()
        self.save_meta()
        return out

    # -------------------------------------------------------------- ingest
    @staticmethod
    def expand_upload(filename: str, data: bytes) -> list[tuple[str, bytes]]:
        """Members of an uploaded container, or the file itself. See parsers.archives.expand.

        Kept for callers that only want the bytes; anything user-facing should use expand_upload_ex so a
        password-protected / bombed / traversing archive can be reported instead of silently ingesting
        nothing.
        """
        return archives.expand(filename, data).members

    @staticmethod
    def expand_upload_ex(filename: str, data: bytes) -> "archives.Expanded":
        """Expansion WITH the problems: encrypted archives, zip-slip members and tripped bomb caps.

        Member names carry provenance — `incident.zip!var/log/auth.log` — so Source.file / Event.file show
        which archive (and which path inside it) a line came from.
        """
        return archives.expand(filename, data)

    def _add_member(self, name: str, blob: "Optional[bytes]", **kw) -> Source:
        """`add_file` for ONE member of a container, where a failure is that member's and nobody else's.

        A bundle is one upload but many files, and they are independent evidence: an .xlsx that is
        really a plain zip, a member the parser blows up on, a name the filesystem refuses. Registering
        the member sources with a list comprehension meant the first raise abandoned every member after
        it AND failed the request, so one unreadable file inside a 200-file archive took the other 199
        out of the pool with it — reported as an upload that fails on "this file is a plain ZIP archive".
        The failure becomes an ERROR source instead: named, explained, and next to the members that did
        parse. `_parse_source` already does this for a parser that raises; this covers everything
        around it (the sniff, the staging write, the queueing).
        """
        sid = kw.pop("sid", None) or uuid.uuid4().hex[:8]
        try:
            return self.add_file(name, blob, sid=sid, **kw)
        except enrich.OutOfMemoryForSource as exc:
            lib = kw.get("library_name", "")
            if lib:
                self._oom_files.add(lib)
            print(f"[iris] ingest: {name}: {exc}")
            return self._failed_source(sid, name, str(exc),
                                       size=len(blob) if blob is not None else 0,
                                       path=kw.get("path"), origin=kw.get("origin", "case"),
                                       library_name=lib, member=kw.get("member", ""))
        except Exception as exc:
            traceback.print_exc()
            print(f"[iris] ingest: {name}: {type(exc).__name__}: {exc}")
            return self._failed_source(sid, name, _why(exc, name),
                                       size=len(blob) if blob is not None else 0,
                                       path=kw.get("path"), origin=kw.get("origin", "case"),
                                       library_name=kw.get("library_name", ""), member=kw.get("member", ""))

    def _failed_source(self, sid: str, filename: str, message: str, size: int = 0,
                       path: "Optional[Path]" = None, origin: str = "case",
                       library_name: str = "", member: str = "") -> Source:
        """Mark one source ERROR — updating the row `add_file` already registered, if it got that far.

        Creating a second source instead would leave the first stuck at PARSING forever, which is the
        one state the UI reads as "still working".
        """
        origin = "library" if origin == "library" else "case"
        with self.lock:
            src = self.sources.get(sid)
            if src is None:
                src = Source(id=sid, file=filename, parser="", events=0, range=None, confidence=0.0,
                             state="ERROR", size=size, sample="", error=message,
                             origin=origin)  # type: ignore[arg-type]
                self.sources[sid] = src
                if path is not None:
                    self.source_paths[sid] = path
                self.source_origin[sid] = origin
                if library_name:
                    self.source_library[sid] = library_name
                if member:
                    self.source_member[sid] = member
                self.source_order.append(sid)
            else:
                src.state = "ERROR"  # type: ignore[assignment]
                src.error = message
                if src.enrich in ("raw", "queued", "enriching"):
                    src.enrich = "error"  # type: ignore[assignment]
                    src.enrichError = message
        self.bump()
        return src

    def ingest_upload(self, filename: str, data: bytes) -> list[Source]:
        """Expand a container, ingest what came out, and surface what did NOT as an ERROR source.

        The single entry point for user-facing ingest (POST /api/sources, POST /api/library/attach): an
        archive that is password protected, tripped the zip-bomb caps, tried to escape its root or needs an
        optional package Iris does not have becomes an ERROR source carrying the explanation, so the
        analyst sees why nothing was ingested instead of an empty upload.
        """
        expanded = self.expand_upload_ex(filename, data)
        members = expanded.members
        if expanded.errors:
            # A container we could not open comes back as itself; ingesting that as binary strings on top
            # of the ERROR notice would just be noise.
            members = [(n, b) for n, b in members if not (n == filename and b is data)]
        out = [self._add_member(name, blob) for name, blob in members]
        if expanded.errors:
            out.append(self.add_error_source(filename, data, " ".join(expanded.errors)[:2000]))
        return out

    def ingest_upload_path(self, filename: str, staged: Path) -> list[Source]:
        """`ingest_upload` starting from bytes ALREADY ON DISK, which is where an upload now lands.

        Same contract: expand the container, ingest what came out, and surface what did NOT as an ERROR
        source. What changes is that a file which is not a container is never read — it is already at
        `staged`, so the source simply points there and phase 1 streams it. `expand_path` answers "is
        this an archive?" from a 64 KB head, so deciding that a 1.9 GB capture is not one costs 64 KB.
        """
        expanded = archives.expand_path(filename, staged)
        if expanded.passthrough or expanded.stream is not None:
            (name, member, _none, codec), = self._member_rows(filename, expanded)
            out = [self.add_file(name, None, path=staged, member=member, stream_codec=codec)]
            if codec and archives.damage_in(staged):
                out.append(self.add_error_source(filename, None, f"{filename}: {archives.damage_in(staged)}",
                                                 path=staged))
            return out
        members = expanded.members
        if expanded.errors:
            # A container we could not open comes back as itself; ingesting that as binary strings on
            # top of the ERROR notice would just be noise.
            members = [(n, b) for n, b in members if n != filename]
        out = [self._add_member(name, blob) for name, blob in members]
        if expanded.errors:
            # the refusal names the file the analyst uploaded, and its bytes stay where they were staged
            out.append(self.add_error_source(filename, None, " ".join(expanded.errors)[:2000], path=staged))
        elif not out:
            # an empty container: keep the upload visible rather than reporting nothing at all
            out = [self.add_file(filename, None, path=staged)]
        else:
            # the members were written to their own files; the staged copy has no reader left.
            # Best effort: on Windows a scanner can hold a freshly written file for a moment, and a
            # PermissionError here must not fail an upload whose sources are already in the pool.
            try:
                staged.unlink(missing_ok=True)
            except OSError as exc:
                print(f"[iris] staged copy of {filename} not removed: {config.safe_os_error(exc)}", flush=True)
        return out

    def add_error_source(self, filename: str, data: Optional[bytes], message: str,
                         path: Optional[Path] = None) -> Source:
        """Register a source that could NOT be ingested, so the failure is visible in the UI.

        Used for archives Iris refuses to expand (password protected, bomb caps tripped, unsupported
        format). The original bytes are still written to the case so the analyst can download them.
        """
        self._materialise()
        sid = uuid.uuid4().hex[:8]
        if path is None:
            path = self.upload_dir / f"{sid}_{re.sub(r'[^A-Za-z0-9._-]', '_', filename)}"
            try:
                self.upload_dir.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data or b"")
            except OSError:
                pass
        if data is None:
            try:
                size = path.stat().st_size
            except OSError:
                size = 0
        else:
            size = len(data)
        src = Source(id=sid, file=filename, parser="archive", events=0, range=None, confidence=0.0,
                     state="ERROR", size=size, sample=f"<{size:,} bytes>", error=message)
        with self.lock:
            self.sources[sid] = src
            self.source_paths[sid] = path
            self.source_origin[sid] = "case"
            self.source_order.append(sid)
            self.bump()
        return src

    def add_file(self, filename: str, data: Optional[bytes] = None, background_ok: bool = True,
                 sid: Optional[str] = None, path: Optional[Path] = None, origin: str = "case",
                 library_name: str = "", id_prefix: str = "", member: str = "",
                 stream_codec: str = "") -> Source:
        """Register and parse a raw file into the pool. Files above SYNC_LIMIT parse in a background thread.

        `stream_codec` (with `data=None`) says the file at `path` is ONE compressed payload — `member`
        names it — and is read through the decompressor: sniffed from its decompressed head, sized by
        what it decompresses to, and streamed through phase 1. See `archives.stream_single`.

        origin='library' means the bytes live in $IRIS_DATA_DIR/library/ and belong to no case: the source
        is parsed and searchable, but it is never written into case.json and a pending case stays pending.

        **`data=None` means "the bytes are the file at `path`"** and is how a large upload avoids ever
        existing in memory: the sniff reads a bounded head, the size comes from `stat()`, and phase 1
        streams the file a chunk at a time. Pass `data` only when the caller genuinely holds bytes that
        are NOT simply the contents of `path` — which is one case, an expanded archive member, and that
        one passes `member` too so `source_bytes()` can find it again.
        """
        if origin != "library":
            self._materialise()
        sid = sid or uuid.uuid4().hex[:8]
        if path is None:
            path = self.upload_dir / f"{sid}_{re.sub(r'[^A-Za-z0-9._-]', '_', filename)}"
            try:
                self.upload_dir.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data or b"")
            except OSError as exc:
                # Swallowing this registered a source whose bytes were never on disk: phase 2 later
                # failed with a bare FileNotFoundError and a restart lost the member for good.
                raise OSError(f"could not write {filename} into the case ({config.safe_os_error(exc)})") from exc
        streamed = data is None
        if streamed and stream_codec:
            # The PAYLOAD is what gets sniffed and counted, exactly as when it was a decompressed blob.
            size = source_bytes_estimate(path)
            with archives.open_single(path, stream_codec) as fh:
                head = fh.read(SNIFF_HEAD_BYTES)
        elif streamed:
            # Never read the whole file to answer "what is this?" — the sniffer only ever looks at a
            # prefix, and this branch exists precisely because the file can be gigabytes.
            try:
                size = path.stat().st_size
            except OSError:
                size = 0
            with open(path, "rb") as fh:
                head = fh.read(SNIFF_HEAD_BYTES)
        else:
            size, head = len(data), data
        fp = fingerprint(filename, head)
        parser = fp.parser
        if isinstance(parser, DelimitedParser):
            parser = DelimitedParser(family=self._family_for_delimited(filename))
        src = Source(id=sid, file=filename, parser=parser.name, events=0, range=None, confidence=fp.confidence,
                     state="PARSING", size=size, sample=fp.sample,
                     origin="library" if origin == "library" else "case")  # type: ignore[arg-type]
        with self.lock:
            self.sources[sid] = src
            self.source_paths[sid] = path
            self.source_parsers[sid] = parser
            self.source_origin[sid] = "library" if origin == "library" else "case"
            if library_name:
                self.source_library[sid] = library_name
            if id_prefix:
                self.source_prefix[sid] = id_prefix
            if member:
                self.source_member[sid] = member
            self.source_order.append(sid)
        if self._raw_first_ok(parser):
            # Phase 1: the lines land in the pool and the index NOW; the parse and the normalization that
            # cost 85% of ingest are queued behind it. See app/enrich.py for the measurements.
            sig = pool_store.signature(library_name) if id_prefix == f"l{sid}" and pool_store.enabled() else ""
            events = self._raw_source(sid, data, fp.state, fp.confidence, path=path if streamed else None,
                                      size=size, codec=stream_codec)
            if not self._settle_raw(sid) and sig:
                self._cache_raw_later(sid, events, sig)
            return self.sources[sid]
        # `data=None` reaches _parse_source, which loads the bytes itself — on the PARSE thread for a
        # big file, so the request that started the ingest never holds them.
        if background_ok and size > SYNC_LIMIT:
            threading.Thread(target=self._parse_source, args=(sid, data, fp.state, fp.confidence), daemon=True).start()
        else:
            self._parse_source(sid, data, fp.state, fp.confidence)
        return self.sources[sid]

    def _settle_raw(self, sid: str) -> bool:
        """What happens to a source whose raw lines have just arrived. True when it was queued."""
        library = self.source_origin.get(sid) == "library"
        if library and pool_store.was_skipped(sid):
            # The analyst declined phase 2 for this file before the restart. Re-asking would undo
            # the decision, and on a big workspace it is the decision that unblocked their screen.
            with self.lock:
                self.sources[sid].enrich = "skipped"  # type: ignore[assignment]
            return False
        # asked for before the restart: `requeue_unenriched` has run long before a big library is loaded
        return (settings_auto_enrich() or (library and pool_store.was_requested(sid))) and self.queue_enrichment(sid)

    def _cache_raw_later(self, sid: str, events: list[Event], sig: str) -> None:
        """Keep a library source's uninterpreted lines for the next start, on a thread: nobody waits for it."""
        with self.lock:
            src = self.sources.get(sid)
            src = src and src.model_copy(update={"enrich": "raw"})
        if src is None:
            return
        with self._raw_cache_lock:
            self._raw_cache_queue.append((src, events, sig))
            if self._raw_cache_thread is None:
                self._raw_cache_thread = threading.Thread(target=self._cache_raw_worker, daemon=True,
                                                          name="iris-raw-cache")
                self._raw_cache_thread.start()

    def _cache_raw_worker(self) -> None:
        time.sleep(0.5)            # the upload that asked is still being answered, and this would hold it up
        while True:
            with self._raw_cache_lock:
                if not self._raw_cache_queue:
                    self._raw_cache_thread = None
                    return
                src, events, sig = self._raw_cache_queue.popleft()
            sid = src.id
            try:
                with self.lock:
                    name = self.source_library.get(sid, "")
                    member = self.source_member.get(sid, "")

                def still() -> bool:            # not interpreted meanwhile, nor deleted
                    with self.lock:
                        now = self.sources.get(sid)
                        return now is not None and now.enrich != "enriched" and now.events == len(events)
                if still():
                    pool_store.save_member(name, src, events, 0, member, sig=sig, still=still)
            except Exception as exc:  # noqa: BLE001 — a cache write may never fail an ingest
                print(f"[iris] pool cache: could not cache {sid} ({type(exc).__name__}: {exc})")

    def wait_raw_cache(self, timeout: float = 60.0) -> bool:
        """Block until every raw source is on disk. Tests only."""
        thread = self._raw_cache_thread
        if thread is not None:
            thread.join(timeout)
        return self._raw_cache_thread is None

    @staticmethod
    def _raw_first_ok(parser) -> bool:
        """Can this container be shown as raw lines before it is parsed?

        Only line-oriented TEXT can. An EVTX record, a SQLite row, a PDF page or an OCR'd screenshot has
        no readable text until its parser has produced it, so a "raw" import of one would import nothing
        at all — those parse fully on ingest and are born `enriched`.
        """
        if getattr(parser, "binary", False):
            return False
        return bool(getattr(parser, "chunkable", False)) or getattr(parser, "family", "") in _RAW_FIRST_FAMILIES

    def _raw_source(self, sid: str, data: Optional[bytes], state: str, confidence: float,
                    path: Optional[Path] = None, size: int = 0, codec: str = "") -> list[Event]:
        """Phase 1 of a two-phase ingest: raw lines into the pool, nothing interpreted. Returns them.

        `path` (with `data=None`) reads the file a chunk at a time instead of holding it — see
        `enrich.raw_events_from_file`. The events are identical either way; what changes is that a
        1.9 GB capture is no longer in this process as bytes AND as a decoded str AND as a list of
        every line, on top of the events themselves.
        """
        from .jobs import PARSE_PROGRESS

        src = self.sources[sid]
        parser = self.source_parsers[sid]
        total = size if data is None else len(data)
        PARSE_PROGRESS.start(sid, src.file, total)
        with self.lock:
            prefix = self.source_prefix.get(sid, "")
            base = self._event_seq
        def tick(done: int, n: int) -> None:
            PARSE_PROGRESS.advance(sid, done=done, events=n, phase="reading")

        first_id = 1 if prefix else base + 1
        if data is None and path is not None:
            events = enrich.raw_events_from_file(sid, src.file, parser.family, path, prefix,
                                                 first_id=first_id, progress=tick, total=total,
                                                 codec=codec)
        else:
            events = enrich.raw_events(sid, src.file, parser.family, data or b"", prefix,
                                       first_id=first_id, progress=tick)
        PARSE_PROGRESS.advance(sid, done=total, events=len(events), phase="merging")
        if not prefix:
            # Reserve the id range AFTER the parse, in one step, exactly as `_finish_batches` does.
            # `base` was read before the parse and the counter advanced after it, so two of the four
            # upload lanes both minted e{base+1}... — measured: two 120 k-line files in parallel gave
            # 240 000 events with 120 000 distinct ids. The ids were stamped from the provisional
            # base as the lines streamed in; if another lane moved the counter meanwhile, re-stamp.
            with self.lock:
                start = self._event_seq
                self._event_seq += len(events)
                self.source_id_base[sid] = start
            if start != base:
                for i, ev in enumerate(events):
                    ev.id = f"e{start + i + 1:x}"
        with self.lock:
            gone = sid not in self.sources
        if gone:
            # deleted while phase 1 was reading it: nothing may put its lines into the pool now
            PARSE_PROGRESS.finish(sid)
            return events
        with self.lock:
            src.events = len(events)
            src.state = state  # type: ignore[assignment]
            src.confidence = confidence
            src.range = None          # nothing has been timestamped yet, and no one may pretend otherwise
            src.enrich = "raw"        # type: ignore[assignment]
            self.source_parse_errors[sid] = 0
        self._append_events(events)
        PARSE_PROGRESS.finish(sid)
        self.bump()
        metrics.finish_progress(sid, len(events), total)
        return events

    def queue_enrichment(self, sid: str) -> bool:
        """Mark a source as waiting for phase 2 and hand it to the worker.

        The STATE and the QUEUE are set together, in that order, because they answer the same question in
        two places: `Source.enrich` is what every screen and `GET /api/case` read, `enrich.QUEUE` is what
        actually does the work. Submitting without marking left a source reading `raw` while it sat in the
        queue, so the workspace banner counted it as "never going to be interpreted" when it was next up.
        Returns False when the source is unknown or is already `enriched` — see routers/sources.py for the
        state rules; this is the one place that writes them.
        """
        with self.lock:
            src = self.sources.get(sid)
            if src is None or src.enrich == "enriched":
                return False
            if src.enrich not in ("queued", "enriching"):
                src.enrich = "queued"  # type: ignore[assignment]
                src.enrichError = None
        pool_store.remember_skip(sid, False)   # asking for it back cancels the persisted decision
        # ...and the request itself outlives the process, for the same reason the skip does: with
        # autoEnrich off a restart re-parses this file as `raw` and nothing would ever ask again.
        pool_store.remember_request(sid, True)
        enrich.QUEUE.submit(sid)
        return True

    def skip_enrichment(self, sid: str) -> bool:
        """The analyst declines phase 2 for this source: cancel it from the queue and mark it `skipped`.

        A source ALREADY being enriched is not skippable and this returns False — the parse is running,
        it replaces the source's events when it lands, and recording "skipped" would be a claim about the
        pool that stops being true a few seconds later. `enrich_source` also refuses to start on a
        `skipped` source, so cancelling first and marking second cannot race into a started run.
        """
        enrich.QUEUE.cancel(sid)
        with self.lock:
            src = self.sources.get(sid)
            if src is None or src.enrich in ("enriching", "enriched"):
                return False
            src.enrich = "skipped"  # type: ignore[assignment]
            origin = self.source_origin.get(sid, "case")
        if origin == "library":
            # The DECISION outlives the process. Without this a restart re-parses the file as raw and
            # `autoEnrich` queues it straight back, so "skip the rest" — the way out of a blocked
            # Graph screen — would silently undo itself on the next boot.
            pool_store.remember_skip(sid, True)
            pool_store.remember_request(sid, False)   # the opposite decision, and it is the later one
        return True

    def requeue_unenriched(self) -> int:
        """Re-submit every source still waiting for phase 2. Called once, at startup.

        A source that was raw or mid-enrichment when the process died would otherwise sit in the pool as
        raw lines forever — searchable, but with no timestamps, fields or detections and nothing left
        that would ever give it any. 'skipped' is the analyst's decision and is never overridden.

        With `ingest.autoEnrich` OFF, a `raw` source is left alone: off means nothing enriches on its own,
        and a restart is not a request. A source that was already `queued`/`enriching` WAS asked for —
        either by the analyst or by the setting before it changed — so that request survives the restart.
        """
        auto = settings_auto_enrich()
        with self.lock:
            states = ("raw", "queued", "enriching") if auto else ("queued", "enriching")
            # `was_requested` is what carries an explicit "interpret this file" across the restart:
            # the source itself comes back `raw`, so without it the click is silently dropped. A
            # source that already SETTLED (enriched / skipped / error) is never re-queued by it -
            # `states` still decides that, and the request is cleared when it settles anyway.
            pending = [sid for sid, src in self.sources.items()
                       if src.enrich in states
                       or (src.enrich == "raw" and pool_store.was_requested(sid))]
            for sid in pending:
                self.sources[sid].enrich = "queued"  # type: ignore[assignment]
        # A request that has been honoured (or that names a staged file which is gone) is dropped
        # here rather than on the worker's completion path: that would be a file read and a write
        # per source, for a set that is empty on almost every boot. Not while the library is still
        # loading: a request for a file that is not here yet is not one to forget.
        if not self._library_loading:
            pool_store.reconcile_requests(set(pending))
        for sid in pending:
            enrich.QUEUE.submit(sid)
        return len(pending)

    def enrich_task(self, sid: str) -> Optional[tuple]:
        """What a worker process needs to parse this source on its own: (path, member, parser, file,
        family, size). None when the source is gone or already settled. Marks it `enriching`."""
        with self.lock:
            src = self.sources.get(sid)
            path = self.source_paths.get(sid)
            parser = self.source_parsers.get(sid)
            member = self.source_member.get(sid, "")
            if src is None or path is None or parser is None or src.enrich in ("enriched", "skipped"):
                return None
            src.enrich = "enriching"  # type: ignore[assignment]
            size = src.size
        from .jobs import PARSE_PROGRESS
        PARSE_PROGRESS.start(sid, src.file, size)
        PARSE_PROGRESS.advance(sid, done=0, phase="enriching")
        # positional for parsers.parallel.parse_whole(path, member, parser, sid, filename, family)
        return (str(path), member, parser, sid, src.file, parser.family)

    def enrich_failed(self, sid: str, msg: str) -> None:
        """Phase 2 failed outside `enrich_source`'s own handler: record it the same way — the parse
        failing, retryable, never a source stuck at `enriching`."""
        from .jobs import PARSE_PROGRESS
        PARSE_PROGRESS.finish(sid)
        with self.lock:
            src = self.sources.get(sid)
            if src is not None and src.enrich == "enriching":
                src.enrich, src.enrichError = "error", msg  # type: ignore[assignment]
                src.state, src.error = "ERROR", msg  # type: ignore[assignment]
        self.bump()

    def record_number(self, e: Event) -> int:
        """Which record of its file this event was read from, counting from 0, as its id says it."""
        prefix = self.source_prefix.get(e.sourceId, "") or "e"
        try:
            return max(0, int(e.id[len(prefix):], 16) - self.source_id_base.get(e.sourceId, 0) - 1)
        except ValueError:
            return 0

    def _raw_ids_in_record_order(self, sid: str) -> list[str]:
        """This source's phase-1 event ids, in the order its RECORDS were read.

        Phase 2 reuses these ids so that anything already citing one keeps pointing at the same line.
        Taking them straight off `self.events` does the opposite: the pool is sorted by TIMESTAMP and
        the parser returns records in FILE order, so for any log whose lines are not chronological —
        a merged or multi-host syslog, anything with clock skew, a stack trace whose continuation
        lines carry no timestamp at all and therefore sort last — zipping the two together moved every
        cited id onto a different line. Reproduced on three ordinary syslog lines: e1 e2 e3 came back
        pointing at each other's evidence, silently, with the source reading `enriched` and nothing
        anywhere reporting it. That is the failure this project already calls its worst — a citation
        that resolves cleanly to the WRONG line is worse than one that resolves to nothing.

        `enrich._raw_events` assigns ids strictly in record order (it increments once per record it
        appends), so the id's own hex suffix IS the record index: sorting on it restores the order the
        parser will use. An id that does not parse keeps a deterministic place rather than a random
        one — if any of them are malformed the pairing is unsafe anyway, and `one_to_one` is the guard
        that matters there.

        The ids are read off the pool and never regenerated from the source's recorded count: `one_to_one`
        is a length check against this list, and a source whose raw events are still in the bulk buffer is a
        real deficit only the pool can show.
        """
        prefix = self.source_prefix.get(sid, "") or "e"
        ids = [e.id for e in self._events_of([sid])]
        placed = _ids_in_suffix_order(ids, prefix)
        if placed is not None:
            return placed

        def seq(eid: str) -> tuple[int, str]:
            if eid.startswith(prefix):
                try:
                    return (int(eid[len(prefix):], 16), eid)
                except ValueError:
                    pass
            return (-1, eid)

        return sorted(ids, key=seq)

    def enrich_source(self, sid: str, batches: Optional[list] = None) -> "enrich.EnrichResult":
        """Phase 2: parse and normalize a source that is currently in the pool as raw lines.

        Runs on the enrichment worker, never on a request thread. The source's raw events are REPLACED by
        the parsed ones; ids are preserved positionally when the parse is one-record-per-line, which is
        the common case (nginx, syslog, CSV, JSONL). When it is not, ids are reassigned and the result
        carries the old -> new map so curation can be moved with them.
        """
        import time
        from .jobs import PARSE_PROGRESS

        t0 = time.perf_counter()
        with self.lock:
            src = self.sources.get(sid)
            path = self.source_paths.get(sid)
            parser = self.source_parsers.get(sid)
        if src is None or path is None or parser is None:
            return enrich.EnrichResult(sid=sid, ok=False, error="unknown source")
        if src.enrich in ("enriched", "skipped"):
            return enrich.EnrichResult(sid=sid, ok=True, error="already " + src.enrich)
        with self.lock:
            src.enrich = "enriching"  # type: ignore[assignment]
        data = b""
        if batches is None:
            try:
                # THE bug this accessor exists for. `path` is the staged CONTAINER when this source is
                # an archive member, so reading it here replaced a parsed syslog member with lines of
                # decoded zip binary — and left the source reporting READY / enriched over the top.
                data = self.source_log(sid, parser)
                PARSE_PROGRESS.start(sid, src.file, len(data))
                PARSE_PROGRESS.advance(sid, done=0, phase="enriching")
            except Exception as exc:  # OSError/KeyError/ValueError, but also BadZipFile, ReadError, MemoryError
                msg = _why(exc, src.file) if isinstance(exc, MemoryError) else str(exc) or type(exc).__name__
                with self.lock:
                    src.enrich, src.enrichError = "error", msg  # type: ignore[assignment]
                    src.state, src.error = "ERROR", msg  # type: ignore[assignment]
                return enrich.EnrichResult(sid=sid, ok=False, error=msg)

        # RECORD order, NOT pool order - see _raw_ids_in_record_order. `self.events` is sorted by
        # TIMESTAMP, and these ids are about to be handed back to the parser's output one for one.
        old_ids = self._raw_ids_in_record_order(sid)
        spool = self._spool(sid)
        try:
            # `batches` already parsed in a worker process (EnrichQueue._parse_small_parallel) skips
            # straight to the commit — the parent never read the file.
            if batches is None:
                batches = self._parse_batches(sid, src, parser, data, spool)
            else:
                for b in batches:
                    b.unpack()
                    if spool is not None:
                        spool.add(b)
                    b.block = b""
            PARSE_PROGRESS.advance(sid, done=len(data) if data else src.size, phase="finishing", stage_pct=0)
            events, skew, unmapped = self._finish_batches(sid, batches, assign_ids=False)
            self._tail(sid, "finishing", 100)
        except Exception as exc:
            PARSE_PROGRESS.finish(sid)
            msg = _why(exc, src.file)
            with self.lock:
                # The parse failing in phase 2 is still THE PARSE FAILING, and every screen reads
                # Source.state to say so. The raw lines stay in the pool and stay searchable — that is
                # the point of the split — but the file must never look successfully parsed.
                src.enrich, src.enrichError = "error", msg  # type: ignore[assignment]
                src.state, src.error = "ERROR", msg  # type: ignore[assignment]
            self.bump()
            return enrich.EnrichResult(sid=sid, ok=False, error=msg)

        one_to_one = len(events) == len(old_ids)
        remap: dict[str, str] = {}       # nothing to move: a line that is still there keeps its id
        try:
            self._hand_back_ids(sid, events, old_ids, self._raws_of(sid, old_ids), pair=True)
            if spool is not None and spool.count != len(events):      # parsed in this process: nothing spooled
                spool.drop()
                spool = None
            in_file_order = events if spool is not None else None
            events = _sort_events(events)
            with self.lock:
                gone = sid not in self.sources
            if gone:
                # The source (or the case holding it) was deleted while phase 2 was running. Swapping
                # its events into the pool now would resurrect evidence the analyst just removed, with
                # ids nothing references — abandon the result instead. The raw lines went with the delete.
                PARSE_PROGRESS.finish(sid)
                return enrich.EnrichResult(sid=sid, ok=False, error="source removed during enrichment")
            deferred = self._defer_swap(sid, events, remap, skew, unmapped, len(old_ids), t0,
                                        spool, in_file_order)
            if deferred is not None:
                return deferred          # committed with the rest of the batch, see `enrich_batch`
            self._stamp_detections(events, sid)
            lost = self._swap_source_events(sid, events, remap)
        except Exception as exc:
            # Anything raising AFTER `enriching` was set leaves the source stuck in that state for the
            # life of the process: nothing re-queues it, POST /enrich treats it as already pending and
            # POST /enrich/skip refuses it, so the workspace banner counts down work that will never
            # finish. An id-assignment change did exactly that. Fail it properly — `error` is retryable.
            PARSE_PROGRESS.finish(sid)
            msg = _why(exc, src.file)
            with self.lock:
                src.enrich, src.enrichError = "error", msg  # type: ignore[assignment]
                src.state, src.error = "ERROR", msg  # type: ignore[assignment]
            self.bump()
            return enrich.EnrichResult(sid=sid, ok=False, error=msg)

        with self.lock:
            stamped = [e.ts for e in events if e.ts]
            src.events = len(events)
            src.range = (stamped[0], stamped[-1]) if stamped else None
            src.enrich = "enriched"  # type: ignore[assignment]
            src.enrichError = None
            src.enrichedAt = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            if skew is not None:
                self.skews[sid] = skew
            self.source_parse_errors[sid] = unmapped
        self.bump()
        self._refresh_detections_async()
        # Cache the finished source so the next restart neither re-parses nor re-enriches it. The
        # per-event detections are already stamped on `events` (`_stamp_detections` ran before the
        # swap); the windowed correction lands later and is re-derived at startup regardless, because
        # the startup pass exists precisely to re-stamp what the rules say. It uses `events`, which
        # this method already holds, so the cache never costs a scan of the pool.
        self._cache_library_source(sid, events, spool=spool, in_file_order=in_file_order)
        # ONLY a case-origin source belongs in case.json — a library source persists nothing here
        # (save_meta lists case sources only), so the write is pure risk on a background worker.
        # save_meta itself refuses to recreate a deleted case directory; this is the cheaper half.
        if self.source_origin.get(sid, "case") == "case":
            self.save_meta()
        PARSE_PROGRESS.finish(sid)     # only now: the cache write was the last thing the row reported
        return enrich.EnrichResult(sid=sid, ok=True, raw_events=len(old_ids), events=len(events),
                                   one_to_one=one_to_one, remap=remap, lost_citations=lost,
                                   took_ms=int((time.perf_counter() - t0) * 1000))

    def _spool(self, sid: str) -> Optional[pool_store.Spool]:
        """The cache entry of a library source about to be parsed, or None when it will not have one."""
        with self.lock:
            name = self.source_library.get(sid, "")
            ours = self.source_prefix.get(sid) == f"l{sid}"         # see _cache_library_source
        return pool_store.Spool(name, sid) if name and ours and pool_store.enabled() else None

    def _cache_library_source(self, sid: str, events: list[Event], report: bool = True,
                              spool: Optional[pool_store.Spool] = None,
                              in_file_order: Optional[list[Event]] = None) -> bool:
        """Persist one finished LIBRARY source's parsed events (see app/pool_store.py). Never raises.

        With `spool` most of the entry is on disk already and `in_file_order` completes it.

        One filed into a case is still that library file, with the same ids. A log uploaded straight into
        a case is not cached, not even after it is taken out: its ids are numbered by the case.
        """
        try:
            with self.lock:
                name = self.source_library.get(sid, "")
                src = self.sources.get(sid)
                ours = self.source_prefix.get(sid) == f"l{sid}"
                errors = self.source_parse_errors.get(sid, 0)
                member = self.source_member.get(sid, "")
            tick = (lambda done, n: self._tail(sid, "caching", 100.0 * done / max(1, n))) if report else None
            if not name or src is None or not ours:
                return False
            if spool is not None and spool.finish(src, in_file_order or [], errors, member):
                return True
            return bool(pool_store.save_member(name, src, events, errors, member, progress=tick))
        except Exception as exc:  # noqa: BLE001 — a cache write may never fail an ingest
            print(f"[iris] pool cache: could not cache {sid} ({type(exc).__name__}: {exc})")
            return False

    def _resave_pool_cache(self) -> int:
        """Rewrite the cached copy of every library source, after the catalogue changed what is on them.

        `pipeline_digest()` deliberately excludes `detect.py`, so a rule fix does NOT invalidate the
        parsed-pool cache — re-parsing a 1.76 GB library because a regex was tightened would be far
        worse. The consequence is that a cached source comes back carrying the detections that were
        current when it was WRITTEN, and only the correction pass that follows a library load fixes
        them. Measured on the analyst's workspace: the cache held 1,293 SIGMA-APP-0070 hits where the
        current rule produces 10, all 1,283 of them the false-positive class the `_secret_real` fix
        removed. Two things followed from that, and the first is the serious one:

          * for the length of the pass — 26 s there, minutes at 11 M events — every screen showed
            1,283 secret-leak detections the current catalogue rejects;
          * the correction was real, so the bump was real, so the search index, the entity graph, the
            correlation analysis and the anomaly roll-up were all built TWICE on every restart,
            forever, because nothing ever wrote the corrected stamp back.

        So it is written back, once, and it converges: the next restart's pass finds nothing to change,
        reports so, and neither bumps nor re-saves. The cost is one rewrite of the entries that already
        exist (~2 s for 180 MB here, ~60-120 s at 11 M events) on a background thread, against a
        permanent per-restart cost of a 4.1 GB index re-read plus two from-scratch derived builds.

        Only from the STARTUP path (`load_library`). A source delete also runs a correction pass, and a
        delete must never kick off a multi-gigabyte rewrite.
        """
        try:
            with self.lock:
                targets = [sid for sid in self.source_origin if self.source_library.get(sid)]
            targets = [sid for sid in targets
                       if pool_store.has_member(self.source_library.get(sid, ""), sid)]
            if not targets:
                return 0
            t0 = time.time()
            done = 0
            skipped = 0
            for sid in targets:
                # `save_member` refuses a source that is not FINISHED, which is the normal case on a
                # boot that RE-PARSED (phase 2 is still on the queue when this pass runs). Count the
                # writes that actually happened: a line claiming N rewrites when N of them were
                # refused is exactly the kind of report that makes a cache look healthy while it is
                # serving a stale stamp. Refusals are harmless - the enrichment path caches the
                # source when it finishes, and the NEXT boot converges.
                if self._cache_library_source(sid, self._events_of([sid]), report=False):
                    done += 1
                else:
                    skipped += 1
            if done:
                print(f"[iris] pool cache: rewrote {done} source(s) with the corrected detections "
                      f"in {time.time() - t0:.1f}s - the next restart has nothing to correct"
                      + (f" ({skipped} not yet finished, they cache themselves)" if skipped else ""))
            elif skipped:
                print(f"[iris] pool cache: {skipped} source(s) were still being interpreted, so the "
                      f"corrected stamp was not written back yet - the next restart does it")
            return done
        except Exception as exc:  # noqa: BLE001 - a cache write may never fail a detection pass
            print(f"[iris] pool cache: could not rewrite the corrected stamp "
                  f"({type(exc).__name__}: {exc})")
            return 0

    # ---------------------------------------------------------------- batched phase 2
    @contextmanager
    def enrich_batch(self):
        """Hold the pool merge until several sources have been interpreted, then do ONE.

        The merge is O(the whole pool) whatever changed — a new list, a sort, an id index and a
        timestamp array over every event in the workspace — so on the analyst's 11.4 M-event pool it
        cost ~45 s PER SOURCE and a queue of forty small text files took half an hour, almost none of
        it parsing. Batching turns forty merges into one.

        What is deliberately NOT deferred: the parse itself, the id assignment and the citation remap
        all still happen per source, so the ids an analyst may have cited are decided exactly as
        before. What IS deferred is when those events enter the pool — which is also why a source
        stays `enriching` until the flush rather than claiming to be `enriched` while its parsed rows
        are not yet searchable.
        """
        with self.lock:
            if self._enrich_batch is not None:      # already inside one: let the outer context own it
                nested = True
            else:
                nested, self._enrich_batch = False, []
        try:
            yield
        finally:
            if not nested:
                self.flush_enrich_batch()

    def enrich_batch_size(self) -> int:
        """How many finished parses are waiting for the shared merge. 0 when no batch is open."""
        with self.lock:
            return len(self._enrich_batch or [])

    def _defer_swap(self, sid: str, events: list[Event], remap: dict[str, str], skew, unmapped: int,
                    raw_events: int, t0: float, spool: Optional[pool_store.Spool] = None,
                    in_file_order: Optional[list[Event]] = None):
        """Stash a finished parse for the batch commit, or return None when there is no batch open."""
        import time as _time

        with self.lock:
            if self._enrich_batch is None:
                return None
            self._enrich_batch.append({"sid": sid, "events": events, "remap": remap, "skew": skew,
                                       "unmapped": unmapped, "raw": raw_events, "t0": t0,
                                       "spool": spool, "in_file_order": in_file_order})
        from .jobs import PARSE_PROGRESS

        PARSE_PROGRESS.finish(sid)
        return enrich.EnrichResult(sid=sid, ok=True, raw_events=raw_events, events=len(events),
                                   one_to_one=len(events) == raw_events, remap=remap, lost_citations=[],
                                   took_ms=int((_time.perf_counter() - t0) * 1000))

    def flush_enrich_batch(self) -> int:
        """Commit every deferred source in ONE merge, one detection pass and one bump."""
        with self.lock:
            batch, self._enrich_batch = self._enrich_batch, None
        if not batch:
            return 0
        # A source deleted while the batch was open must not be resurrected — the same rule the
        # single-source path applies, re-checked here because the window is longer.
        with self.lock:
            live = [b for b in batch if b["sid"] in self.sources]
        if not live:
            return 0
        # Detections for the NEWCOMERS before they enter the pool — proportional to the batch — and
        # the pool-wide burst correction in the background after. See `_stamp_detections`.
        enrich.MERGE.start(len(live), len(self.events))
        enrich.MERGE.step("detecting", sum(len(b["events"]) for b in live))
        try:
            for b in live:
                self._stamp_detections(b["events"])
            lost = self._swap_many({b["sid"]: b["events"] for b in live},
                                   {k: v for b in live for k, v in b["remap"].items()})
        except Exception as exc:
            # The batch is already taken off `_enrich_batch`; if this raised and nothing caught it
            # here, every source in it stayed `enriching` forever with no message anywhere (found
            # with four of them). Fail each one properly — retryable, visible — and re-raise.
            enrich.MERGE.finish()
            msg = f"{type(exc).__name__}: {exc}"
            for b in live:
                self.enrich_failed(b["sid"], msg)
            raise
        now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.lock:
            for b in live:
                sid, events = b["sid"], b["events"]
                src = self.sources.get(sid)
                if src is None:
                    continue
                stamped = [e.ts for e in events if e.ts]
                src.events = len(events)
                src.range = (stamped[0], stamped[-1]) if stamped else None
                src.enrich = "enriched"  # type: ignore[assignment]
                src.enrichError = None
                src.enrichedAt = now
                if b["skew"] is not None:
                    self.skews[sid] = b["skew"]
                self.source_parse_errors[sid] = b["unmapped"]
        self.bump()
        self._refresh_detections_async()    # the windowed rules, over the whole pool, off this thread
        for b in live:                      # the cache wants the events, which the batch still holds
            self._cache_library_source(b["sid"], b["events"], spool=b["spool"], in_file_order=b["in_file_order"])
        if any(self.source_origin.get(b["sid"], "case") == "case" for b in live):
            self.save_meta()
        for b in live:
            result = enrich.QUEUE.last.get(b["sid"])
            if result is not None:
                result.lost_citations = lost.get(b["sid"], [])
        return len(live)

    def _swap_source_events(self, sid: str, events: list[Event], remap: dict[str, str]) -> list[str]:
        """Replace ONE source's events. See `_swap_many` — this is the single-source case."""
        return self._swap_many({sid: events}, remap,
                               tick=lambda stage, p: self._tail(sid, "merging", p)).get(sid, [])

    def _swap_many(self, by_source: dict[str, list[Event]], remap: dict[str, str],
                   tick: Optional[Callable[[str, float], None]] = None) -> dict[str, list[str]]:
        """Replace SEVERAL sources' events in one merge, moving any curation that cited the old ids.

        Built off the lock on a snapshot and swapped in under a short critical section, like every other
        change to the pool.
        """
        sids = set(by_source)
        lost: dict[str, list[str]] = {sid: [] for sid in sids}
        if not sids:
            return lost
        incoming: list[Event] = [e for evs in by_source.values() for e in evs]
        enrich.MERGE.start(len(sids), len(self.events), keep_clock=True)
        # A source's raw events may still be sitting in the BULK BUFFER when phase 2 lands: the raw
        # phase appends into `_pending` during a library load and the enrichment worker can swap that
        # same source before `_flush_pending` runs. Filtering only `self.events` then left BOTH copies
        # in the pool — the same ids twice, so every count and every detection over that source
        # doubled. The buffer is purged first, and under its own lock, so a flush racing this either
        # sees the events gone or has already merged them (in which case the swap below removes them).
        with self._pending_lock:
            if self._pending:
                self._pending = [e for e in self._pending if e.sourceId not in sids]
        while True:
            base, base_ts, base_index = self._pool_now()
            enrich.MERGE.step("filtering", len(base))
            if tick is not None:
                tick("filtering", 10)
            merged, ts, index, _ = pool.remove(base, base_ts, base_index, sids)
            enrich.MERGE.step("sorting", len(merged) + len(incoming))
            if tick is not None:
                tick("sorting", 30)
            merged, ts, index, _ = pool.merge(merged, ts, index, incoming)
            fired = pool.fired(merged)
            enrich.MERGE.step("curation", len(merged))
            if tick is not None:
                tick("curation", 95)
            with self.lock:
                if self.events is not base:
                    continue
                # Liveness is decided HERE, under the lock, not by a check the caller made earlier.
                # `enrich_source` asked "was this source deleted?" before handing its events over, and
                # a per-event detection pass now runs between that question and this swap — seconds
                # of regex, not microseconds. A case switch or a source delete landing in that gap
                # (a test's `create_case` did exactly this) put the parsed events of a source that no
                # longer existed into the pool: orphans, with ids that collided with the next
                # sources' — 2,150 duplicate ids in a 4,698-event pool. Every mutation of `sources`
                # takes this lock, so re-checking inside it closes the window completely.
                alive = {sid for sid in sids if sid in self.sources}
                if alive != sids:
                    dead = sids - alive
                    for sid in dead:
                        lost.pop(sid, None)
                    sids = alive
                    incoming = [e for e in incoming if e.sourceId in alive]
                    if not alive:
                        enrich.MERGE.finish()
                        return lost
                    continue          # rebuild off the lock without the dead source's events
                # Not an append: these positions are not the ones the search index describes. Clearing
                # the hint routes `bump` to invalidate(), which is the default for everything but a
                # rolling merge - see search.note_append.
                self._append_hint = None
                self.events = merged
                self.event_index = index
                self.ts = ts
                self.rules_fired = fired
                if self.case_set:
                    # Which source a lost citation belonged to, so each one is reported to the source
                    # whose enrichment dropped it. Answered by the index that describes `base`: the new
                    # one no longer has the id being asked about.
                    def _owner_of(eid: str) -> Optional[str]:
                        pos = base_index.get(eid)
                        if pos is None:
                            return None
                        sid_of = base[pos].sourceId
                        return sid_of if sid_of in sids else None

                    moved = OrderedDict()
                    changed = False
                    for k, v in self.case_set.items():
                        if k in index:
                            moved[k] = v
                        elif k in remap:
                            moved[remap[k]] = v
                            changed = True
                        elif (owner_sid := _owner_of(k)) is not None:
                            # only a citation of a source in THIS batch can go missing here
                            lost[owner_sid].append(k)
                            # KEEP the entry. It used to be dropped here — the analyst's timeline entry
                            # deleted because a re-parse produced a different id for its line — and the
                            # next save_meta() persisted the deletion. It stays, unresolved and
                            # reported, and `_reanchor_case_set` below re-points it at its line when
                            # that line is still in the pool.
                            moved[k] = v
                            changed = True
                        else:
                            moved[k] = v
                    if changed:
                        self.case_set = moved
                        self.case_set_rev += 1
                break
        # ids just moved for a whole batch of sources: re-point any entry whose pointer no longer
        # matches its anchor. Cheap when nothing drifted — it walks the case set, not the pool.
        self._reanchor_case_set()
        self._record_lost_citations(lost)
        enrich.MERGE.finish()
        return lost

    def _record_lost_citations(self, lost: dict[str, list[str]]) -> None:
        """Report, per source, the curated entries whose evidence pointer this merge really did lose.

        Called AFTER `_reanchor_case_set`, and that ordering is the whole point: an entry whose line
        is still in the pool under a new id has just been re-pointed at it and has lost NOTHING —
        reporting it would be a warning about work that already succeeded. What is left is an entry
        that is still keyed on an id the pool no longer has: the line is genuinely gone (a CSV header
        row phase 2 correctly drops, a record the two phases split differently). Those stay on the
        timeline, deliberately, and now they say so.

        Every source in the merge is written, including the ones that lost nothing — a source is
        re-enriched after an error, and a stale report of a citation that has since come back is worse
        than none. Bounded by the case set, which is dozens of entries; this walks it, not the pool.
        """
        with self.lock:
            for sid, ids in lost.items():
                still = [k for k in ids if k in self.case_set and k not in self.event_index]
                if still:
                    self.source_lost_citations[sid] = still
                else:
                    self.source_lost_citations.pop(sid, None)
            if any(lost.values()):
                for sid, ids in self.source_lost_citations.items():
                    src = self.sources.get(sid)
                    if src is not None and ids:
                        print(f"[iris] {src.file}: {len(ids)} curated timeline entr"
                              f"{'y' if len(ids) == 1 else 'ies'} lost the event id "
                              f"{'it cited' if len(ids) == 1 else 'they cited'} to a re-parse and could "
                              f"not be re-anchored — the entries are kept, the line is gone: "
                              f"{', '.join(ids[:5])}{' …' if len(ids) > 5 else ''}", flush=True)

    @staticmethod
    def _family_for_delimited(filename: str) -> str:
        fam, hints = FAMILY_HINTS["delimited"]
        lower = filename.lower()
        return fam if any(h in lower for h in hints) else "delimited"

    def remap_source(self, sid: str, fields: list[str], delimiter: Optional[str]) -> Source:
        """Read a source again under the analyst's column names. KeyError when it is not in the pool.

        One reading at a time: a second mapping would put its own copy of every line in the pool, and an
        interpretation already running would land afterwards and put the guessed columns back."""
        while True:
            with self.lock:
                src = self.sources[sid]
                if sid not in self._remapping and src.enrich != "enriching" and src.state != "PARSING":
                    self._remapping[sid] = ([], [])
                    was = src.enrich
                    src.enrich = "enriched"     # this IS the interpretation: none may start beside it
                    break
            time.sleep(0.05)
        enrich.QUEUE.cancel(sid)
        try:
            try:
                # source_bytes, not source_paths[sid].read_bytes(): for a member of a staged archive the
                # recorded path is the CONTAINER, and re-parsing that as the member is how a mapping
                # accepted on a log inside a zip used to fill the pool with the zip's own bytes.
                data = self.source_bytes(sid)
            except Exception:
                src.enrich = was                # nothing was changed yet
                if was == "queued":
                    enrich.QUEUE.submit(sid)
                raise
            return self._remap(sid, src, data, list(fields), delimiter)
        finally:
            self._remapping.pop(sid, None)

    def _remap(self, sid: str, src: Source, data: bytes, fields: list[str], delimiter: Optional[str]) -> Source:
        parser = DelimitedParser(fields=fields, delimiter=delimiter, family=self._family_for_delimited(src.file))
        self._flush_pending()       # restoring a case: its lines are read but may not be in the pool yet
        ids = self._raw_ids_in_record_order(sid)
        self._remapping[sid] = (ids, self._raws_of(sid, ids))
        with self.lock:
            self.source_parsers[sid] = parser
            src.parser = parser.name
            src.delimiter = delimiter
            src.guessedFields = list(fields)
            src.state = "PARSING"
            src.error = src.enrichError = None
            src.enrichedAt = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        self._remember_mapping(sid, fields, delimiter)
        self._remove_events_of_many({sid}, keep_curation=True)
        self._parse_source(sid, data, "READY", 0.95)
        if src.state == "ERROR":
            src.enrich, src.enrichError = "error", src.error  # type: ignore[assignment]
        self._reanchor_case_set()
        return self.sources[sid]

    def _remember_mapping(self, sid: str, fields: list[str], delimiter: Optional[str]) -> None:
        """case.json keeps the mappings of a case's own sources; a staged file's go with its entry in the
        library index. The pool cache alone loses them with every new version of the parsers."""
        from .routers.library import _update_library_index  # lazy: routers import the store
        name = self.source_library.get(sid, "")
        if not name or not (config.LIBRARY_DIR / name).is_file():
            return
        pool_store.remember_skip(sid, False)
        row = {"fields": fields, "delimiter": delimiter}

        def put(idx: dict[str, dict]) -> bool:
            maps = idx.setdefault(name, {}).setdefault("mappings", {})
            changed = maps.get(sid) != row
            maps[sid] = row
            return changed
        try:
            _update_library_index(put)
        except OSError as exc:
            print(f"[iris] the column mapping of {name} will not survive a restart: "
                  f"{config.safe_os_error(exc)}", flush=True)

    def _reapply_mappings(self, name: str, added: list[Source]) -> None:
        """A staged file has just been read again: give its sources the columns the analyst named."""
        from .routers.library import _library_index
        maps = (_library_index().get(name) or {}).get("mappings") or {}
        for src in added:
            m = maps.get(src.id)
            if m and src.state != "ERROR":
                try:
                    self.remap_source(src.id, m["fields"], m.get("delimiter"))
                except Exception as exc:  # noqa: BLE001 - the lines are in the pool either way
                    print(f"[iris] {src.file}: its column mapping could not be applied again: {_why(exc, src.file)}",
                          flush=True)

    def _parse_source(self, sid: str, data: Optional[bytes], state: str, confidence: float) -> None:
        """Parse one source into the pool.

        Deliberately does as little as possible while holding `self.lock`. Tokenizing, normalizing, the
        merge/sort of the pool and the detection pass are all O(file) or O(pool) and used to run inside
        the lock, so `GET /api/case` (which takes the same lock) blocked for 15 s at a time while a big
        file was ingesting. The only critical section left here is the source-metadata update.

        `data=None` means "read them yourself". That matters for WHEN as much as for how much: this
        runs on the parse thread for anything over SYNC_LIMIT, so the request that started the ingest
        has already returned and is not holding a gigabyte while it does.
        """
        from .jobs import PARSE_PROGRESS

        parser = self.source_parsers[sid]
        src = self.sources[sid]
        if data is None:
            try:
                data = self.source_log(sid, parser)
            except Exception as exc:  # OSError, a missing member, a MemoryError on a multi-GB capture
                with self.lock:
                    src.state = "ERROR"
                    src.error = f"could not read the file back: {_why(exc, src.file)}"
                self.bump()
                return
        PARSE_PROGRESS.start(sid, src.file, len(data))
        try:
            self._parse_source_body(sid, src, parser, data, state, confidence)
        except Exception as exc:
            # ANYTHING escaping here — the parser, id assignment, the merge, detection stamping —
            # used to leave the source at PARSING for the life of the process. On the parse thread
            # the exception was simply lost; `jobs.sync()` skips a job whose source is PARSING, so
            # the job never resolved either. The source is marked ERROR (if it still exists) and
            # the state is retryable.
            traceback.print_exc()
            PARSE_PROGRESS.finish(sid)
            with self.lock:
                cur = self.sources.get(sid)
                if cur is not None:
                    cur.state = "ERROR"
                    cur.error = _why(exc, src.file)
            self.bump()

    def _parse_source_body(self, sid: str, src: Source, parser: BaseParser, data: bytes,
                           state: str, confidence: float) -> None:
        from .jobs import PARSE_PROGRESS

        try:
            batches = self._parse_batches(sid, src, parser, data)
        except Exception as exc:  # parser blew up on this file
            PARSE_PROGRESS.finish(sid)
            with self.lock:
                src.state = "ERROR"
                src.error = _why(exc, src.file)
            self.bump()
            return
        PARSE_PROGRESS.advance(sid, done=len(data), phase="finishing", stage_pct=0)
        events, skew, unmapped = self._finish_batches(sid, batches)
        del batches
        self._tail(sid, "finishing", 100)
        with self.lock:
            gone = sid not in self.sources
        if gone:
            # Deleted (or the case switched) while the thread was parsing. Merging these events would
            # put evidence the analyst removed back into the pool, under a source id nothing owns.
            PARSE_PROGRESS.finish(sid)
            return
        with self.lock:
            src.events = len(events)
            src.state = state  # type: ignore[assignment]
            src.confidence = confidence
            src.enrich = "enriched"  # type: ignore[assignment]    (a mapping interprets a log that was raw)
            src.enrichError = None
            if isinstance(parser, DelimitedParser):
                src.guessedFields = list(parser.guessed) if parser.guessed else src.guessedFields
                src.delimiter = parser.delimiter
                if parser.mapping is None:
                    src.state = state_for(confidence, parser)  # type: ignore[assignment]
            stamped = [e.ts for e in events if e.ts]
            src.range = (stamped[0], stamped[-1]) if stamped else None
            if skew is not None:
                self.skews[sid] = skew
            self.unmapped_fields += unmapped
            self.source_parse_errors[sid] = unmapped
        # the merge + sort of the whole pool, and the detection pass over it, stay OUT of the lock
        # The per-event rules go on THESE events before they enter the pool — proportional to the file
        # — and the pool-wide windowed correction runs in the background. This path used to run the
        # whole catalogue over the whole pool, synchronously, after every direct parse (a pcap, a remap,
        # a load-anyway): minutes at "parsing 100 %" with nothing on screen saying why.
        if not self._bulk:  # a bulk load runs the rules ONCE at the end, not once per file
            self._stamp_detections(events, sid)
        self._append_events(events, sid)
        self.bump()
        if not self._bulk:
            self._refresh_detections_async()
        metrics.finish_progress(sid, len(events), len(data))
        self._cache_library_source(sid, events)
        PARSE_PROGRESS.finish(sid)

    def _parse_batches(self, sid: str, src: Source, parser: BaseParser, data: "bytes | LogFile",
                       spool: Optional[pool_store.Spool] = None) -> list:
        """Tokenize + normalize one file into ordered chunks, in parallel when that pays. Then `spool`
        gets every chunk on the way.

        The parallel path (parsers.parallel) hands pieces of the file to worker PROCESSES — plain threads
        cannot help, the work is pure-Python and CPU bound behind the GIL. It degrades to the single
        worker below whenever the parser is not chunkable, the file is small, or the pool will not start.
        """
        from .jobs import PARSE_PROGRESS, PROGRESS_EVERY_RECORDS, progress_step
        from .parsers import parallel as par

        def tick(done: int, workers: int) -> None:
            if done and not ticked:
                ticked.append(1)
                PARSE_PROGRESS.start(sid, src.file, len(data), workers=workers)
            PARSE_PROGRESS.advance(sid, done=min(done, len(data)))

        ticked: list[int] = []
        if parser.chunkable:
            raw = data
            log = raw if isinstance(raw, LogFile) else LogFile(lambda: io.BytesIO(raw), len(raw))
            chunks = par.run_parallel(parser, log, sid, src.file, parser.family, progress=tick,
                                      keep=spool.add if spool is not None else None)
            if chunks is not None:
                return chunks
            if spool is not None:
                spool.drop()              # whatever the pieces that did work left in it
            if ticked:
                PARSE_PROGRESS.start(sid, src.file, len(data))
            records = parser.parse(enrich._iter_lines(log.blocks()))
        else:
            records = parser.parse_bytes(data)
        batches: list = []
        parsed: list[ParsedEvent] = []
        n = 0
        approx = 0
        # Publish on a BYTE step as well as the record count. The record count alone never fires on a
        # small file - at 20,000 records a 5,000-line log ticked ZERO times, so its bar read 0 % for
        # the whole parse and then jumped to done. Whichever comes first wins; see jobs.progress_step.
        step = progress_step(len(data))
        next_at = step
        for pe in records:
            parsed.append(pe)
            n += 1
            approx += len(pe.raw) + 1
            if approx >= next_at or n % PROGRESS_EVERY_RECORDS == 0:
                next_at = approx + step
                PARSE_PROGRESS.advance(sid, done=min(approx, len(data)), events=n)
            if len(parsed) >= 50_000:       # so a big file's parser output is not held whole
                batches.append(par.normalize_batch(parsed, sid, src.file, parser.family))
                parsed = []
        batches.append(par.normalize_batch(parsed, sid, src.file, parser.family))
        return batches

    def _finish_batches(self, sid: str, batches: list, assign_ids: bool = True) -> tuple[list[Event], Optional[float], int]:
        """Stitch the chunks, assign event ids over the WHOLE file, then sort by timestamp.

        Ids follow RECORD order (not sorted order) and the sort is stable, so the single-worker and the
        parallel paths produce byte-identical ids — which they must, because case sets reference them.
        """
        from .parsers.parallel import merge_batches

        events, skew, unmapped = merge_batches(batches)
        if not assign_ids:
            # enrichment assigns them itself: the whole point is to reuse the ids the raw phase handed
            # out, which are already cited by case sets, notes and indicators
            return events, skew, unmapped
        self._hand_back_ids(sid, events, *self._remapping.get(sid, ([], [])))
        return _sort_events(events), skew, unmapped

    def _raws_of(self, sid: str, ids: list[str]) -> list[str]:
        """The lines these ids of one source stand for, in the order of `ids`."""
        evs = self._events_of([sid])
        if len(evs) == len(ids) and all(e.id == i for e, i in zip(evs, ids)):
            return [e.raw for e in evs]
        by_id = {e.id: e.raw for e in evs}
        return [by_id.get(i, "") for i in ids]

    def _hand_back_ids(self, sid: str, events: list[Event], ids: list[str], raws: list[str],
                       pair: bool = False) -> None:
        """Number a source's records, given in file order. Every id is quoted as plain text somewhere, so a
        record whose line already had an id gets it back and the rest get numbers this source never used.

        `ids`/`raws` are what the source holds now, in file order. `pair`: see `_keep_ids`.
        """
        new = _keep_ids(events, ids, raws, pair) if ids else range(len(events))
        with self.lock:
            prefix = self.source_prefix.get(sid, "")
            if prefix:
                top = self._id_top.get(sid, 0)
                base = max(top, int(ids[-1][len(prefix):], 16)) if ids else 0
                self._id_top[sid] = max(top, base + len(new))
            else:
                base = self._event_seq
                self._event_seq += len(new)
                if not ids:
                    # Where this source's ids START, persisted as `idBase` and replayed by `restore`: a
                    # reload reads the same sources into a pool of another size.
                    self.source_id_base[sid] = base
        prefix = prefix or "e"
        for n, k in enumerate(new, base + 1):
            events[k].id = f"{prefix}{n:x}"

    def _normalize(self, sid: str, filename: str, family: str, parsed: list[ParsedEvent]) -> tuple[list[Event], Optional[float], int]:
        """Single-batch normalization. The per-record work lives in parsers.parallel.normalize_batch so
        that the parallel path cannot drift from this one."""
        from .parsers.parallel import normalize_batch

        return self._finish_batches(sid, [normalize_batch(parsed, sid, filename, family)])

    def _flush_pending(self) -> None:
        """Merge everything a bulk load has buffered into the pool — one sort, one reindex."""
        with self._pending_lock:
            batch, self._pending = self._pending, []
        if batch:
            self._merge_into_pool(batch)

    def _drop_pending(self, sids: set[str]) -> None:
        """Forget what a bulk load has read of these sources and not merged yet."""
        with self._pending_lock:
            if self._pending:
                self._pending = [e for e in self._pending if e.sourceId not in sids]

    def _append_events(self, events: list[Event], sid: str = "") -> None:
        """Publish a source's events into the pool.

        In BULK mode the events are only buffered; `_flush_pending` merges them once the buffer passes
        BULK_FLUSH_EVENTS or the load ends. Outside bulk mode (a normal upload) they merge at once —
        and "bulk mode" is a property of the CALLING THREAD, so an upload that lands while a library
        load is running is merged immediately rather than waiting behind it.

        Called WITHOUT the store lock: the new list, index and timestamp array are built off a snapshot and
        swapped in under a very short critical section; if another writer got there first the work is redone.
        Never mutate self.events in place: searches read events/ts without the lock.
        """
        if not events:
            return
        if self._bulk:
            with self._pending_lock:
                self._pending.extend(events)
                due = len(self._pending) >= BULK_FLUSH_EVENTS
            if due:
                self._flush_pending()
            return
        self._merge_into_pool(events, sid)

    def _merge_into_pool(self, events: list[Event], sid: str = "") -> None:
        sids = {e.sourceId for e in events}
        while True:
            base, base_ts, base_index = self._pool_now()
            if sid:
                self._tail(sid, "merging", 10)
            merged, ts, index, pure = pool.merge(base, base_ts, base_index, events)
            with self.lock:
                dead = sids - self.sources.keys()
                if self.events is base and not dead:
                    # Stamped in the same critical section as the swap, so it always describes the
                    # list that is now live. `bump()` consumes it; anything else that reaches
                    # `bump` finds None and invalidates the index as before.
                    self._append_hint = len(base) if pure else None
                    self.events = merged
                    self.event_index = index
                    self.ts = ts
                    return
            if dead:
                # deleted or cleared while these lines were on their way: they may not come back
                events, sids = [e for e in events if e.sourceId not in dead], sids - dead
                if not events:
                    return

    def _reindex(self) -> None:
        """Rebuild order, index and epochs from `self.events` alone."""
        if any(a.ts > b.ts for a, b in zip(self.events, self.events[1:])):
            # Not an append: these positions are not the ones the search index describes. Clearing
            # the hint routes `bump` to invalidate(), which is the default for everything but a
            # rolling merge - see search.note_append.
            self._append_hint = None
            self.events = _sort_events(self.events)
        self.event_index = pool.IdIndex.build(self.events)
        self.ts = _epochs(self.events)

    @staticmethod
    def _tail(sid: str, phase: str, pct: Optional[float] = None) -> None:
        """One line for the work AFTER the bytes are read. The bar sat at "parsing 100 %" for minutes
        while ids were assigned, the per-event rules ran, the pool was re-sorted and the cache was
        written: none of that is a byte count, so each phase reports its own 0-100."""
        from .jobs import PARSE_PROGRESS
        PARSE_PROGRESS.advance(sid, phase=phase, stage_pct=pct)

    def _stamp_detections(self, events: list[Event], sid: str = "") -> None:
        """Run the catalogue over events that are ABOUT TO ENTER the pool — and only them.

        The pass after a commit used to be `_run_detections()`, the whole catalogue over the whole
        pool, and 68 % of it is `re.search` over every event's raw line: measured 38 s per million
        events, so on the analyst's 13.8 M-event workspace roughly nine minutes after EVERY batch —
        which is what "committing" was for half an hour with the merge itself long finished.

        What can actually change when events are added? Per-event rules on the events already in the
        pool cannot: same event, same rule, same answer. Only the WINDOWED rules can (a burst's count
        reads the density of the whole pool), and they are the cheap, vectorised part. So this stamps
        the newcomers here, proportional to the batch, and the pool-wide burst correction runs in the
        background, coalesced — the same shape `delete_source` already uses for the same reason.

        Exactness: these events are not in the pool yet, so no reader can see them half-stamped; they
        are sorted and given their own epoch array because `find_bursts` uses `searchsorted` over its
        `ts`; and the full background pass re-stamps everything afterwards, so a burst that straddles
        the batch boundary is found there. Suppression counts are NOT recorded from this partial pass —
        the full pass records the whole-pool figure.
        """
        if not events:
            return
        RULES_STORE.load()
        EXCLUSIONS.load()
        self._landing.rev = getattr(self._landing, "rev", None) or (RULES_STORE.rev, EXCLUSIONS.rev)
        excl = EXCLUSIONS.matcher()
        ordered = _sort_events(events)
        ts = _epochs(ordered) if ordered else np.zeros(0, dtype=np.float64)
        tick = (lambda p: self._tail(sid, "detecting", p)) if sid else None
        with self._detect_lock:
            run_rules(ordered, ts, disabled=RULES_STORE.detection_disabled(),
                      overrides=RULES_STORE.detection_overrides(),
                      params=RULES_STORE.detection_params(), exclude=excl, progress=tick)
            RULES_STORE.apply_all(ordered, excl)

    def _detections_fingerprint(self) -> int:
        """A summary of what the catalogue currently has stamped on the pool.

        `run_rules` CLEARS every event's detections and re-stamps from scratch, so the only way to know
        whether a pass changed anything is to compare the outcome against what was there before it ran.
        Hashing (position, rule id, level) catches a rule that started or stopped firing, one that moved
        to different events, and an analyst severity override. It costs one attribute read for an event
        with no detections — which is the overwhelming majority — so it is a few percent of a pass that
        takes minutes. FNV-1a over machine ints; `hash()` is process-local, which is all this needs
        because both sides of the comparison are computed in this process, moments apart.
        """
        h = 0xCBF29CE484222325
        for i, e in enumerate(self.events):
            ds = e.detections
            if not ds:
                continue
            h = ((h ^ i) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
            # ORDER-INDEPENDENT per event: a per-batch stamp followed by a correction can leave the
            # same detections on an event in a different order from one full pass, and that is not
            # a change in what the catalogue says.
            for d in (ds if len(ds) == 1 else sorted(ds, key=lambda d: (d.id, d.level))):
                h = ((h ^ hash(d.id)) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
                h = ((h ^ hash(d.level)) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
        return h

    def rule_hit_counts(self) -> dict[str, int]:
        """Detections currently stamped, per rule id — version-keyed, and never under the lock.

        `RulesStore.with_hits` counted this by walking every event and every detection, inside
        `with STORE.lock`, on every `GET /api/rules` (the Anomalies screen polls it) and again after
        every rule mutation. That is an O(pool) pass in the lock on a polled endpoint: measured at
        11 M events it is seconds, during which every other request queues behind it.

        Keyed on the store version rather than maintained incrementally, deliberately. A tally
        updated at each mutation site is only correct while every site remembers to update it, and
        the cost of forgetting one is a wrong number on screen with nothing to reveal it. This way
        the pool is walked at most once per change, off the lock, and the polls in between are a
        dict lookup. `self.events` is swapped, never mutated in place, so the walk needs no lock.
        """
        v = self.version
        if self._rule_hits_version == v:
            return self._rule_hits
        counts: dict[str, int] = {}
        for e in self.events:
            for d in e.detections:
                counts[d.id] = counts.get(d.id, 0) + 1
        self._rule_hits, self._rule_hits_version = counts, v
        return counts

    def _run_detections(self, progress: Optional[Callable[[float], None]] = None,
                        correction: bool = False) -> bool:
        """Built-in Sigma-like rules (minus disabled ones) + enabled custom regex rules.

        Returns whether the pass actually CHANGED what is stamped on the pool, so a caller whose job is
        to CORRECT the catalogue can stay silent when it corrected nothing — see
        `_refresh_detections_async`. Callers that follow a deliberate change (a rule edit, a restore)
        bump regardless and ignore this.

        `correction=True` is the post-ingest / post-delete pass: only the rules whose answer depends
        on the rest of the pool are re-evaluated (`detect.CORRECTION_RULE_IDS`, windowed custom rules)
        and every other stamp is kept. Measured at 300 k synthetic events: 6.0 s full, 1.6 s
        correction. It is only correct because every event entering the pool was stamped with the
        per-event rules first (`_stamp_detections`) — a pass after a RULE change must be full.
        """
        # A pass over the pool re-stamps `Event.detections`, and `search._doc` packs each event's
        # detection ids and names - so the index no longer describes the events it covers. Clearing
        # the hint here (before anything is touched, and whatever thread this is on) means a merge
        # that raced this pass cannot leave `bump` thinking the prefix is still intact.
        self._append_hint = None
        before = self._detections_fingerprint()
        RULES_STORE.load()
        # ONE compiled exclusion set for the whole pass, built here rather than per rule: it is the same
        # set for every rule and compiling a regex condition sixty times over would be the same mistake
        # the _prx hoisting fixed. `record` publishes what it actually suppressed, which is what keeps a
        # suppression list from being invisible on the screen that manages it.
        excl = EXCLUSIONS.matcher()
        events, ts, _ = self._pool_now()        # one pool for the whole pass, with the times that belong to it
        info = run_rules(events, ts, disabled=RULES_STORE.detection_disabled(),
                         overrides=RULES_STORE.detection_overrides(),
                         params=RULES_STORE.detection_params(),
                         exclude=excl, progress=progress, correction=correction)
        custom = RULES_STORE.apply_all(events, excl, correction=correction)
        if not correction:
            # a correction saw only part of the catalogue, so its suppression tallies are partial;
            # the last FULL pass's whole-pool figures stand until the next one.
            EXCLUSIONS.record(excl.counts())
        self.rules_fired = int(info["fired"]) + custom  # type: ignore[arg-type]
        return self._detections_fingerprint() != before

    def reapply_all_rules(self) -> int:
        """Re-run the whole catalogue from scratch. Used after a bulk change (clear all / restore defaults)
        where per-rule stripping would leave stale detections behind."""
        with self._detect_lock:
            self._run_detections()
        with self.lock:
            self.bump()
            return self.rules_fired

    def reapply_rule(self, rule_id: str) -> int:
        """Fast path after a rule changed: drop its previous hits, re-run just that rule, bump the version.

        The whole thing is a pass over the pool that mutates `Event.detections`, so it serialises against
        other passes on `_detect_lock` — but not against readers on `self.lock`: saving a rule must not
        freeze /api/case and every other request for the length of a rule pass."""
        r0 = RULES_STORE.get(rule_id)
        if r0 is not None and r0.mechanism == "graph":
            # A GRAPH rule tags no event, so re-running the catalogue over the pool would change nothing
            # at a cost of O(pool). Its findings are keyed on RULES_STORE.rev (bumped by every mutator),
            # so the roll-up misses by construction and the next read re-evaluates. Bump the version so
            # anything watching the store still refreshes.
            self.bump()
            return 0
        with self._detect_lock:
            RULES_STORE.strip_rule(rule_id, self.events)
            hits = 0
            r = RULES_STORE.get(rule_id)
            if r is not None and r.enabled and not r.builtin:
                hits = RULES_STORE.apply_rule(r, self.events)
            elif r is not None and r.builtin:  # built-ins are evaluated together (bursts depend on each other)
                self._run_detections()
                hits = -1                      # from the tally below, not a pass of its own
        with self.lock:
            self.bump()
        # ONE walk after the bump, not three. This used to count `rule_id`'s hits over the whole
        # pool and then total every detection over the whole pool, both inside `_detect_lock` and
        # both on top of the catalogue pass that had just walked it. `rule_hit_counts` is the
        # version-keyed tally the rules screen reads anyway, so this is a pass the next request
        # would have paid for regardless.
        counts = self.rule_hit_counts()
        with self.lock:
            self.rules_fired = sum(counts.values())
        return counts.get(rule_id, 0) if hits < 0 else hits

    # ---------------------------------------------------------- multi-case
    def activate(self, case_id: str, save_current: bool = True, force: bool = False) -> None:
        """Switch the in-memory store to another on-disk case (previous case stays on disk).

        `force` reloads even when the id is unchanged — needed after a delete, where the store still
        carries the deleted case's name/events in memory and would otherwise write that stale identity
        back over the fresh case.json.

        A PENDING store always reloads, whatever the id. After the last case is deleted the store holds
        the next id in reserve, and creating a case hands back that very same id — so the unchanged-id
        short circuit fired and left `pending` set, meaning the brand-new case still reported itself as
        "no case exists".
        """
        with self.lock:
            if case_id == self.case_id and not force and not self.pending:
                return
            before = self._pool_signature()
            indexed_at = self.version       # what the search index was built against, if it is current
            if save_current:
                self.save_meta()  # no-op while pending
            # keep_library: the case-less pool is NOT part of any case, so switching cases must never
            # discard it (and must never re-parse it either — that is where a double count would come from)
            self._switching = True
            self._clear_memory(delete_files=False, keep_library=True)
            self.pending = False
            self.case_id = case_id
            self.name = "Untitled case"
            self.analyst = config.get_settings().analyst
            self.created_at = datetime.now(UTC)
            self.version += 1
            self._drop_derived()
        try:
            self.restore(case_id)
        finally:
            # cleared in a finally: a restore that raises must not leave every future save_meta() a
            # no-op, which would silently stop persisting the case for the life of the process
            with self.lock:
                self._switching = False
        # A file the PREVIOUS case had attached left the pool with that case; it is still staged in the
        # library and belongs to no case, so it comes back as a library source. Files already in memory
        # (or attached to THIS case) are skipped, so nothing is ever parsed twice.
        self.load_library()
        # The library pool survived the switch, so its detections must be re-evaluated together with the
        # new case's events (bursts are windowed across the whole pool) and rules_fired recomputed.
        #
        # ONLY when the pool actually changed. A detection pass is O(the whole pool) — measured at
        # 11.1 M events it is minutes of pure-Python regex work and enough allocation churn to SEGFAULT
        # the process on this VM, which is exactly how `create_case` (an empty case, nothing entering or
        # leaving the pool) took the app down while the AI investigator was mid-run. Switching cases
        # cannot change what a rule matched on an event that did not move: every surviving event still
        # carries its own detections, and the windowed burst rules only see a different density if the
        # SET of events changed. So compare the pool before and after, and do nothing when it is the same.
        # ...and for the same reason the SEARCH INDEX survives: an unchanged pool is the same events in
        # the same positions, so `bump` re-keys the index instead of throwing it away (an 8 s reload
        # at 1.7 M events, every query on the scan path meanwhile).
        unchanged = self._pool_signature() == before
        if not unchanged:
            with self._detect_lock:
                self._run_detections()
        self.bump(pool_unchanged_since=indexed_at if unchanged else None)

    def _pool_signature(self) -> tuple:
        """What is in the pool, cheaply: one entry per SOURCE, never a walk of the events.

        Used to decide whether a case switch has to re-run detections. Sources are a few dozen entries,
        so this is free; the pass it can skip is minutes.
        """
        return tuple(sorted((sid, s.events, s.range, self.source_prefix.get(sid, ""))
                            for sid, s in self.sources.items()))

    def _remove_events_of(self, sid: str) -> None:
        self._remove_events_of_many({sid})

    def _remove_events_of_many(self, sids: set[str], keep_curation: bool = False) -> None:
        """Drop these sources' events from the pool in ONE pass. Must be FAST — a click, not a job.

        `keep_curation`: the same lines are about to come back (a remap), so what was curated stays.

        A SET because deleting a staged ARCHIVE deletes every member it expanded to, in one pass. Each
        survivor already carries the detections it matched, so the only thing that can change is a windowed
        BURST rule whose neighbours left: that is re-evaluated in the background and bumps again when it lands.
        """
        self._drop_pending(sids)
        while True:
            base, base_ts, base_index = self._pool_now()
            kept, ts, index, gone = pool.remove(base, base_ts, base_index, sids)
            if kept is base:
                return
            fired = pool.fired(kept)              # exact for everything except bursts
            with self.lock:
                if self.events is not base:
                    continue                      # lost the race — redo on the new list
                # Not an append: these positions are not the ones the search index describes. Clearing
                # the hint routes `bump` to invalidate(), which is the default for everything but a
                # rolling merge - see search.note_append.
                self._append_hint = None
                self.events = kept
                self.event_index = index
                self.ts = ts
                if self.case_set and not keep_curation:
                    before = len(self.case_set)
                    self.case_set = OrderedDict((k, v) for k, v in self.case_set.items()
                                                if (at := base_index.get(k)) is None or not gone[at])
                    if len(self.case_set) != before:
                        self.case_set_rev += 1
                self.rules_fired = fired
                self.bump()
                break
        self._refresh_detections_async()

    def wait_detections(self, timeout: float = 60.0) -> bool:
        """Block until the background detection pass has finished. TESTS ONLY.

        Per-event rules are on an event before it enters the pool; the windowed rules are corrected
        afterwards on their own thread. A test that asserts on a burst, a spray, or a hit count over
        the whole pool is asserting on that thread's output and has to wait for it — the same way
        `drain_enrichment` waits for the queue. Nothing on a request path may call this.
        """
        deadline = time.time() + timeout
        while time.time() < deadline:
            with self.lock:
                if not getattr(self, "_detect_busy", False):
                    return True
            time.sleep(0.02)
        return False

    def _refresh_detections_async(self, resave_cache: bool = False, full: bool = False) -> None:
        """Re-evaluate the rule catalogue off the request thread, coalescing repeated calls.

        `full=False` (every post-ingest and post-delete caller) runs a CORRECTION — only the rules
        whose answer depends on the rest of the pool (`detect.CORRECTION_RULE_IDS`), because the
        per-event rules were stamped on each event before it entered the pool and cannot have moved.
        The startup / library-load caller passes `full=True`: the parsed-pool cache holds the stamp
        the catalogue produced when the file was WRITTEN, and re-stamping everything is how a changed
        `detect.py` corrects it (see `_resave_pool_cache`).

        It also WAITS while `derived_builds_paused()` — a library load or a phase-2 enrichment run in
        flight. Every source the enrichment worker finishes used to start a whole-pool pass, so a
        600-source run kept this thread busy for the entire run (each pass minutes at 11 M events),
        for anomalies nobody could see: the derived layer is paused for the same window. Requests
        that arrive while it waits coalesce into the ONE pass after the queue drains.

        Only windowed rules can change when events are removed (`find_bursts` counts events inside a
        window), so this is a correction, not the answer — the pool is already usable and correct for
        every non-burst rule the moment `_remove_events_of` returns. A second delete while one of these
        is running just sets the flag again rather than starting a second full pass.

        It bumps ONLY when the pass actually changed a detection. It is a correction, and most of the
        time it corrects nothing: after a restart the pool comes back from the parsed-pool cache
        carrying the detections it was saved with, and this pass re-stamps them identically. `bump()`
        drops the search index, the entity graph, the correlation analysis and the anomaly roll-up —
        the first two then re-read themselves off disk, the last two rebuild from nothing. Measured on
        a 281,805-event pool, that unconditional bump made the index cache and the graph cache each
        load TWICE within 40 s of an idle start, from the same file, for a pass that changed not one
        detection. At 11 M events it is a 4.1 GB re-read plus a full analysis and anomaly rebuild for
        nothing at all. `tests/test_detection_refresh_bump.py` pins both directions.
        """
        # A pass that writes the cache back is correcting a stamp an OLDER catalogue produced, and
        # only the whole catalogue can do that — a correction keeps every per-event stamp it finds.
        #
        # So is one after events this thread checked before a rule or an exclusion was edited: the pass
        # that followed the edit could not see them, they were not in the pool yet.
        rev, self._landing.rev = getattr(self._landing, "rev", None), None
        full = full or (rev is not None and rev != (RULES_STORE.rev, EXCLUSIONS.rev))
        with self.lock:
            # kept where the running thread will see them: it may be in the middle of a mere correction
            self._detect_full = getattr(self, "_detect_full", False) or full or resave_cache
            self._detect_resave = getattr(self, "_detect_resave", False) or resave_cache
            if getattr(self, "_detect_busy", False):
                self._detect_again = True
                return
            self._detect_busy = True
            self._detect_again = False
            self._detect_started = time.time()

        def run() -> None:
            def tick(p: float) -> None:
                self._detect_pct = p
            try:
                while True:
                    self._detect_pct = None   # "waiting", not "0 %"
                    while self.derived_builds_paused():
                        time.sleep(0.5)
                    with self.lock:
                        self._detect_again = False
                        self._detect_started = time.time()
                        whole, resave = self._detect_full, self._detect_resave
                        self._detect_full = self._detect_resave = False
                    self._detect_pct = 0.0
                    with self._detect_lock:
                        changed = self._run_detections(progress=tick, correction=not whole)
                    with self.lock:
                        if changed:
                            self.bump()
                    # The bump goes FIRST: it is what publishes the correction, and the derived layer
                    # must not keep serving the old detections for the length of a cache rewrite.
                    # `_detect_busy` stays set across the rewrite, so "refreshing" covers the whole
                    # job and `wait_detections` waits for all of it.
                    if changed and resave:
                        self._resave_pool_cache()
                    with self.lock:
                        if not self._detect_again:
                            self._detect_busy = False
                            return
                        self._detect_again = False
                        self._detect_started = time.time()
            except Exception as exc:  # noqa: BLE001 — a failed refresh must not take the store down
                # ...but it must not be SILENT either. A pass that raises here means the catalogue
                # was not corrected, and nothing else in the app says so: the flag clears, the UI
                # stops showing "refreshing", and the analyst reads burst counts that were never
                # recomputed. Three test doubles in tests/test_source_delete.py raised TypeError on
                # every call for long enough that two of those tests went red and a third went
                # green for the wrong reason, and this catch-all is why none of it surfaced.
                print(f"[iris] detection refresh failed ({type(exc).__name__}: {exc})")
                with self.lock:
                    self._detect_busy = False

        threading.Thread(target=run, daemon=True).start()

    def delete_source(self, sid: str, delete_file: bool = True) -> bool:
        return self.delete_sources([sid], delete_file) > 0

    def delete_sources(self, sids: Iterable[str], delete_file: bool = True) -> int:
        """Remove several sources in ONE pass over the pool. Returns how many were actually there.

        Deleting a staged ARCHIVE means deleting every member it expanded to, and the router used to
        call `delete_source` per member — each one an O(pool) rebuild of the event list, the id index
        and the timestamp array. Measured 139 ms per member on a 200,000-event pool: a 40-member
        container took 5.6 s, and the cost is proportional to the POOL, so on a large workspace a
        container with a few hundred members is minutes of a request that reads as "delete".
        """
        gone: list[str] = []
        paths: list[Path] = []
        with self.lock:
            for sid in sids:
                if sid not in self.sources:
                    continue
                gone.append(sid)
                del self.sources[sid]
                self.source_parsers.pop(sid, None)
                self.source_origin.pop(sid, None)
                self.source_library.pop(sid, None)
                self.source_prefix.pop(sid, None)
                self.skews.pop(sid, None)
                self.source_parse_errors.pop(sid, None)
                self.source_lost_citations.pop(sid, None)
                self.source_member.pop(sid, None)
                self.source_unread.pop(sid, None)
                path = self.source_paths.pop(sid, None)
                if path is not None:
                    paths.append(path)
            if gone:
                dropped = set(gone)
                self.source_order = [s for s in self.source_order if s not in dropped]
        if not gone:
            return 0
        try:
            from .graph_store import PARTS
            PARTS.prune(set(self.sources))
        except Exception:  # noqa: BLE001 — a cache tidy must never fail a delete
            pass
        if delete_file:
            with self.lock:
                # members of one expanded container share a file on disk — never unlink it while a
                # sibling source still reads from it. Checked against what SURVIVES, after every
                # source in this batch has been removed, so deleting a whole container in one call
                # still unlinks its file exactly once.
                live = set(self.source_paths.values())
            for path in dict.fromkeys(paths):
                if path in live:
                    continue
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    pass
        self._remove_events_of_many(set(gone))
        return len(gone)

    # ------------------------------------------------------------- queries
    def event(self, eid: str) -> Optional[Event]:
        i, events = self.event_index.get(eid), self.events
        if i is not None and not (i < len(events) and events[i].id == eid):
            with self.lock:             # the pool was replaced between the two reads
                i, events = self.event_index.get(eid), self.events
        return events[i] if i is not None else None

    # ------------------------------------------------------------- case set
    def add_to_case(self, eid: str, labels: Optional[list[str]] = None, note: Optional[str] = None,
                    persist: bool = True) -> Optional[CaseSetEntry]:
        """Mark an event as part of the case. Idempotent — a second call updates labels/note.

        `persist=False` skips the case.json write so a BULK caller can do one write at the end —
        save_meta() re-serializes the whole case set plus every source, so writing per event made
        whole-file adds quadratic. Bulk callers MUST use add_many_to_case (which saves in a finally),
        never persist=False on its own, or memory and disk diverge until the next write.
        """
        with self.lock:
            if eid not in self.event_index:
                return None
            cur = self.case_set.get(eid)
            ev = self.event(eid)
            entry = CaseSetEntry(
                eventId=eid,
                labels=_clean_labels(labels) if labels is not None else (cur.labels if cur else []),
                note=(note if note is not None else (cur.note if cur else "")),
                addedAt=cur.addedAt if cur else to_iso(datetime.now(UTC)),
                # the anchor: what this entry is REALLY pointing at, so it can be found again when the
                # ids move (see CaseSetEntry and `_reanchor_case_set`)
                file=(cur.file if cur and cur.file else (getattr(ev, "file", "") or "")),
                rawHash=(cur.rawHash if cur and cur.rawHash else raw_hash(getattr(ev, "raw", ""))),
            )
            self.case_set[eid] = entry
            self.case_set_rev += 1
            if persist:
                self.save_meta()
            return entry

    def remove_from_case(self, eid: str, persist: bool = True) -> bool:
        with self.lock:
            if eid not in self.case_set:
                return False
            del self.case_set[eid]
            self.case_set_rev += 1
            if persist:
                self.save_meta()
            return True

    def add_many_to_case(self, eids: Iterable[str], labels: Optional[list[str]] = None,
                         note: Optional[str] = None) -> list[CaseSetEntry]:
        """Upsert many events into the case set with ONE case.json write (see add_to_case).

        The write happens in a finally: if something raises partway the entries already applied in
        memory are still persisted, so a restart cannot disagree with the running process.
        """
        out: list[CaseSetEntry] = []
        try:
            with self.lock:
                for eid in eids:
                    entry = self.add_to_case(eid, labels, note, persist=False)
                    if entry is not None:
                        out.append(entry)
        finally:
            self.save_meta()
        return out

    # ── authored event links: "these two events are related, and here is why" ──
    EVENT_LINK_KINDS = ("causal", "related")

    def add_event_link(self, source: str, target: str, why: str, verb: str = "", kind: str = "related",
                       ai: bool = False, run_id: str = "") -> tuple[dict[str, Any], dict[str, Any]]:
        """Link two events of the case, adding either to the case set when it is not there yet.

        Both ends must be REAL events in the pool (ValueError names the bad id — the same rule as a
        graph link's citations: a link to an event nobody can open is an assertion). Deduped on
        (source, target): a second identical link returns the existing one. Returns (link, info) where
        info says what else the write did: `autoAdded` (the ids put into the case set for it) and
        `existing` (the link was already there — nothing changed).
        """
        source, target = (source or "").strip(), (target or "").strip()
        if not source or not target:
            raise ValueError("a link needs a source and a target event id")
        if source == target:
            raise ValueError("a link needs two different events")
        kind = kind if kind in self.EVENT_LINK_KINDS else "related"
        with self.lock:
            bad = [x for x in (source, target) if x not in self.event_index]
            if bad:
                raise ValueError("not an event in the pool: " + ", ".join(bad))
            for l in self.event_links:
                if l.get("source") == source and l.get("target") == target:
                    return dict(l), {"autoAdded": [], "existing": True}
            auto = [x for x in (source, target) if x not in self.case_set]
            for x in auto:
                self.add_to_case(x, persist=False)
            link = {"id": f"evl-{uuid.uuid4().hex[:10]}", "source": source, "target": target,
                    "verb": (verb or "").strip()[:60], "kind": kind, "why": (why or "").strip()[:600],
                    "ai": bool(ai), "runId": run_id or "", "createdAt": to_iso(datetime.now(UTC))}
            self.event_links.append(link)
            self.case_set_rev += 1
        self.save_meta()
        return dict(link), {"autoAdded": auto, "existing": False}

    def delete_event_link(self, link_id: str) -> Optional[dict[str, Any]]:
        """Remove one authored link; returns it (for an undo) or None when there was no such link."""
        with self.lock:
            cur = next((l for l in self.event_links if l.get("id") == link_id), None)
            if cur is None:
                return None
            self.event_links = [l for l in self.event_links if l.get("id") != link_id]
            self.case_set_rev += 1
        self.save_meta()
        return dict(cur)

    def restore_event_link(self, link: dict[str, Any]) -> bool:
        """Put a deleted authored link back exactly as it was (the undo of delete_event_link)."""
        with self.lock:
            if any(l.get("id") == link.get("id") for l in self.event_links):
                return False
            if link.get("source") not in self.event_index or link.get("target") not in self.event_index:
                return False
            self.event_links.append(dict(link))
            self.case_set_rev += 1
        self.save_meta()
        return True

    def remove_many_from_case(self, eids: Iterable[str]) -> int:
        """Drop many events from the case set with ONE case.json write."""
        removed = 0
        try:
            with self.lock:
                for eid in eids:
                    if self.remove_from_case(eid, persist=False):
                        removed += 1
        finally:
            self.save_meta()
        return removed

    def case_set_events(self) -> list[Event]:
        """Case-set events in timestamp order (the analyzer needs them sorted)."""
        with self.lock:
            events, index = self.events, self.event_index
            got = [index.get(e) for e in self.case_set]
        return sorted((events[i] for i in got if i is not None), key=ts_key)

    def case_labels(self) -> list[str]:
        seen: dict[str, None] = {}
        with self.lock:
            for entry in self.case_set.values():
                for lab in entry.labels:
                    seen.setdefault(lab, None)
        return sorted(seen)

    def stamp_membership(self, events: list[Event]) -> list[dict]:
        """The API rows for one PAGE of events, with case-set membership stamped on.

        Returns dicts, not `Event`s. Case membership is not pool state — `Event` deliberately has no
        `inCase`/`labels` slot (that was 16 bytes x every log line to store `False` and an empty list),
        so the stamp lands on the boundary representation. Never mutates the pooled objects.
        """
        with self.lock:
            cs = {k: v.labels for k, v in self.case_set.items()}
        out = []
        for e in events:
            row = e.model_dump()
            labels = cs.get(e.id)
            if labels is not None:
                row["inCase"], row["labels"] = True, list(labels)
            out.append(row)
        return out

    # ------------------------------------------------- derived structures (graph / correlation)
    # Both of these are O(the whole pool) to build — 90 s and 30 s at 1.2 M events — and both used to be
    # built INLINE by whichever request arrived first after a version bump. They now live in
    # derived.AsyncCache: keyed on `self.version` (so a bump can only miss, never serve stale), built in
    # a background thread above `sync_limit`, single-flight, with a `status()` the endpoint reports.
    def _derived_key(self, scope: str) -> str:
        if scope == "case":
            return f"case:{self.version}:{len(self.case_set)}:{self.case_set_rev}"
        return f"{scope}:{self.version}"

    def _derived_size(self, scope: str) -> int:
        """How many events the build will walk — decides sync vs background, and drives `pct`."""
        return len(self.case_set) if scope == "case" else len(self.events)

    def _scope_events(self, scope: str) -> tuple[list[Event], np.ndarray]:
        if scope == "case":
            subset = self.case_set_events()
            ts = np.asarray([_iso_to_epoch(e.ts) for e in subset], dtype=np.float64) if subset \
                else np.zeros(0, dtype=np.float64)
            return subset, ts
        with self.lock:
            return self.events, self.ts

    def graph_v2(self, scope: str = "all"):
        """The typed graph (graph.GraphBuilder), BUILDING IT IF NEEDED. Blocking — request handlers that
        must answer promptly use `graph_v2_ready`."""
        from .graph import GRAPH_CACHE

        return GRAPH_CACHE.get(scope, self._derived_key(scope), self._derived_size(scope),
                               lambda: self._build_graph_v2(scope))

    def derived_builds_paused(self) -> bool:
        """True while the library is still loading — derived structures are NOT built then.

        Every file the loader finishes bumps the version, and every bump invalidates the graph, the
        analysis and the anomaly roll-up. The sidebar polls `/api/graph` on every page, so during a
        300 MB load Iris was starting a full graph extraction — six spawn workers, the whole pool
        packed and pickled — every few seconds, throwing each one away on the next bump. That is a
        memory and CPU storm on top of the parse itself. On the analyst's WSL2 machine it went past what
        the VM would give: workers, and twice the main process, died with SIGSEGV in plain string code
        (`graph._bucket`) — the signature of a page fault the hypervisor could not back, not a bug in
        that line. The build that matters is the ONE after the load, so that is the one that runs.
        Callers report `status.state == 'building'` with `note` while paused; the UI already renders that.

        **Phase-2 enrichment is the same storm.** Every source the enrichment worker finishes replaces
        that source's events and bumps the version, which invalidates all three derived caches — so a
        40-file enrichment run would start a full six-worker graph extraction after every file and throw
        each one away on the next bump, exactly as the library load did. The build that matters is the
        one after the queue drains. `EnrichQueue.working()` is false when no worker is live, so an
        abandoned queue cannot pause derived builds permanently.
        """
        return bool(self.pool_loading) or enrich.QUEUE.working()

    def graph_builds_paused(self) -> bool:
        """The GRAPH is never paused for the queue — it builds from the sources that are ready.

        `derived_builds_paused` exists because a rebuild used to be a full six-worker extraction of
        the whole pool, thrown away on the next bump — a storm that ended in SIGSEGV. That reason is
        gone: extraction is per source and each source's partial is cached (graph_parts), so a rebuild
        after one more source finishes costs that source, and a cancelled build keeps every partial it
        completed. So the graph does what the analyst asked — "start loading as items become
        available" — and states its coverage (`stats.sourcesPending`) instead of waiting for the
        queue to drain. The analysis and the anomaly roll-up keep the pause: they are still whole-pool
        passes with nothing to cache.
        """
        return False

    def graph_coverage(self) -> tuple[int, int]:
        """(sources the graph includes, sources still being interpreted and therefore left out)."""
        with self.lock:
            pend = sum(1 for s in self.sources.values() if s.enrich in ("queued", "enriching"))
            return len(self.sources) - pend, pend

    def derived_pause_note(self) -> str:
        """Why derived builds are paused, in the analyst's terms. See `derived_builds_paused`."""
        if self.pool_loading:
            return "waiting for the library load to finish"
        return "waiting for source enrichment to finish"

    def graph_v2_ready(self, scope: str = "all"):
        """The typed graph if it is current, else None with a background build started."""
        from .graph import GRAPH_CACHE

        key = self._derived_key(scope)
        if self.graph_builds_paused():
            GRAPH_CACHE.pause(scope, key, self._derived_size(scope), self.derived_pause_note())
            return None
        # Only the BACKGROUND path is cancellable. A bump lands mid-build routinely and the value this
        # build would produce is already unreachable (the key carries the version), so stopping it frees
        # a CPU-saturating extraction — and, with the multi-process path, tears the workers down instead
        # of leaving six of them burning cores on a result nothing can read. `graph_v2()` (the blocking
        # callers: report, AI review, /graph/node) must NOT be cancellable: they legitimately wait, and
        # raising into them would turn an ingest during a report into a 500.
        return GRAPH_CACHE.ready(scope, key, self._derived_size(scope),
                                 lambda: self._build_graph_v2(scope, cancel_key=key))

    def graph_status(self, scope: str = "all") -> dict[str, Any]:
        from .graph import GRAPH_CACHE

        return GRAPH_CACHE.status(scope, self._derived_key(scope))

    def _build_graph_v2(self, scope: str, cancel_key: Optional[str] = None):
        from . import graph_store
        from .graph import GRAPH_CACHE, GraphBuilder

        # The events, their positions by id, and the name a saved graph of exactly these events has. A log
        # that lands in between would give the old events' graph the new pool's name, for good.
        for _ in range(3):
            whole, _, index = self._pool_now()
            rev, events = self.case_set_rev, whole
            if scope == "case":
                events = self.case_set_events()
                index = {e.id: i for i, e in enumerate(events)}
            sig = graph_store.signature(self, scope)
            if self.events is whole and self.case_set_rev == rev:
                break
        else:
            sig = ""                    # logs keep landing: neither looked up nor saved
        # Nothing below holds the store lock: this thread waits for the extraction processes.
        cancelled = (lambda: self._derived_key(scope) != cancel_key) if cancel_key else None
        # A restart re-parses the same library into the same pool; the graph built last time is that
        # pool's graph. graph_store keys on the pool's CONTENT and stores event references as ids, so
        # a hit is exact and a miss is silent. This is what makes the graph usable within seconds of a
        # restart instead of after a 60-190 s extraction.
        pre = graph_store.load(self, scope, sig, index) if sig else None
        groups = sigs = cache = None
        if pre is None and events:
            # Per-source extraction with a per-source partial cache (graph_parts): a rebuild costs the
            # sources that CHANGED. A case set is small, so it has no cache.
            groups, sigs = self._graph_groups(events)
            cache = graph_store.PARTS if scope == "all" else None
        gb = GraphBuilder(events, progress=lambda i: GRAPH_CACHE.tick(scope, i), cancelled=cancelled,
                          preloaded=pre, groups=groups, sigs=sigs, index=index, cache=cache)
        if gb.build_note:
            print(f"[iris] graph: {gb.build_note}", flush=True)
        if pre is None and events and sig:
            graph_store.save(self, scope, gb, sig)
        return gb

    def _graph_groups(self, events: list) -> tuple[list, dict]:
        """([(sourceId, pool positions)] in source order, {sourceId: content signature}).

        The positions come from the pool index's per-event source code. The signature is what makes a
        cached partial safe to reuse: see `graph_store.source_state` and `detection_stamps`.
        """
        from .graph_store import detection_stamps, part_signature, source_state
        with self.lock:
            # A source in phase 2 right now is about to have every event replaced; extracting it
            # today is work thrown away in a minute. It joins the graph when it lands, and the
            # response says it is missing (`stats.sourcesPending`). Raw-by-choice sources ARE
            # included: the analyst declined interpretation, and the text is what they get.
            order = [sid for sid in self.source_order
                     if sid in self.sources and self.sources[sid].enrich not in ("queued", "enriching")]
            meta = {sid: source_state(self.sources[sid]) for sid in order}
        code = {sid: k for k, sid in enumerate(order)}
        live, _, index = self._pool_now()
        if live is events:
            arr = np.array([code.get(sid, -1) for sid in index.sids] or [-1], dtype=np.int32)[index.codes]
        else:
            arr = np.fromiter((code.get(e.sourceId, -1) for e in events), dtype=np.int32, count=len(events))
        # ONE stable counting split, not one `flatnonzero` pass per source — see `_split_by_code`,
        # which is byte-identical to the scan it replaced and is required to stay that way.
        groups = _split_by_code(arr, order, code)
        stamps = detection_stamps(events)
        sigs = {sid: part_signature(m, stamps.get(sid, 0)) for sid, m in meta.items()}
        return groups, sigs

    def analysis(self, scope: str = "all") -> dict[str, Any]:
        """Cached correlation output (clusters, entities, edges, correlations), BUILDING IF NEEDED.

        scope='case' re-runs the analyzer over ONLY the case-set events, so clusters/graph/baselines
        describe the curated subset rather than filtering the full-corpus result.
        """
        from .correlate import ANALYSIS_CACHE

        return ANALYSIS_CACHE.get(scope, self._derived_key(scope), self._derived_size(scope),
                                  lambda: self._build_analysis(scope))

    def analysis_ready(self, scope: str = "all") -> Optional[dict[str, Any]]:
        from .correlate import ANALYSIS_CACHE

        if self.derived_builds_paused():
            ANALYSIS_CACHE.pause(scope, self._derived_key(scope), self._derived_size(scope),
                                 self.derived_pause_note())
            return None
        return ANALYSIS_CACHE.ready(scope, self._derived_key(scope), self._derived_size(scope),
                                    lambda: self._build_analysis(scope))

    def analysis_status(self, scope: str = "all") -> dict[str, Any]:
        from .correlate import ANALYSIS_CACHE

        return ANALYSIS_CACHE.status(scope, self._derived_key(scope))

    def _build_analysis(self, scope: str) -> dict[str, Any]:
        from .correlate import ANALYSIS_CACHE, analyze

        events, ts = self._scope_events(scope)
        return analyze(events, ts, progress=lambda i: ANALYSIS_CACHE.tick(scope, i))

    def cached_analysis(self, scope: str = "all") -> Optional[dict[str, Any]]:
        """The analysis ONLY if it is already built. Never builds, never starts a build — for callers
        that merely want to enrich a number they are already returning (see `_entity_count`)."""
        from .correlate import ANALYSIS_CACHE

        return ANALYSIS_CACHE.peek(scope, self._derived_key(scope))

    def _pool_progress(self) -> Optional["PoolProgress"]:
        """Byte-level progress of the background pool load, including the file being parsed right now.

        Callers must hold the store lock (case() does). The per-file share comes from the live parse
        tracker, so a single 263 MB file still shows movement instead of a frozen "16 more sources".
        """
        from .jobs import PARSE_PROGRESS

        if not self.pool_loading:
            return None
        rows = PARSE_PROGRESS.active()
        cur = max(rows, key=lambda r: r["bytesTotal"]) if rows else None
        cur_done = int(cur["bytesDone"]) if cur else 0
        cur_total = int(cur["bytesTotal"]) if cur else 0
        done = self.pool_bytes_done + min(cur_done, cur_total)
        total = max(self.pool_bytes_total, done)
        elapsed = max(1e-3, time.time() - self.pool_started_ts) if self.pool_started_ts else 1e-3
        rate = done / elapsed
        eta = int((total - done) / rate) if (total > done and rate > 1.0) else None
        return PoolProgress(
            bytesDone=int(done), bytesTotal=int(total),
            pct=round(min(100.0, done / total * 100.0), 1) if total else 0.0,
            filesDone=self.pool_loaded, filesTotal=self.pool_loaded + self.pool_pending,
            currentFile=(cur["file"] if cur else self.pool_current_file),
            currentBytesDone=cur_done, currentBytesTotal=cur_total,
            currentPct=round(min(100.0, cur_done / cur_total * 100.0), 1) if cur_total else 0.0,
            workers=int(cur["workers"]) if cur else 1,
            bytesPerSec=int(rate), etaSec=eta, elapsedSec=int(elapsed),
            files=self._pool_files(cur))

    def _pool_files(self, cur: Optional[dict[str, Any]]) -> list["PoolFileProgress"]:
        """The per-file half of poolProgress: every file in the plan with its state, and live bytes for
        the one being parsed right now."""
        out: list[PoolFileProgress] = []
        for row in self.pool_plan.values():
            size = int(row.get("size") or 0)
            state = str(row.get("state") or "pending")
            if state == "done":
                done, pct = size, 100.0
            elif state == "parsing" and cur and cur.get("file") == row.get("file"):
                done = min(int(cur["bytesDone"]), int(cur["bytesTotal"]) or size or 0)
                pct = round(min(100.0, done / size * 100.0), 1) if size else 0.0
            else:
                done, pct = 0, 0.0
            out.append(PoolFileProgress(file=str(row.get("file") or ""), size=size, state=state,  # type: ignore[arg-type]
                                        bytesDone=int(done), pct=pct, events=int(row.get("events") or 0)))
        return out

    # ------------------------------------------------------- headline statistics
    def _entity_count(self) -> int:
        """Distinct entities across the pool — served from a cache, refreshed in the background.

        This is a `set()` union over every entity of every event: on a 2.3 M-event pool it takes many
        seconds, and `GET /api/case` recomputed it on EVERY request while holding the store lock. It is a
        posture number, so a value one version old is perfectly good; what is not acceptable is a UI poll
        that blocks for 15 s behind an ingest. The refresh runs at most one thread at a time and reads
        `self.events` without the lock (the list is only ever replaced, never mutated in place).
        """
        a = self.cached_analysis()   # free if the analysis happens to be built; never builds one
        with self.lock:
            if a is not None:
                self._entities_count = len(a["entities"])
                self._entities_version = self.version
                return self._entities_count
            if self._entities_version == self.version:
                return self._entities_count
            if not self.events:
                self._entities_count = 0
                self._entities_version = self.version
                return 0
            if self._entities_busy:
                return self._entities_count
            self._entities_busy = True
            version = self.version
            events = self.events

        def run() -> None:
            try:
                count = len({x for e in events for x in e.entities})
            except Exception:
                count = self._entities_count
            with self.lock:
                self._entities_count = count
                self._entities_version = version
                self._entities_busy = False

        threading.Thread(target=run, daemon=True).start()
        return self._entities_count

    # ---------------------------------------------------- two-phase ingest status
    def enrichment(self) -> CaseEnrichment:
        """How much of the pool has been through phase 2 (see app/enrich.py).

        Derived from the PER-SOURCE metadata — `Source.enrich`, a few dozen entries — and never from a
        walk of `self.events`. `GET /api/case` must stay O(1) in the event count (it was 15-20 s on a
        2.5 M-event pool when it re-counted coverage and entities per request), and this is exactly the
        kind of "just one more tally" that put it there.

        `pending` and `outstanding` answer different questions and both are needed:
          * `pending` = queued + enriching — is work in flight? It is what a progress banner counts down.
          * `outstanding` = raw + queued + enriching — is my ANSWER incomplete? Those sources are in the
            pool as raw lines, so the timeline, the entity graph and the detections are running over part
            of the corpus, and every screen that shows one has to say so.
        A `skipped` source is deliberately in neither: the analyst declined it, and a warning that can
        never be cleared is noise.
        """
        # queue status is read OUTSIDE the store lock: the enrichment worker takes the queue lock and the
        # store lock (never nested, but never in this order either), and taking them the other way round
        # here is how a lock-order inversion gets introduced by accident.
        q = enrich.QUEUE.status()
        tally: Counter[str] = Counter()
        with self.lock:
            for src in self.sources.values():
                tally[src.enrich] += 1
        # a state EnrichCounts does not declare would be a models.py/store.py disagreement, not evidence:
        # drop it rather than 500 the one endpoint every screen polls
        counts = EnrichCounts(**{k: v for k, v in tally.items() if k in EnrichCounts.model_fields})
        pending = counts.queued + counts.enriching
        running = str(q.get("running") or "")
        # Live detail for the source in phase 2 right now. On a big pool a source takes tens of
        # seconds, so a bare "1 running" changes once a minute and reads as frozen; the tracker
        # already holds the file, the phase and the percentage, and this is the one place the UI can
        # get them without another request per source.
        # The queue names what it POPPED, and it holds that name through the batch commit that
        # follows — during which the source is already `enriched`. Reporting it as running is how the
        # banner came to say "Interpreting capture20110811.binetflow" about a finished file, and to
        # count one of the three queued sources as that file, leaving "2 waiting behind it".
        if running:
            with self.lock:
                live = self.sources.get(running)
            if live is None or live.enrich != "enriching":
                running = ""
        file_name, pct, phase, eta = "", None, "", None
        if running:
            from .jobs import PARSE_PROGRESS

            row = PARSE_PROGRESS.get(running)
            with self.lock:
                src = self.sources.get(running)
            file_name = (src.file if src else "") or (row or {}).get("file", "")
            if row:
                pct = row.get("pct")
                phase = str(row.get("phase") or "")
                eta = row.get("etaSec")
        # `raw` with nothing in flight means automatic interpretation is off and only the analyst can
        # move it; `error` means the parse failed and can be retried. Both need a person, which is a
        # different sentence from "work is in flight".
        needs = counts.error + (counts.raw if pending == 0 else 0)
        activity = self._enrich_activity(q, running, file_name, pct, eta, counts)
        with self.lock:
            refreshing = bool(getattr(self, "_detect_busy", False))
            refresh_since = float(getattr(self, "_detect_started", 0.0) or 0.0)
            refresh_pct = getattr(self, "_detect_pct", None)
        return CaseEnrichment(counts=counts, running=running, pending=pending, activity=activity,
                              detectionsRefreshing=refreshing,
                              detectionsRefreshPct=(float(refresh_pct) if refreshing and refresh_pct is not None else None),
                              detectionsRefreshSec=int(max(0.0, time.time() - refresh_since)) if refreshing else 0,
                              outstanding=counts.raw + pending,
                              committing=bool(q.get("committing")),
                              runningFile=file_name, runningPct=pct, runningPhase=phase,
                              runningEtaSec=eta, needsAction=needs)

    @staticmethod
    def _enrich_activity(q: dict, running: str, file_name: str, pct, eta, counts) -> EnrichActivity:
        """Turn the queue's phase into the sentence the analyst reads.

        Every branch names WHAT is happening and, where the number exists, HOW BIG it is. The merge one
        matters most: it is the longest thing here, it belongs to no single source, and saying "1 queued
        to interpret" while it runs is how a working app reads as a hung one.
        """
        merge = enrich.MERGE.snapshot()
        phase = str(q.get("phase") or "idle")
        elapsed = int(q.get("phaseElapsedSec") or 0)
        if merge:
            n, ev = merge["sources"], merge["events"]
            stage = merge.get("stage") or ""
            return EnrichActivity(
                kind="merging", elapsedSec=int(merge.get("elapsedSec") or 0),
                sources=n, events=ev, stage=stage,
                stageIndex=int(merge.get("stageIndex") or 0), stageCount=int(merge.get("stageCount") or 0),
                detail=(f"Merging {n} interpreted source{'' if n == 1 else 's'} into the pool "
                        f"({ev:,} events) — {stage}. Anything queued waits for it."))
        if phase == "noWorker":
            return EnrichActivity(kind="noWorker", elapsedSec=elapsed,
                                  detail="Nothing is servicing the interpretation queue — these sources "
                                         "stay raw until Iris is restarted. Their lines are still in the "
                                         "pool and still searchable.")
        if phase == "waitingForPool":
            return EnrichActivity(kind="waitingForPool", elapsedSec=elapsed,
                                  detail="Waiting for the library to finish loading before interpreting "
                                         "anything — the two would otherwise compete for the machine.")
        if running:
            return EnrichActivity(kind="parsing", elapsedSec=elapsed, file=file_name or running,
                                  pct=pct, etaSec=eta,
                                  detail=f"Interpreting {file_name or running}"
                                         + (f" — {pct:.0f}%" if isinstance(pct, (int, float)) else ""))
        if counts.queued:
            # Queued with no phase to explain it: the worker is between items. Say that rather than
            # implying something is being read.
            return EnrichActivity(kind="idle", elapsedSec=elapsed,
                                  detail=f"{counts.queued} source{'' if counts.queued == 1 else 's'} "
                                         "waiting for the interpretation worker.")
        return EnrichActivity(kind="idle", elapsedSec=elapsed)

    # ---------------------------------------------------------------- case
    def case(self) -> Case:
        """The workspace as the UI sees it.

        `sources` / `eventCount` describe the CASE (empty while no case exists); `librarySources` /
        `poolEventCount` describe the whole analysable pool, which is what Search, Timeline, Anomalies and
        the graph run over. Posture and queue describe the pool too — they are workbench health, not case
        documentation.
        """
        enrichment = self.enrichment()   # takes the store lock itself, so before the `with` below
        # Live parse detail, attached per response. One lock acquisition for the whole tracker (it holds
        # a handful of rows at most) and then a dict lookup per source — never a call per source, on the
        # most-polled endpoint in the app. It is attached to a COPY: `self.sources` holds the real
        # objects, and stamping a percentage onto them would leave a finished file claiming 84 % forever.
        from .jobs import PARSE_PROGRESS

        live = PARSE_PROGRESS.all_rows()

        def _with_progress(src: Source) -> Source:
            # `sample` is a raw excerpt of the file — measured 1,506 and 2,359 bytes on the analyst's
            # two CSVs, against 365 bytes for everything else on the row. On a 680-file library that is
            # ~1.6 MB of raw log text serialised into EVERY poll of the most-polled endpoint in the
            # app, for a field exactly one screen reads: the mapping drawer, one source at a time,
            # which fetches the source itself (`GET /api/sources/{id}`, api.getSource). So the list
            # shape drops it. Never by mutating `src` — `self.sources` holds the real objects and this
            # runs on a request thread.
            row = live.get(src.id) if live else None
            live_row = row is not None and (src.state == "PARSING" or src.enrich == "enriching")
            # Curation this source's phase 2 could not carry over. Same lifecycle as `progress`:
            # attached here, never written onto the stored Source, so nothing persists it into the
            # parsed-pool cache or the library index.
            dropped = self.source_lost_citations.get(src.id)
            # Live parse detail only while the source is genuinely being read: a tracker row can
            # outlive the work by a moment (finish() is the last statement of the parse), and a READY
            # source showing a live percentage is a claim about work that is over.
            if not live_row and not src.sample and not dropped:
                return src
            update: dict = {}
            if live_row:
                update["progress"] = ParseProgressInfo(**row)
            if src.sample:
                update["sample"] = None
            if dropped:
                update["lostCitations"] = list(dropped)
            return src.model_copy(update=update)

        with self.lock:
            case_ids_ = self.case_source_ids()
            sources = [_with_progress(self.sources[s]) for s in case_ids_]
            lib_sources = [_with_progress(self.sources[s]) for s in self.library_source_ids()]
            case_events = sum(self.sources[s].events for s in case_ids_)
            pool_sources = [self.sources[s] for s in self.source_order if s in self.sources]
            n = len(self.events)
            # both of these used to be full scans of the pool, under this lock, on every single request
            parse_errors = sum(self.source_parse_errors.get(s, 0) for s in self.sources)
            parsed_ok = max(0, n - parse_errors)
            coverage = (parsed_ok / n * 100.0) if n else 0.0
            skew_count = len(self.skews)
            max_skew = max(self.skews.values()) if self.skews else 0.0
            fired = self.rules_fired
            ent_count = self._entity_count()
            unmapped_files = [s for s in pool_sources if s.state == "MAP"]
            posture = [
                Posture(label="Parse coverage", value=f"{coverage:.1f}%", pct=round(coverage, 1),
                        color="ok" if coverage >= 95 else "warn" if coverage >= 80 else "bad"),
                Posture(label="Unmapped fields", value=str(self.unmapped_fields + len(unmapped_files) * 7),
                        pct=min(100.0, (self.unmapped_fields + len(unmapped_files) * 7) * 1.5),
                        color="ok" if not unmapped_files and self.unmapped_fields == 0 else "warn"),
                Posture(label="Clock skew corrected", value=f"{skew_count} source{'s' if skew_count != 1 else ''}",
                        pct=(skew_count / max(1, len(pool_sources)) * 100.0) if pool_sources else 0.0, color="ok"),
                Posture(label="Detections fired", value=str(fired), pct=min(100.0, fired * 6.0),
                        color="bad" if fired else "ok"),
            ]
            queue = [
                QueueItem(label="Timestamps normalized to UTC",
                          detail=f"{skew_count} skews, max {int(round(max_skew))}s" if skew_count else "no skew detected", done=n > 0),
                QueueItem(label="Entity extraction — IP, user, host, PID", detail=f"{ent_count} entities", done=n > 0),
                QueueItem(label=f"Field mapping for {unmapped_files[0].file}" if unmapped_files else "Field mapping",
                          detail="awaiting review" if unmapped_files else "all sources mapped", done=not unmapped_files),
                QueueItem(label="Sigma ruleset evaluation", detail=f"{len(RULES)} of {len(RULES)} rules" if n else "waiting for data", done=n > 0),
            ]
            return Case(id=self.case_id, name=self.name, summary=self.summary, analyst=self.analyst,
                        createdAt=to_iso(self.created_at),
                        sources=sources, eventCount=case_events, librarySources=lib_sources, poolEventCount=n,
                        poolLoading=self.pool_loading, poolPending=self.pool_pending, poolLoaded=self.pool_loaded,
                        poolProgress=self._pool_progress(),
                        poolSkipped=self.pool_skipped, poolSkippedFiles=list(self.pool_skips.values()),
                        poolBudgetBytes=pool_budget_bytes(), enrichment=enrichment,
                        caseSet=list(self.case_set.values()), notes=self.notes, pending=self.pending,
                        posture=posture, queue=queue)


def _load_notes(raw: Any) -> list[CaseNote]:
    """Parse persisted notes, migrating the earlier single-blob format into one entry."""
    if isinstance(raw, str):
        text = raw.strip()
        return [CaseNote(id="n1", text=text, createdAt=to_iso(datetime.now(UTC)))] if text else []
    out: list[CaseNote] = []
    for item in raw or []:
        try:
            out.append(CaseNote.model_validate(item))
        except Exception:
            continue
    return out


def _clean_labels(labels: Optional[list[str]]) -> list[str]:
    """Trim, drop blanks, de-duplicate case-insensitively, keep order."""
    out: list[str] = []
    seen: set[str] = set()
    for raw in labels or []:
        lab = str(raw).strip()
        if not lab or lab.lower() in seen:
            continue
        seen.add(lab.lower())
        out.append(lab)
    return out


# Sort key for a pool that may hold unstamped events. An empty `ts` is UNKNOWN, not 1970: it sorts after
# every known time (so a timeline never opens with a wall of undated lines) and, as +inf in the epoch
# array, falls outside every from/to window — an event whose time nobody knows is not known to be inside
# one. `ts_key` and `_iso_to_epoch` must agree on that ordering or the array and the list disagree.
def ts_key(e: "Event") -> tuple[int, str]:
    return (1, "") if not e.ts else (0, e.ts)


def _whole(v: Any) -> int:
    """A number read back from case.json, 0 for anything that is not one."""
    try:
        return max(0, int(v or 0))
    except (TypeError, ValueError):
        return 0


def _id_base(src: dict[str, Any]) -> int:
    return _whole(src.get("idBase"))


def _keep_ids(events: list[Event], ids: list[str], raws: list[str], pair: bool = False) -> list[int]:
    """Give each record the id its line had; returns the positions of those that had none (id "").

    Both sides are in file order. Reading a file another way drops lines (a header) or joins several into
    one record (a quoted cell, a stack trace), so a record is the first line it holds, looked for from
    where the last one was found and then anywhere: a line an earlier reading left out got a number after
    all the others. `pair` also matches the records of a stretch nothing matched when it is as long as the
    lines it stands for and the two sides are as long overall: a parser that respells each line.
    """
    left: list[int] = []
    n = len(ids)
    used = bytearray(n)
    pair = pair and len(events) == n
    i = gap = 0                   # the next line, and where in `left` the current stretch began
    order = hashes = None         # an index over the lines, built when a near look fails

    def settle(upto: int) -> None:
        """Lines i..upto matched no record; neither did left[gap:]."""
        nonlocal gap
        if pair and len(left) - gap == upto - i and not any(used[i:upto]):
            for k, p in zip(left[gap:], range(i, upto)):
                events[k].id = ids[p]
                used[p] = 1
            del left[gap:]
        gap = len(left)

    for k, ev in enumerate(events):
        raw = ev.raw
        if i < n and raws[i] == raw and not used[i]:
            j = i
        else:
            first = raw.split("\n", 1)[0].strip()
            j = next((p for p in range(i, min(n, i + 8)) if raws[p].strip() == first and not used[p]), -1)
            if j < 0 and first and n:
                if order is None:
                    h = np.fromiter((hash(r.strip()) for r in raws), dtype=np.int64, count=n)
                    order = np.argsort(h, kind="stable")
                    hashes = h[order]
                at = int(np.searchsorted(hashes, hash(first)))
                end = int(np.searchsorted(hashes, hash(first), side="right"))
                here = at + int(np.searchsorted(order[at:end], i))
                j = next((p for span in (order[here:end], order[at:here]) for p in map(int, span)
                          if not used[p] and raws[p].strip() == first), -1)
        if j < 0:
            ev.id = ""
            left.append(k)
            continue
        if len(left) > gap:
            settle(j)
        ev.id = ids[j]
        used[j] = 1
        i = j + 1
    if len(left) > gap:
        settle(n)
    return left


def _ids_in_suffix_order(ids: list[str], prefix: str) -> Optional[list[str]]:
    """`ids` ordered by their hex suffix in ONE pass, or None when they are not a clean 1..k run.

    `_raw_ids_in_record_order` ended in `sorted(ids, key=seq)`, which is a Python key call and a tuple
    comparison per id. That sort — not the pool walk in front of it — is the expensive half of the
    call as soon as one source is large: measured, a 10 M-event source costs ~0.5 s to gather and
    5.5 s (already chronological) to 29 s (a merged, out-of-order syslog) to sort. The analyst has a
    10 M-row CSV, and phase 2 pays this every time that source is interpreted.

    Phase 1 assigns ids strictly in record order (`enrich._raw_events` increments once per record), so
    a source's ids are `prefix + hex(1..k)`. When the gathered list IS that set, each once, ordering
    it is a bucket placement: `seq`'s primary key is precisely that integer, all k are distinct, so
    there are no ties to break and the placed list EQUALS `sorted(ids, key=seq)` by construction.

    Anything else refuses and the caller falls back to the original expression — a gap, a duplicate, a
    foreign prefix, a suffix that is not hex, a value outside 1..k. That refusal is the whole safety
    argument: this may only take the fast path when it has SEEN the ids that justify it, never when it
    has merely computed which ids ought to be there. Handing a reused id back to the wrong line is
    what CLAUDE.md calls the worst bug in this project (see `_raw_ids_in_record_order`), so the
    function is proved observationally identical on every input rather than on the expected one —
    `tests/test_enrich_id_order.py` runs the property against `sorted(key=seq)` on random input.
    """
    k = len(ids)
    slots: list[Optional[str]] = [None] * k
    plen = len(prefix)
    for eid in ids:
        if not eid.startswith(prefix):
            return None
        try:
            v = int(eid[plen:], 16)
        except ValueError:
            return None
        # `int()` accepts leading/trailing space and a sign, and '0x' forms; the range check plus the
        # occupied-slot check below reject every one of those that could collide, and a suffix that
        # merely SPELLS the right number differently ('01' for 1) is caught by the duplicate slot.
        if v < 1 or v > k or slots[v - 1] is not None:
            return None
        slots[v - 1] = eid
    # k distinct slots filled by k ids: no None survives, and the list is ascending in the key.
    return slots  # type: ignore[return-value]


def _split_by_code(arr: np.ndarray, order: list[str], code: dict[str, int]) -> list[tuple[str, np.ndarray]]:
    """[(sourceId, ascending pool positions)] in `order`, strays (code < 0) LAST under the name "".

    This was one `np.flatnonzero(arr == code[sid])` PER SOURCE — a full pass over the whole pool for
    every file in the workspace, so the analyst's 680-file library cost 680 passes over 11.4 M int32
    rows on every graph build. Measured at that shape: 5.1-9.4 s for the loop against 0.65 s here.

    One stable counting split replaces it: a histogram of the codes gives each group's extent, and a
    STABLE argsort of the codes lists every position grouped by code and ascending WITHIN each code —
    which is exactly what `flatnonzero` returned, group for group. Equality is by construction and not
    by luck: stability is the documented guarantee of `kind="stable"`, and it is the only property
    relied on. The dtype hint below is a speed choice with no bearing on the answer.

    Byte-identical is the REQUIREMENT here, not a nicety (CLAUDE.md, "Parallel graph extraction"):
    chunk order reproduces dict insertion order, which is the node ranking's positional tie-break, so
    a reordered group would change the graph without changing a single event. The group order, the
    "" stray group's place at the end, the omission of empty groups, the ascending positions and the
    intp dtype all match the scan; `tests/test_graph_groups_split.py` pins each against it on
    randomised input.

    Codes are shifted by one so the stray bucket (-1) becomes 0 and the histogram needs no mask. int16
    is used when it fits because numpy radix-sorts small integer keys — measured 7.8x against the scan
    where int32 keys managed 3.6x — and int32 is the correctness-preserving fallback for the (absurd)
    case of more than 32k sources, where the per-source loop is hopeless anyway.
    """
    n = len(order)
    keys = arr + 1
    keys = keys.astype(np.int16 if n + 1 <= 32767 else np.int32, copy=False)
    counts = np.bincount(keys.astype(np.intp, copy=False), minlength=n + 1)
    bounds = np.zeros(n + 2, dtype=np.intp)
    np.cumsum(counts[:n + 1], out=bounds[1:])
    positions = np.argsort(keys, kind="stable")
    groups: list[tuple[str, np.ndarray]] = []
    for k, sid in enumerate(order):
        s, e = int(bounds[k + 1]), int(bounds[k + 2])
        if e > s:
            # .copy(), so each group owns its buffer exactly as `flatnonzero` did and the big argsort
            # buffer is released with the last reference rather than pinned by 680 views of it.
            groups.append((sid, positions[s:e].copy()))
    s, e = int(bounds[0]), int(bounds[1])
    if e > s:
        groups.append(("", positions[s:e].copy()))   # a source that is gone: extracted, never cached
    return groups


STORE = Store()
