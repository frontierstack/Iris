"""Event search / detail endpoints."""
from __future__ import annotations

import heapq
import tarfile
import zipfile
import zlib
from collections import Counter
# `datetime.UTC` is 3.11+; the CUDA runtime image is Python 3.10, so the whole app failed to
# import on it. `timezone.utc` is what every other module here uses and works on both.
from datetime import datetime, timezone
from itertools import chain, islice, repeat
from typing import Optional

import numpy as np
from fastapi import APIRouter, HTTPException, Query

from .. import config, facets, lineindex
from ..models import Event, EventDetail
from ..normalize import parse_ts
from .. import search as search_engine
from ..store import STORE, _iso_to_epoch as _epoch
from .sources import _is_binary_name

router = APIRouter(prefix="/events", tags=["events"])

# Without an index, /events/fields reads at most this many matching events, the newest ones.
_FIELDS_SCAN_CAP = 20_000
# Fixed event columns that are offered as facets alongside the parser-specific Event.fields keys.
_FIXED_COLUMNS = ("host", "user", "source", "file", "sev")
# The order `events_histogram` reports its per-bucket level arrays in. It is `search._SEV_CODE`'s
# order, because the codes ARE the indices into these arrays — never re-order one without the other.
_SEV_ORDER = ("critical", "high", "medium", "low", "info")


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _bound(name: str, text: Optional[str]) -> Optional[float]:
    """One end of the time window. A time that cannot be read is refused: ignored, it answers for all time.
    A bound may lie further ahead than any log line can, which parse_ts takes for a misread stamp."""
    if not (text or "").strip():
        return None
    dt = parse_ts(text)
    if dt is None:
        try:
            dt = datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
            dt = dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            raise HTTPException(400, f"{name}={text!r} is not a time Iris can read. Use ISO-8601 UTC, e.g. "
                                     "2026-08-21T10:14:00Z") from None
    return dt.timestamp()


def _search_filters(sources: str, sev: str, from_: Optional[str], to: Optional[str], scope: str) -> tuple:
    """Resolve the shared list/fields filters into (events, ts, version, lo, hi, src_set, sev_set).

    Both endpoints must see the SAME result set for the same query string, so this is the single place
    that turns scope/from/to/sources/sev into search_engine.search() arguments.
    """
    since, until = _bound("from", from_), _bound("to", to)
    with STORE.lock:
        if scope == "case":
            # search the curated subset only; it is small, so the vector index is not worth building
            events = STORE.case_set_events()
            ts = np.asarray([_epoch(e.ts) for e in events], dtype=np.float64) if events else np.zeros(0, dtype=np.float64)
        else:
            events = STORE.events
            ts = STORE.ts
        n = len(events)
        lo, hi = 0, n
        if since is not None:
            lo = int(np.searchsorted(ts, since, side="left"))
            hi = int(np.searchsorted(ts, np.inf, side="left"))      # undated lines sort last: in no window
        if until is not None:
            hi = int(np.searchsorted(ts, until, side="right"))
        src_set = {s.strip() for s in sources.split(",") if s.strip()}
        sev_set = {s.strip().lower() for s in sev.split(",") if s.strip()}
        # a distinct cache key for the subset: its index must never be confused with the full corpus one
        version = STORE.version if scope != "case" else -(STORE.version * 1000 + len(STORE.case_set)) - 1
    return events, ts, version, lo, hi, src_set, sev_set


@router.get("")
def list_events(q: str = "", sources: str = "", sev: str = "", from_: Optional[str] = Query(None, alias="from"),
                to: Optional[str] = None, limit: int = Query(200, ge=1, le=5000), offset: int = Query(0, ge=0),
                scope: str = Query("all", pattern="^(all|case)$"),
                sort: str = Query("ts_desc", pattern="^(ts_desc|ts_asc)$")) -> dict:
    events, ts, version, lo, hi, src_set, sev_set = _search_filters(sources, sev, from_, to, scope)
    # Search runs OUTSIDE the store lock: the event list is only ever replaced (never mutated in place) and the
    # index is keyed by version, so concurrent searches don't serialize behind ingest / each other.
    res = search_engine.search(events, ts, version, q, lo, hi, src_set, sev_set, offset, limit,
                               desc=sort == "ts_desc", whole_pool=scope != "case")
    rows: list[Event] = res["rows"]
    total: int = res["total"]
    # NOTE: no per-row baseline here — that is an O(N) analyzer call per row (it made a 200-row page take ~10 s on
    # a 90k-event case). Baselines are computed on the detail endpoint only.
    # stamp_membership returns the API rows already — a pooled Event is a slotted object and is not
    # JSON-serializable, so the conversion to dicts is the boundary and happens exactly once, here.
    out = STORE.stamp_membership(rows)
    # `index` says whether the vectorised index is ready, and how far along it is if not — a query that
    # falls back to the scan because the index is still warming looks like a slow query otherwise.
    return {"total": total, "totalExact": bool(res.get("totalExact", True)),
            "rows": out, "engine": res["engine"], "tookMs": res["tookMs"],
            "candidates": res["candidates"], "index": res["index"]}


# The histogram's bucket is chosen from a 1-2-5 ladder so an axis tick is always a round unit of
# time. Picking `span / buckets` directly gives boundaries like "every 47 seconds", which no analyst
# can read a time off.
_BUCKET_LADDER = (
    1, 2, 5, 10, 15, 30,                                    # seconds
    60, 120, 300, 600, 900, 1800,                           # minutes
    3600, 7200, 10800, 21600, 43200,                        # hours
    86400, 172800, 604800,                                  # days, weeks
    2592000, 7776000, 31536000,                             # months, quarters, years
)


def _bucket_size(span: float, want: int) -> float:
    """The smallest ladder step that fits the span into `want` buckets or fewer."""
    ideal = max(span, 1.0) / max(want, 1)
    for step in _BUCKET_LADDER:
        if step >= ideal:
            return float(step)
    return float(_BUCKET_LADDER[-1])


@router.get("/histogram")
def events_histogram(q: str = "", sources: str = "", sev: str = "",
                     from_: Optional[str] = Query(None, alias="from"), to: Optional[str] = None,
                     buckets: int = Query(56, ge=8, le=240),
                     scope: str = Query("all", pattern="^(all|case)$")) -> dict:
    """When the events matching this query happened, split by severity.

    This is the chart above the result list, and it is the query's OWN shape: it goes through
    `search_engine.search` with the same filters the list endpoint uses, so the two can never
    disagree about what matches. Drawing it from the fetched page instead would describe the page.

    Two things it will not do:

    * It never claims a total it did not count. `search(positions=True)` is bounded (`_POSITIONS_CAP`),
      and when it stops early `exact` is False and the response says how many it actually read — the
      screen prints that rather than a shape presented as the whole picture.
    * An event with no parsed timestamp is counted in `withoutTimestamp`, never folded into a bucket
      it cannot honestly claim. Two-phase ingest means a raw source has no timestamps at all, so
      inventing one for the chart would draw a spike where the evidence says nothing.
    """
    events, ts, version, lo, hi, src_set, sev_set = _search_filters(sources, sev, from_, to, scope)
    res = search_engine.search(events, ts, version, q, lo, hi, src_set, sev_set, 0, 1,
                               desc=False, whole_pool=scope != "case", positions=True)
    pos = res.get("positions")
    codes = res.get("sevCodes")
    empty = {"buckets": [], "levels": list(_SEV_ORDER), "bucketSec": 0.0, "start": None, "end": None,
             "total": int(res["total"]), "counted": 0, "exact": bool(res.get("positionsExact", True)),
             "withoutTimestamp": 0, "peak": 0, "engine": res["engine"], "tookMs": res["tookMs"],
             "index": res["index"]}
    if pos is None or pos.shape[0] == 0:
        return empty

    t_all = ts[pos] if ts.shape[0] else np.zeros(0, dtype=np.float64)
    dated = np.isfinite(t_all)
    undated = int(pos.shape[0] - int(dated.sum()))
    t_all = t_all[dated]
    codes = codes[dated] if codes is not None else np.full(t_all.shape[0], 4, dtype=np.int8)
    if t_all.shape[0] == 0:
        return {**empty, "counted": int(pos.shape[0]), "withoutTimestamp": undated}

    first, last = float(t_all.min()), float(t_all.max())
    size = _bucket_size(last - first, buckets)
    n_bins = int((last - first) // size) + 1
    origin = float(int(first // size) * size)
    # One int per event into a bin index, then one bincount per level: no Python loop over events.
    bins = np.minimum(((t_all - origin) // size).astype(np.int64), n_bins - 1)
    per_level = [np.bincount(bins[codes == code], minlength=n_bins)[:n_bins].tolist()
                 for code in range(len(_SEV_ORDER))]
    totals = np.bincount(bins, minlength=n_bins)[:n_bins]

    return {"buckets": [{"start": _iso(origin + i * size),
                         "count": int(totals[i]),
                         "levels": [lvl[i] for lvl in per_level]}
                        for i in range(n_bins)],
            "levels": list(_SEV_ORDER),
            "bucketSec": size,
            "start": _iso(origin), "end": _iso(origin + n_bins * size),
            "total": int(res["total"]),
            "counted": int(pos.shape[0]),
            "exact": bool(res.get("positionsExact", True)),
            "withoutTimestamp": undated,
            "peak": int(totals.max()) if n_bins else 0,
            "engine": res["engine"], "tookMs": res["tookMs"], "index": res["index"]}


def _facets(rows: list[Event]) -> tuple[dict[str, int], dict[str, dict[str, int]], dict[str, list[str]]]:
    """(events per field, counts per value, first few sample values) over the scanned rows.

    The obvious shape — a `bump(name, value)` call per field per event — is 400,000 Python calls at
    the 20,000-event scan cap, and it measured 211 ms: this was the only slow endpoint in the app
    (4-8 ms for /api/case, /api/library, /api/graph, /api/anomalies) and the Search screen asks for it
    alongside every query. Counting (key, value) PAIRS instead moves the per-item work into C —
    `Counter(chain.from_iterable(...))` is one C pass — and the Python loop that follows walks only
    the DISTINCT pairs, which on real log columns is a few hundred because values repeat heavily.
    Measured, 20,000 events x 20 fields: **211 ms -> 53 ms**. The pathological case where no pair ever
    repeats (a url or request-id column, every value unique) is 263 ms -> 247 ms — still faster, which
    is what makes this safe to do unconditionally rather than behind a guess about the data.

    Output is identical to the per-event loop, including the ORDER of `samples`: a Counter keeps
    first-insertion order, `chain` yields the rows in order, and the fixed columns are disjoint from
    the parser fields (a field named like one folds into it), so every key sees its values in the
    order it first saw them.

    The walk over the distinct pairs is INLINE and the samples are derived AFTERWARDS. "A few
    hundred" distinct pairs is true of a syslog; a proxy export has ~120,000 of them at the scan cap
    (a url, a port, a byte count and a log id per row, each nearly unique), and on that shape the
    `tally()` call per pair was as long as the C count it followed - 180 ms against 100. Per pair
    the function call, the `samples` list scan and the `len()` check are gone; a field's samples are
    its first five distinct values in first-seen order, which is exactly the first five keys of its
    `value_counts` dict, read once at the end. Measured 189 -> 141 ms on that source, 44 -> 30 on a
    syslog, and `tests/test_fields_and_raw.py` pins it against the per-event loop, key order included.
    """
    counts: dict[str, int] = {}
    value_counts: dict[str, dict[str, int]] = {}
    samples: dict[str, list[str]] = {}

    def tally(name: str, value: str, weight: int) -> None:
        """`weight` events at once. An EMPTY value still counts the field, exactly as before: the
        event carries the column, it just has nothing in it. The fallback path and the fixed columns
        use this; the parser-field pairs are walked inline below with the same rules."""
        counts[name] = counts.get(name, 0) + weight
        if not value:
            return
        vc = value_counts.get(name)
        if vc is None:
            vc = value_counts[name] = {}
        vc[value] = vc.get(value, 0) + weight
        s = samples.get(name)
        if s is None:
            samples[name] = [value]
        elif len(s) < 5 and value not in s:
            s.append(value)

    try:
        pairs = Counter(chain.from_iterable(e.fields.items() for e in rows))
    except TypeError:
        # An unhashable field value — a parser that put a list or a dict in there. `Event.fields` is
        # declared dict[str, str] but Event is not pydantic, so nothing enforces it at runtime; the
        # slow loop still gets the right answer, and dropping the field would be a silent omission.
        pairs = None

    if pairs is not None:
        get_vc = value_counts.get
        get_count = counts.get
        for (key, value), c in pairs.items():
            if key in _FIXED_COLUMNS:
                continue    # a parser field named like a fixed column folds into that column
            if not isinstance(value, str):
                value = str(value)
            counts[key] = get_count(key, 0) + c
            if not value:
                continue
            vc = get_vc(key)
            if vc is None:
                value_counts[key] = {value: c}
            else:
                vc[value] = vc.get(value, 0) + c
        # Samples: the first five distinct values of each field, in the order they were first seen.
        # `value_counts[key]` holds exactly those distinct values in exactly that order.
        for key, vc in value_counts.items():
            samples[key] = list(islice(vc, 5))
    else:
        for e in rows:
            for key, value in e.fields.items():
                if key in _FIXED_COLUMNS:
                    continue
                tally(key, value if isinstance(value, str) else str(value), 1)

    # The fixed columns are attributes, not dict entries, so they get their own C pass each. host and
    # user count only where they are SET (an event with no host does not carry the column); source,
    # file and sev are always present, so an empty one still counts towards the field.
    for name, always in (("host", False), ("user", False), ("source", True), ("file", True), ("sev", True)):
        vc = Counter(map(getattr, rows, repeat(name)))
        blank = vc.pop("", 0)
        for value, c in vc.items():
            tally(name, value, c)
        if always and blank:
            tally(name, "", blank)
    return counts, value_counts, samples


def _top_values(vc: dict[str, int], k: int) -> list[tuple[str, int]]:
    """`sorted(vc.items(), key=(-count, value))[:k]`, without sorting what is about to be thrown away.

    A facet shows a handful of values per field, and the endpoint used to fully sort EVERY field's
    distinct values - with a Python key function - to keep them. On the columns that repeat, that is
    nothing. On a web-proxy export it is a 20,000-item keyed sort for the url, and again for each
    port, each byte count and the log id: measured 133 ms at the scan cap, as much as counting the
    values in the first place, to discard all but six of each.

    The same answer comes from the k-th largest COUNT, which `heapq.nlargest` finds over the bare
    ints in C: everything strictly above it is in (fewer than k items, sorted the old way), and the
    places left over go to the smallest VALUES among those tied at it - `heapq.nsmallest` over bare
    strings, again with no key function. For a column where every value is unique that tie is the
    whole column, and it is still one C pass instead of a keyed sort.
    """
    if k <= 0:
        return []
    if len(vc) <= k:
        return sorted(vc.items(), key=lambda kv: (-kv[1], kv[0]))
    threshold = heapq.nlargest(k, vc.values())[-1]
    above = sorted(((v, c) for v, c in vc.items() if c > threshold), key=lambda kv: (-kv[1], kv[0]))
    tied = heapq.nsmallest(k - len(above), (v for v, c in vc.items() if c == threshold))
    return above + [(v, threshold) for v in tied]


@router.get("/fields")
def list_fields(q: str = "", sources: str = "", sev: str = "", from_: Optional[str] = Query(None, alias="from"),
                to: Optional[str] = None, scope: str = Query("all", pattern="^(all|case)$"),
                limit: int = Query(40, ge=1, le=500),
                # A PLAIN default, not Query(...): a handler declared `= Query(8)` has a Query OBJECT
                # as its Python default, so every direct call that omits it (tests, ai/tools.py) gets
                # that object and dies on the first use — the trap CLAUDE.md records for `from_`. The
                # bound is enforced below instead, where a direct caller is covered too.
                values: int = 8) -> dict:
    """Field facets for the CURRENT result set — the same q/sources/sev/from/to/scope as GET /events.

    For every field name (Event.fields keys plus the fixed columns host/user/source/file/sev): how many
    matching events carry it, a few sample values and the most common values. Sorted by count desc.
    With the search index it is over every match (`app/facets.py`); a field that is not `exact` has values
    at least as common as stated. Without one only the newest _FIELDS_SCAN_CAP are read: `sampled`.

    `values` is how many values per field come back (8 by default). The rail asks for more when the
    analyst opens a field that has more — on a workspace with hundreds of sources, a `source` facet
    capped at 8 offers eight of them to click and hides the rest behind a count, which reads as "these
    are the sources" rather than "these are the commonest eight".
    """
    values = max(1, min(500, int(values or 8)))
    events, ts, version, lo, hi, src_set, sev_set = _search_filters(sources, sev, from_, to, scope)
    idx = search_engine.index_ready(events, ts, version) if scope != "case" else None
    res = search_engine.search(events, ts, version, q, lo, hi, src_set, sev_set, 0, 0 if idx else _FIELDS_SCAN_CAP,
                               desc=True, whole_pool=scope != "case", positions=idx is not None)
    total_events: int = res["total"]
    if idx is not None:
        scanned = int(res["positions"].shape[0])
        got, n_fields = facets.count(events, res["positions"], idx, limit)
        found = [(f.name, f.count, f.values, f.sample(), f.exact) for f in got]
    else:
        scanned = len(res["rows"])
        counts, value_counts, samples = _facets(res["rows"])
        n_fields = len(counts)
        found = [(name, n, value_counts.get(name, {}), samples.get(name, []), scanned == total_events)
                 for name, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:limit]]
    fields = [{
        "name": name,
        "count": n,
        "sample": [v[:200] for v in sample],
        "topValues": [{"value": v[:200], "count": c} for v, c in _top_values(vc, values)],
        "distinct": len(vc),
        "exact": exact,
    } for name, n, vc, sample, exact in found]
    return {
        "fields": fields,
        "total": n_fields,
        "events": total_events,
        "eventsExact": bool(res["totalExact"]),
        "scanned": scanned,
        "sampled": total_events > scanned or not res["totalExact"],
        "engine": res["engine"],
        "tookMs": res["tookMs"],
    }


@router.get("/{eid}/location")
def event_location(eid: str, context: int = Query(3, ge=0, le=20)) -> dict:
    """Where in its original log file this event came from.

    Resolved on demand by matching the event's raw text against the file rather than stamping a line
    number at parse time — that keeps it exact for cases ingested before this existed, and honest about
    formats where "a line" is meaningless (JSON arrays, EVTX, memory dumps), which report line: null.
    """
    e = STORE.event(eid)
    if e is None:
        raise HTTPException(404, "event not found")
    path = STORE.source_paths.get(e.sourceId)
    if path is None or not path.is_file():
        return {"file": e.file, "line": None, "totalLines": None, "exact": False,
                "reason": "the original upload is no longer on disk", "context": []}
    raw = (e.raw or "").strip()
    if not raw:
        return {"file": e.file, "line": None, "totalLines": None, "exact": False,
                "reason": "this event has no raw line to locate", "context": []}

    member = STORE.source_member.get(e.sourceId, "")     # an archive entry, or a log read through a codec
    try:
        total, line, exact, rows = 0, None, False, []
        if not _is_binary_name(path, e.file, member):
            total, line, exact, rows = lineindex.log_for(path, member).locate(raw, STORE.record_number(e), context, 4000)
    except (OSError, KeyError, ValueError, EOFError, zlib.error, zipfile.BadZipFile, tarfile.TarError) as exc:
        why = config.safe_os_error(exc) if isinstance(exc, OSError) else exc
        return {"file": e.file, "line": None, "totalLines": None, "exact": False,
                "reason": f"could not read the file ({why})", "context": []}
    return {
        "file": e.file,
        "line": line,
        "totalLines": total or None,
        "exact": exact,
        "reason": ("this format does not map one event to one line (JSON array, EVTX, binary dump)" if line is None
                   else None if exact else "matched on a prefix — the parser rewrote the line slightly"),
        "context": [{"n": n, "text": t.decode("utf-8", "replace")[:1000], "current": n == line} for n, t in rows],
    }


@router.get("/{eid}", response_model=EventDetail)
def get_event(eid: str) -> EventDetail:
    e = STORE.event(eid)
    if e is None:
        raise HTTPException(404, "event not found")
    # NON-BLOCKING. This used to call `STORE.analysis()`, which BUILDS the whole-pool correlation
    # analysis if it is not current — minutes on a large workspace, on the request thread, for a page
    # that is otherwise a dictionary lookup. Opening any event could pay for it, which is what "event
    # detail loads very slow" was. Same rule as every other derived reader in the app: ask for it if
    # it is there, never build it here, and SAY when it is missing rather than returning an empty list
    # that reads as "nothing correlates with this event".
    analysis = STORE.analysis_ready()
    az = analysis.get("analyzer") if analysis else None
    corr = []
    baseline = e.baseline
    status = None
    i = STORE.event_index.get(eid)
    # the analysis is of the pool as it was a moment ago: a position in one is not a position in the other
    if az is not None and i is not None and i < len(az.events) and az.events[i] is e:
        corr = az.correlations_for(i)
        baseline = baseline or az.baseline_for(i)
    else:
        from .. import correlate

        status = correlate.ANALYSIS_CACHE.status("all", STORE._derived_key("all"))
    entry = STORE.case_set.get(eid)
    return EventDetail(**{**e.model_dump(), "baseline": baseline, "correlations": corr,
                          "analysis": status,
                          "inCase": entry is not None, "labels": list(entry.labels) if entry else []})
