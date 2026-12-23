"""Source upload / mapping endpoints."""
from __future__ import annotations

import asyncio
import os
import tarfile
import zipfile
import zlib
from collections import Counter
from contextlib import contextmanager
from itertools import chain
from pathlib import Path
from typing import Optional
from urllib.parse import quote

from fastapi import APIRouter, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel

from .. import config, lineindex, uploads
from ..ai.mapping import suggest_mapping
from ..jobs import REGISTRY
from ..models import Source
from ..parsers import archives
from ..parsers.memdump import is_binary
from ..store import STORE
from .library import each_upload, invalidate_library_cache, stage_files

router = APIRouter(prefix="/sources", tags=["sources"])


class Mapping(BaseModel):
    fields: list[str]
    delimiter: Optional[str] = None


@router.post("", response_model=list[Source], openapi_extra=uploads.OPENAPI)
async def upload_sources(request: Request, response: Response, jobIds: str = Query("")) -> list[Source]:
    """Ingest uploads into the ACTIVE case — or, with no case, into the case-less library pool.

    With NO active case (`STORE.pending` — nothing on disk, `/api/cases` is `[]`) the bytes are STAGED IN
    THE LIBRARY: uploading a log must never conjure a case the analyst did not create. That is a supported
    destination, not a fallback — the file is still parsed into the workspace pool and is immediately
    searchable, `X-Iris-Staged-To-Library` carries the number of files staged, and POST
    /api/library/attach moves them into a case whenever the analyst opens one.

    `jobIds` (comma separated, positional against `files`) ties this request to jobs the client already
    registered with POST /api/jobs, so its progress is visible in every other tab. Callers that skip it
    still get jobs — resolve_job creates one per file.
    """
    ids = [j.strip() for j in (jobIds or "").split(",") if j.strip()]
    files = await uploads.receive(request, ids)
    if STORE.pending:
        staged = await stage_files(files, job_ids=ids)
        response.headers["X-Iris-Staged-To-Library"] = str(len(staged))
        with STORE.lock:
            by_id = {s.id: s for s in STORE.sources.values()}
        return [by_id[f.sourceId] for f in staged if f.sourceId in by_id]
    try:
        return await each_upload(files, ids, "case", STORE.case_id, _into_case)
    finally:
        # a case upload writes new bytes under cases/<id>/uploads — a new row in the library listing
        invalidate_library_cache()


def _into_case(f: uploads.Incoming, jid: str) -> list[Source]:
    STORE.when_open()
    staged = f.move_to(STORE.upload_dir)
    REGISTRY.begin_parse(jid, f.size)
    try:
        # Archives expand here; a container Iris refuses to open (encrypted, bombed, unsupported) comes
        # back as an ERROR source carrying the reason. See Store.ingest_upload_path.
        added = STORE.ingest_upload_path(f.name, staged)
    except Exception:
        try:
            staged.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    _report(jid, added)
    return added


def _ingest_reason(exc: BaseException) -> str:
    """One sentence an analyst can act on. An OSError never carries the absolute path (that is the
    data-dir layout and the user name on a native install); anything else is its type and message,
    because `KeyError: 'x'` on its own is a library internal, not a report."""
    if isinstance(exc, OSError):
        return f"could not read or write the file ({config.safe_os_error(exc)})"
    msg = str(exc).strip()
    return f"{type(exc).__name__}: {msg}" if msg else f"{type(exc).__name__} while parsing"


def _report(job_id: str, added: list[Source]) -> None:
    """Resolve the job from what ingest produced.

    A file over store.SYNC_LIMIT comes back still PARSING in a background thread: the job stays `parsing`
    and carries its source ids, and jobs.sync() finishes it when the thread does.
    """
    sids = [s.id for s in added]
    if any(s.state == "PARSING" for s in added):
        REGISTRY.attach_sources(job_id, sids)
        return
    # each failure names ITS file — a job for a zip with three failed members read "X; Y; Z"
    errors = "; ".join(f"{s.file}: {s.error}" for s in added if s.state == "ERROR" and s.error)
    REGISTRY.finish(job_id, parser=added[0].parser if added else "",
                    events=sum(s.events for s in added), confidence=added[0].confidence if added else 0.0,
                    source_ids=sids, error=errors)


@router.get("/{sid}", response_model=Source)
def get_source(sid: str) -> Source:
    src = STORE.sources.get(sid)
    if not src:
        raise HTTPException(404, "source not found")
    return src


@router.delete("/{sid}")
def delete_source(sid: str) -> dict:
    # a library-origin source IS the staged file: removing it takes the bytes and the index entry with it,
    # otherwise the next startup would re-parse a file the analyst deleted
    with STORE.lock:
        staged = STORE.source_library.get(sid) if STORE.source_origin.get(sid) == "library" else None
    if not STORE.delete_source(sid):
        raise HTTPException(404, "source not found")
    from .library import forget_staged, invalidate_library_cache
    if staged:
        forget_staged(staged)
    # a case-origin delete unlinks the file under cases/<id>/uploads and drops its row: the library
    # listing's memo tolerates version drift while enrichment runs, so the change has to be announced
    invalidate_library_cache()
    return {"ok": True}


# ------------------------------------------------------------------- two-phase ingest (app/enrich.py)
# A text log lands as RAW LINES and is searchable at once; the parse and the normalization that cost
# 83-89 % of ingest run afterwards on one background worker. `settings.ingest.autoEnrich` decides whether
# that second phase starts on its own — these two endpoints are how the analyst drives it either way.
#
# The state rule both of them follow: 200 when the request was honoured OR when its outcome already
# holds (so a double-click, a retry or two tabs can never fail), 409 when the state asked for cannot be
# reached from the one the source is in. Nothing here is a re-parse of an already-enriched file — that is
# POST /api/sources/{id}/mapping.

@router.post("/{sid}/enrich", response_model=Source)
def enrich_source_now(sid: str) -> Source:
    """Queue this source for phase 2 NOW, whatever `ingest.autoEnrich` says.

    `raw` (never asked for), `skipped` (the analyst changed their mind) and `error` (a retry — a phase-2
    parse that failed leaves the raw lines in the pool and is worth attempting again after a field
    mapping or a rule change) are all enqueued. `queued` / `enriching` are an idempotent no-op: the
    outcome is already pending, and failing the second click would be a lie about what is happening.
    `enriched` is a **409** — there is nothing left to queue, and answering 200 would let the UI report
    "queued" for a source that will never be parsed again.
    """
    src = STORE.sources.get(sid)
    if not src:
        raise HTTPException(404, "source not found")
    if src.enrich == "enriched":
        raise HTTPException(409, f"{src.file} is already enriched — its events carry timestamps, fields "
                                 f"and detections. Re-parse it with POST /api/sources/{sid}/mapping instead.")
    # marks the source `queued` and hands it to enrich.QUEUE; the worker (started in the lifespan) picks
    # it up. Nothing parses on this request thread.
    STORE.queue_enrichment(sid)
    return STORE.sources[sid]


@router.post("/{sid}/enrich/skip", response_model=Source)
def skip_source_enrichment(sid: str) -> Source:
    """Decline phase 2 for this source: it stays in the pool as raw, searchable lines and nothing more.

    Cancels it from the queue if it was waiting. **Skipping cannot un-ring the bell**: a source that is
    already `enriching` is a **409** — the parse is running on the worker and will replace that source's
    events when it lands, so recording "skipped" would be a claim about the pool that stops being true a
    few seconds later. Wait for it to finish (it becomes `enriched`) — nothing is lost either way, because
    the raw lines were never removed. An already-`enriched` source is a 409 for the same reason: the
    interpreted events are in the pool and declining them now would describe evidence that is there.
    Skipping an already-`skipped` source is an idempotent no-op.
    """
    src = STORE.sources.get(sid)
    if not src:
        raise HTTPException(404, "source not found")
    if src.enrich == "enriching":
        raise HTTPException(409, f"{src.file} is being enriched right now and cannot be cancelled mid-parse. "
                                 "Wait for it to finish — the raw lines stay searchable throughout.")
    if src.enrich == "enriched":
        raise HTTPException(409, f"{src.file} is already enriched — its parsed events are in the pool. "
                                 "There is nothing left to decline.")
    STORE.skip_enrichment(sid)
    return STORE.sources[sid]


@router.post("/{sid}/mapping", response_model=Source)
def map_source(sid: str, body: Mapping) -> Source:
    if sid not in STORE.sources:
        raise HTTPException(404, "source not found")
    if not body.fields:
        raise HTTPException(400, "fields must not be empty")
    try:
        return STORE.remap_source(sid, body.fields, body.delimiter)
    except KeyError:
        if sid in STORE.sources:
            raise
        raise HTTPException(404, "the source was deleted while it was being read")


def _pending_mapping_ids() -> list[str]:
    """Sources still awaiting a field mapping — MAP (unrecognised layout) and REVIEW (low-confidence guess).

    Restricted to parsers that declare `mappable` (see parsers/base.py): a field mapping names anonymous
    COLUMNS, so it is a question only the delimited parser can be asked. A JSONL or plain text source
    that landed in REVIEW/MAP names its own fields and has none to map — and this list is not just a
    display: `POST /mapping/auto` walks it, asks the model for column names for each entry and calls
    `remap_source`, which RE-PARSES the file as delimited. On the analyst's pool that would have taken
    347 correctly-parsed JSONL sources and rewritten them column by column.
    """
    with STORE.lock:
        out: list[str] = []
        for sid in STORE.source_order:
            src = STORE.sources.get(sid)
            if src is None or src.state not in ("MAP", "REVIEW"):
                continue
            parser = STORE.source_parsers.get(sid)
            if parser is not None and not parser.mappable:
                continue  # nothing to map; a mapping would replace the fields it already produces
            out.append(sid)
        return out


@router.get("/mapping/pending")
def pending_mappings() -> dict:
    ids = _pending_mapping_ids()
    with STORE.lock:
        rows = [{"id": s, "file": STORE.sources[s].file, "state": STORE.sources[s].state,
                 "confidence": STORE.sources[s].confidence, "events": STORE.sources[s].events}
                for s in ids if s in STORE.sources]
    return {"total": len(rows), "sources": rows}


@router.post("/mapping/auto")
async def auto_map_all(apply: bool = True, minConfidence: float = 0.5) -> dict:
    """Run the AI field-mapping suggestion over every pending source and (by default) apply it.

    Sequential on purpose: each call hits the LLM, and a case can have dozens of pending sources —
    firing them all at once would hammer the provider and blow past rate limits. Each source is
    independent, so one failure never blocks the rest; per-source outcomes come back in `results`.
    """
    results: list[dict] = []
    applied = failed = skipped = 0
    for sid in _pending_mapping_ids():
        src = STORE.sources.get(sid)
        if src is None:
            continue
        row: dict = {"id": sid, "file": src.file, "state": src.state}
        try:
            suggestion = await _suggest_for(sid)
            fields = [f for f in (suggestion.get("fields") or []) if str(f).strip()]
            row["source"] = suggestion.get("source")
            row["confidence"] = suggestion.get("confidence")
            row["rationale"] = suggestion.get("rationale")
            row["fields"] = fields
            if not fields:
                row["status"] = "skipped"
                row["reason"] = "no field names returned"
                skipped += 1
            elif float(suggestion.get("confidence") or 0) < minConfidence:
                row["status"] = "skipped"
                row["reason"] = f"confidence below {minConfidence:g}"
                skipped += 1
            elif apply:
                # a remap re-parses the whole file — off the event loop, like every other parse
                updated = await asyncio.to_thread(STORE.remap_source, sid, fields, suggestion.get("delimiter"))
                row["status"] = "applied"
                row["newState"] = updated.state
                row["events"] = updated.events
                applied += 1
            else:
                row["status"] = "suggested"
        except Exception as exc:  # one bad source must not abort the batch
            row["status"] = "failed"
            row["error"] = f"{type(exc).__name__}: {exc}"
            failed += 1
        results.append(row)
    return {"total": len(results), "applied": applied, "skipped": skipped, "failed": failed, "results": results}


def _mapping_inputs(sid: str) -> tuple:
    """Everything the suggestion needs that touches the disk or the pool. Runs OFF the event loop.

    Both halves are blocking and one is unbounded: `source_head` reads a file through the Docker
    bind mount, and `_case_field_vocabulary` walks EVERY event in the workspace counting field
    names. `_suggest_for` is `async def`, so before this both ran ON the loop - the rule broken
    is the one CLAUDE.md states outright, and the symptom is every other request in the process
    stalling for the length of a pass over the pool."""
    src = STORE.sources.get(sid)
    if not src:
        raise HTTPException(404, "source not found")
    lines: list[str] = []
    if STORE.source_paths.get(sid) is not None:
        try:
            # source_head, not the raw path: for a member of a staged archive the recorded path is the
            # CONTAINER, and suggesting a field mapping from a zip's own bytes is worse than suggesting
            # nothing. Bounded either way — this only ever needs the first few lines.
            head = STORE.source_head(sid, 256 * 1024)
            lines = [l for l in head.decode("utf-8-sig", errors="replace").splitlines() if l.strip()][:40]
        except (OSError, KeyError, ValueError):
            lines = []
    if not lines and src.sample:
        lines = [l for l in src.sample.splitlines() if l.strip()]
    parser = STORE.source_parsers.get(sid)
    current = list(getattr(parser, "mapping", None) or src.guessedFields or [])
    delimiter = src.delimiter or getattr(parser, "delimiter", None)
    return lines, current, delimiter, src.file, _case_field_vocabulary(exclude=sid)


async def _suggest_for(sid: str) -> dict:
    lines, current, delimiter, file, known = await asyncio.to_thread(_mapping_inputs, sid)
    return await suggest_mapping(lines, current, delimiter, file, known_fields=known)


_VOCABULARY_EVENTS = 20_000     # events read for it, all sources together


def _case_field_vocabulary(exclude: str = "", limit: int = 60) -> list[str]:
    """Field names already present on events from OTHER sources, most common first.

    Correlation links events by shared field values, so a new mapping should reuse the names the case
    already uses rather than inventing a synonym that silently fails to join. Read off a few hundred events
    spread over each source: these are hints for a name, not counts anyone is shown.
    """
    events, _, index = STORE._pool_now()
    sids = [s for s in list(STORE.sources) if s != exclude]
    each = max(20, _VOCABULARY_EVENTS // max(1, len(sids)))
    counts: Counter[str] = Counter()
    for sid in sids:
        rows = index.rows([sid])
        step = max(1, rows.shape[0] // each)
        for names, n in Counter(tuple(events[i].fields) for i in rows[::step].tolist()).items():
            for name in names:
                counts[name] += n * step
    return [name for name, _ in counts.most_common(limit)]


@router.post("/{sid}/mapping/suggest")
async def suggest_source_mapping(sid: str) -> dict:
    """AI-generated field mapping suggestion (not applied). Falls back to the heuristic guess when AI is off."""
    return await _suggest_for(sid)


# ----------------------------------------------------------------------------- raw log viewer
_RAW_LINE_MAX = 2000          # chars kept per line in the viewer (the full line is in the download)
_RAW_LIMIT_MAX = 2000         # lines per page
# Formats that are never line-addressable, even when the first 8 KB happens to be NUL-free.
_BINARY_EXT = {".evtx", ".dmp", ".bin", ".sqlite", ".sqlite3", ".db", ".mem", ".vmem", ".raw", ".img", ".pcap",
               ".pcapng", ".cap", ".zip", ".gz", ".7z", ".rar", ".pdf", ".xlsx", ".xls", ".docx", ".doc", ".png", ".jpg",
               ".jpeg", ".gif", ".bmp", ".tif", ".tiff", ".webp", ".exe", ".dll", ".sys",
               ".tar", ".tgz", ".bz2", ".xz", ".zst", ".db3", ".sqlitedb", ".msg"}
_BINARY_HINT = ("This file is not line-addressable (binary or structured container). Iris parsed it into events — "
                "search those, or download the original bytes.")


def _source_path(sid: str) -> tuple[Source, Path]:
    src = STORE.sources.get(sid)
    if not src:
        raise HTTPException(404, "source not found")
    path = STORE.source_paths.get(sid)
    if path is None or not path.is_file():
        raise HTTPException(404, "the original upload is no longer on disk")
    return src, path


def _member_of(sid: str) -> str:
    """The provenance path inside the container, or '' when this source IS its file.

    A member of a library-staged archive shares the container's path, so every reader that opens
    `source_paths[sid]` gets the ARCHIVE. In the pool that was outright corruption — phase 2 replaced a
    parsed syslog member with lines of decoded zip binary — and here it is "show me the raw log"
    answering with the zip's own bytes and calling the source binary.
    """
    return STORE.source_member.get(sid, "")


def _is_binary_name(path: Path, file: str, member: str) -> bool:
    names = [file.split("!")[-1]] if member else [file, path.name]
    return any(Path(n).suffix.lower() in _BINARY_EXT for n in names)


@router.get("/{sid}/raw")
def source_raw(sid: str, offset: int = Query(0, ge=0), limit: int = Query(500, ge=1, le=_RAW_LIMIT_MAX),
               q: str = "") -> dict:
    """A page of the original upload, line-numbered, for the raw log viewer.

    `q` narrows to lines containing the substring (case-insensitive) and then offset/limit page over the
    MATCHES (`matches` is their count; `totalLines` is always the whole file). Lines are cut at
    _RAW_LINE_MAX chars — `truncatedLine` says whether any line on this page was. Binary / structured
    files (EVTX, dumps, sqlite, anything with NUL bytes up front) return binary:true with a hint.
    """
    src, path = _source_path(sid)
    member = _member_of(sid)
    page = {"file": src.file, "size": src.size, "totalLines": 0, "matches": 0, "offset": offset,
            "limit": limit, "q": q, "lines": [], "truncatedLine": False, "binary": False, "hint": None}
    with _reading(src):
        log = lineindex.log_for(path, member)
        parser = STORE.source_parsers.get(sid)      # a text log called .dat or .raw has lines to show
        named = (parser is None or parser.binary) and _is_binary_name(path, src.file, member)
        if named or (b"\x00" in log.head() and is_binary(log.head())):
            return {**page, "binary": True, "hint": _BINARY_HINT}
        # four bytes a character at most, and a little over so that a cut line is known to be longer
        total, matches, got = log.page(offset, limit, 4 * _RAW_LINE_MAX + 4, q)
    texts = [(n, raw.decode("utf-8", "replace")) for n, raw in got]
    return {**page, "totalLines": total, "matches": matches,
            "lines": [{"n": n, "text": text[:_RAW_LINE_MAX]} for n, text in texts],
            "truncatedLine": any(len(text) > _RAW_LINE_MAX for _, text in texts)}


@contextmanager
def _reading(src: Source):
    """A file that will not read is an answer that names it, not a stack trace."""
    try:
        yield
    except OSError as exc:
        raise HTTPException(500, f"could not read {src.file} ({config.safe_os_error(exc)})") from exc
    except (KeyError, ValueError, EOFError, zlib.error, zipfile.BadZipFile, tarfile.TarError) as exc:
        raise HTTPException(404, f"{src.file} could not be read back out of its archive "
                                 f"({type(exc).__name__})") from exc


@router.get("/{sid}/download")
def source_download(sid: str):
    """The original uploaded bytes as an attachment (Content-Disposition carries the original file name).

    For a member of a staged archive that is the MEMBER, not the archive: the header names `auth.log`,
    and handing over the 3 GB zip under that name would be a different file than the one asked for.
    """
    src, path = _source_path(sid)
    member = _member_of(sid)
    name = os.path.basename(src.file.split("!")[-1]) or "upload.bin"
    member = archives.split_transcode(member)[0]                # the original bytes, not the UTF-8 read from them
    if "!" not in member:
        return FileResponse(str(path), media_type="application/octet-stream", filename=name)
    with _reading(src):
        chunks = lineindex.source_for(path, member).chunks(0)
        first = next(chunks, b"")       # a member that will not open is an error, not an empty file
    quoted = quote(name)
    how = f'filename="{name}"' if quoted == name else f"filename*=utf-8''{quoted}"
    return StreamingResponse(chain((first,), chunks), media_type="application/octet-stream",
                             headers={"Content-Disposition": f"attachment; {how}"})
