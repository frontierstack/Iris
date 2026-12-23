"""The case set: events the analyst curated as part of the investigation (see docs/API_CONTRACT.md).

Replaces the old /api/pins. Membership drives report evidence AND the `scope=case` analysis on
/api/timeline, /api/graph, /api/report and /api/events.
"""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from ..models import CaseSetEntry, CaseSetResponse
from ..store import STORE, _clean_labels

router = APIRouter(prefix="/case-set", tags=["case-set"])


class CaseSetBody(BaseModel):
    labels: Optional[list[str]] = None
    note: Optional[str] = None


@router.get("", response_model=CaseSetResponse)
def list_case_set() -> CaseSetResponse:
    with STORE.lock:
        entries = list(STORE.case_set.values())
    events = [e for e in (STORE.event(x.eventId) for x in entries) if e is not None]
    return CaseSetResponse(entries=entries, events=STORE.stamp_membership(events), labels=STORE.case_labels())


@router.get("/replay")
def replay() -> dict:
    """What the timeline replay shows at each moment: the exact instant (milliseconds recovered from
    the log when the normalised stamp dropped them) and the observations for that event, including
    first sightings checked against the whole pool. See app/replay.py. Read-only."""
    from .. import replay as replay_mod
    with STORE.lock:
        entries = list(STORE.case_set.values())
    return replay_mod.build(entries)


# ── authored event links: declared BEFORE the /{eid} routes, or POST /links is "add event 'links'" ──
class EventLinkBody(BaseModel):
    sourceEventId: str
    targetEventId: str
    why: str
    verb: Optional[str] = ""
    kind: Optional[str] = "related"


@router.get("/links")
def list_event_links() -> dict:
    """The case's AUTHORED event links (what the analyst or the assistant concluded ties two events)."""
    with STORE.lock:
        return {"links": [dict(l) for l in STORE.event_links]}


@router.post("/links")
def add_event_link(body: EventLinkBody) -> dict:
    """Link two events by hand. Both must be real events; either not yet in the case set is added to
    it (reported as `autoAdded`). The same (source, target) twice returns the existing link."""
    if STORE.pending:
        raise HTTPException(409, "no active case — create one first")
    if not (body.why or "").strip():
        raise HTTPException(400, "say why the two events are related (`why`)")
    try:
        link, info = STORE.add_event_link(body.sourceEventId, body.targetEventId, body.why, body.verb or "",
                                          body.kind or "related")
    except ValueError as ex:
        raise HTTPException(400, str(ex))
    return {"link": link, **info}


@router.delete("/links/{link_id}")
def delete_event_link(link_id: str) -> dict:
    if STORE.delete_event_link(link_id) is None:
        raise HTTPException(404, "no such event link")
    return {"ok": True}


def _need_case() -> None:
    """With no case there is nowhere to save an entry: it answered 200 and was gone once a case opened."""
    if STORE.pending:
        raise HTTPException(409, "no active case — create one first, the timeline is saved on a case")


@router.post("/{eid}", response_model=CaseSetEntry)
def add(eid: str, body: Optional[CaseSetBody] = None) -> CaseSetEntry:
    _need_case()
    b = body or CaseSetBody()
    entry = STORE.add_to_case(eid, b.labels, b.note)
    if entry is None:
        raise HTTPException(404, "event not found in the active case")
    return entry


@router.patch("/{eid}", response_model=CaseSetEntry)
def update(eid: str, body: CaseSetBody) -> CaseSetEntry:
    if eid not in STORE.case_set:
        raise HTTPException(404, "event is not in the case set")
    entry = STORE.add_to_case(eid, body.labels, body.note)  # add_to_case is an upsert
    if entry is not None:
        return entry
    # The entry is on the case but its event is not in the pool (its file is not loaded). It is kept and
    # shown, so its note and labels stay editable.
    with STORE.lock:
        cur = STORE.case_set.get(eid)
        if cur is None:
            raise HTTPException(404, "event is not in the case set")
        entry = cur.model_copy(update={"labels": cur.labels if body.labels is None else _clean_labels(body.labels),
                                       "note": cur.note if body.note is None else body.note})
        STORE.case_set[eid] = entry
        STORE.case_set_rev += 1
    STORE.save_meta()
    return entry


class SourceAddBody(BaseModel):
    labels: Optional[list[str]] = None
    # a guard: whole-file adds can be enormous, and the case set is meant to be curated
    limit: int = Field(5000, ge=1)


@router.post("/source/{sid}")
def add_source(sid: str, body: Optional[SourceAddBody] = None) -> dict:
    """Add every event of one log file to the case set (the + on a Sources row)."""
    _need_case()
    b = body or SourceAddBody()
    with STORE.lock:
        src, events = STORE.sources.get(sid), STORE.events
    if src is None:
        raise HTTPException(404, "source not found")
    ids = [e.id for e in events if e.sourceId == sid]   # a walk of the pool: never under the lock
    labels = b.labels if b.labels is not None else [src.file]
    truncated = len(ids) > b.limit
    # ONE case.json write for the whole file: save_meta() re-serializes the entire case set + sources,
    # so persisting per event made this quadratic (a few thousand events effectively hung).
    added = len(STORE.add_many_to_case(ids[: b.limit], labels, None))
    return {"ok": True, "added": added, "total": len(ids), "truncated": truncated, "file": src.file}


@router.delete("/source/{sid}")
def remove_source(sid: str) -> dict:
    """Take a whole log file back out of the case set."""
    with STORE.lock:
        ids = [eid for eid in STORE.case_set if (e := STORE.event(eid)) is not None and e.sourceId == sid]
    removed = STORE.remove_many_from_case(ids)  # one case.json write, same reason as add_source
    return {"ok": True, "removed": removed}


@router.delete("/{eid}")
def remove(eid: str) -> dict:
    if not STORE.remove_from_case(eid):
        raise HTTPException(404, "event is not in the case set")
    return {"ok": True}
