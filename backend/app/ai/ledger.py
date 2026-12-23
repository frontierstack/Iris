"""THE INVESTIGATION LEDGER — what has been done, and what is still open.

Two analyst reports, months apart, are the same bug seen from two sides:

    "often lower context models will perform already completed tasks [after compaction]"
    "I want the AI assistant to make better connections to things that are connected"

Both are about MEMORY OF THE INVESTIGATION rather than about the model. Everything Iris knew about a
run lived in the transcript — the tool calls, their results, the entities they turned up — and the
transcript is the one thing that gets folded away when the window fills. `ai/compaction.py` does a
careful job of carrying facts forward, but it is reconstructing them from the messages it is about to
delete, under a character cap, oldest-first. So on a small window the record of the first twenty calls
goes over the side, the model asks for them again, gets the same answers, and the run spends its
remaining budget re-deriving what it already knew.

The fix is not a better summary. It is to keep the record OUTSIDE the thing that gets summarised.

    A `Ledger` belongs to the RUN, not to the messages. Compaction cannot reach it, a provider
    refusing the transcript cannot lose it, and an in-run restart rebuilds the messages around it.
    Every fold and every restart re-renders it from the live object, so the model is handed a
    COMPLETE list of what it has already asked and a COMPLETE list of what is still open, at the
    exact moment it would otherwise have forgotten both.

It holds two things, and the second is the new one:

  WORK DONE — one line per DISTINCT call: the tool, the arguments that identify it, and what came
  back, as numbers. Keyed by `loopguard.call_key` so the ledger and the loop guard can never
  disagree about what "the same call" means. A repeat increments a counter instead of adding a line.

  OPEN LEADS — the things the evidence has turned up and nobody has followed yet. This is the half
  that did not exist anywhere. An investigation is a graph walk: a search returns an address, the
  address names an account, the account touches a host. Each of those is a LEAD, and today the only
  place a lead existed was inside a tool result the model had to notice and remember. Leads are
  harvested from the results AUTOMATICALLY (`observe`) and closed automatically when a later call
  actually goes and looks at them, so the model owes no bookkeeping turn for any of it — and the
  ledger can then answer, at any moment, the question the system prompt says decides whether an
  investigation is finished: *is there a lead left that nobody has followed?*

Design rules, each of which is load-bearing:

  • DETERMINISTIC. Nothing here asks a model anything. The same run produces the same ledger, for
    the same reason compaction and continuation are deterministic: a summarisation round-trip can
    fail, costs budget, and can drop or invent a cited id.
  • BOUNDED, and bounded by IMPORTANCE rather than by recency. `build_brief` drops its oldest lines
    first, which is exactly wrong for "do not repeat these calls" — the oldest calls are the ones
    the model has most thoroughly forgotten. A ledger that must shed lines sheds the WEAKEST
    (repeated, barren, low-signal) and says how many it dropped.
  • A LEAD IS NEVER AN INSTRUCTION TO WRITE ANYTHING. It is a question that has not been asked.
    Closing one requires a call that actually looked, not a sentence.
  • It can be rebuilt from a persisted run record (`from_records`), so a follow-up turn inherits the
    parent's ledger and does not re-walk ground the conversation already covered.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional


from . import eventids
from .loopguard import call_key

# ---------------------------------------------------------------- bounds
MAX_CALLS = 400            # distinct calls remembered; past this the weakest are shed
MAX_LEADS = 240            # leads remembered, open and closed together
RENDER_CALLS = 60          # call lines in a rendered block, before shedding
RENDER_LEADS = 14          # open leads shown; the rest are counted
ARG_CHARS = 110            # one call's arguments, in the rendered line
GIST_CHARS = 150           # one call's result, in the rendered line
WHY_CHARS = 130
# CHECKPOINTS (see `Checkpoint`) and the persisted STATE (`to_state`). The state is written into the
# run's history record after every step, so it is bounded hard: history.json is retention-capped at
# 8 MB for fifty conversations, and an unbounded ledger per run would crowd out the transcripts.
MAX_CHECKPOINTS = 24       # kept; the oldest are folded into one "earlier checkpoints" line
RENDER_CHECKPOINTS = 5     # shown in full in a rendered block
CHECKPOINT_ITEM_CHARS = 220
STATE_CALLS = 100          # calls persisted, strongest first
STATE_KEY_CHARS = 600      # a longer call identity is kept as a label only (it can never short-circuit)
STATE_LEADS = 60
STATE_FINDINGS = 40

# Arguments that identify WHAT was asked rather than how much of it was wanted. A call that differs
# only by `limit` asked the same question, and printing `limit=50` in a one-line record spends a
# fifth of the line on the least informative thing in it.
_NOISE_ARGS = frozenset({"limit", "offset", "page", "cursor", "include", "scope", "maxRows", "top"})

# How much a lead of each kind is worth before its own evidence is weighed in. An entity is the unit
# an investigation actually pivots on; a source that has never been read is a whole seam of evidence;
# a detection that fired is somebody else's judgement that something matters.
_KIND_WEIGHT = {
    "entity": 1.0, "peer": 1.05, "source": 0.9, "detection": 0.95,
    "host": 0.85, "user": 0.95, "file": 0.6, "question": 0.8,
}

#: A value that is never worth following on its own — it is a container, not a lead.
_NOISE_VALUES = frozenset({"", "-", "n/a", "none", "null", "unknown", "0.0.0.0", "127.0.0.1", "::1",
                           "localhost", "info", "low", "medium", "high", "critical",
                           "success", "failure", "denied", "true", "false"})

_WS = re.compile(r"\s+")


def _clip(v: Any, limit: int) -> str:
    s = "" if v is None else str(v)
    s = _WS.sub(" ", s).strip()
    return s if len(s) <= limit else s[: limit - 1] + "…"


@dataclass
class Call:
    """One distinct question this run has asked, and the answer it got."""
    name: str
    args: str            # the identifying arguments, already rendered and clipped
    gist: str = ""       # what came back, as numbers
    n: int = 1           # times asked (a repeat bumps this, it never adds a line)
    step: int = 0
    ok: bool = True
    productive: bool = True
    # The world this answer was true of (`readcache.state_token()`), so a LATER turn can be told
    # "you already have this" only while it is still true. '' = unknown, and unknown never
    # short-circuits anything.
    state: str = ""
    # '' = asked in THIS run; otherwise where it was asked ("an earlier turn"), from a checkpoint.
    prior: str = ""

    def line(self) -> str:
        head = f"{self.name}({self.args})"
        tail = self.gist or ("refused" if not self.ok else "nothing")
        rep = f"  [asked {self.n}x]" if self.n > 1 else ""
        where = f"  [{self.prior}]" if self.prior else ""
        return f"{head} -> {tail}{rep}{where}"

    def weight(self) -> float:
        """How much this line is worth keeping when the block has to be shortened.

        A REFUSED or BARREN call is worth MORE than it looks: "I already asked that and it returned
        nothing" is precisely the line that stops it being asked a third time. What is worth least
        is a call that has already been repeated, because its answer is evidently memorable.
        """
        w = 1.0
        if not self.ok:
            w += 0.5
        if not self.productive:
            w += 0.4
        w -= 0.15 * (self.n - 1)
        return w


@dataclass
class Lead:
    """Something the evidence turned up that nobody has looked at yet."""
    key: str
    kind: str
    value: str
    why: str = ""
    weight: float = 1.0
    step: int = 0
    state: str = "open"        # open | followed | dismissed
    closed_by: str = ""        # the call that covered it

    def line(self) -> str:
        why = f" — {_clip(self.why, WHY_CHARS)}" if self.why else ""
        return f"{self.kind} {self.value}{why}"


def _norm(value: Any) -> str:
    return _WS.sub(" ", str(value or "")).strip()


_ESCAPED = re.compile(r"\\(.)")


def _strings_in(args: Any, out: Optional[list[str]] = None) -> list[str]:
    """Every string in an argument tree, lower-cased - and again with backslash escapes removed, because
    a path or a DOMAIN\\user reaches a query escaped (`C\\:\\\\Temp`) and a note plain."""
    if out is None:
        out = []
    if isinstance(args, dict):
        for v in args.values():
            _strings_in(v, out)
    elif isinstance(args, (list, tuple)):
        for v in args:
            _strings_in(v, out)
    elif isinstance(args, str) and args:
        low = args.lower()
        out.append(low)
        if "\\" in low:
            out.append(_ESCAPED.sub(r"\1", low))
    return out


def _mentions(value: str, texts: Iterable[str]) -> bool:
    """Do these (lower-cased) texts name `value` ITSELF - `10.0.0.1`, not the start of `10.0.0.100`?"""
    v = value.lower()
    hits = [t for t in texts if v in t]
    if not v or not hits:
        return False
    whole = re.compile(r"(?<![\w.-])" + re.escape(v) + r"(?![\w-]|\.\w)")
    return any(whole.search(t) for t in hits)


def _lead_key(kind: str, value: str) -> str:
    return f"{kind}:{value.lower()}"


def _ident_args(args: dict[str, Any]) -> str:
    """The arguments that say WHAT was asked, rendered for a one-line record."""
    keep = {k: v for k, v in (args or {}).items() if k not in _NOISE_ARGS and v not in (None, "", [], {})}
    if not keep:
        return ""
    parts = []
    for k in sorted(keep):
        v = keep[k]
        if isinstance(v, (list, tuple)):
            v = f"[{len(v)} item(s)]" if len(v) > 3 else ", ".join(_clip(x, 40) for x in v)
        elif isinstance(v, dict):
            v = f"{{{len(v)} key(s)}}"
        parts.append(f"{k}={_clip(v, 60)}")
    return _clip(", ".join(parts), ARG_CHARS)


def result_gist(result: Any) -> str:
    """A tool result reduced to the numbers that matter.

    Deliberately the same JOB as `compaction._result_gist` and deliberately not the same function:
    that one starts from a JSON STRING (it reads a transcript message) and this one from the live
    object, and making either parse the other's input would put a serialise/deserialise round trip
    on the hot path of every tool call for no gain.
    """
    if isinstance(result, str):
        return _clip(result, GIST_CHARS)
    if not isinstance(result, dict):
        return _clip(result, GIST_CHARS)
    if result.get("error"):
        return "refused: " + _clip(result["error"], GIST_CHARS - 9)
    keep: dict[str, Any] = {}
    for k in ("total", "count", "hits", "returned", "distinctGroups", "distinctValues", "relatedEvents",
              "seeds", "nodes", "edges", "sharePercent", "caseId", "noteId", "iocId", "ruleId", "added"):
        v = result.get(k)
        if isinstance(v, (int, float, str)) and not isinstance(v, bool):
            keep[k] = v
    for k, v in result.items():
        if isinstance(v, list) and k not in keep:
            keep[k] = f"{len(v)} item(s)"
    if not keep:
        # A shape with no counts and no lists in it: say WHICH keys came back rather than dumping the
        # body. The body is what the model already has in the transcript; the ledger line exists to
        # be readable after the transcript is gone, and 150 characters of JSON is neither.
        names = ", ".join(sorted(result)[:8])
        return _clip(f"returned {names}" if names else "empty result", GIST_CHARS)
    return _clip(", ".join(f"{k}={v}" for k, v in keep.items()), GIST_CHARS)


# ---------------------------------------------------------------- lead harvesting
#
# Each entry is (result key, lead kind, why-template). The shapes are the ones the read tools
# actually return — `find_related_events` co-occurrence, an `aggregate_events` breakdown, the graph
# findings, the detection roll-up — so a tool that answers one of those questions feeds the ledger
# without knowing the ledger exists.
_VALUE_LISTS: tuple[tuple[str, str, str], ...] = (
    ("coOccurringEntities", "entity", "co-occurs with what you pivoted from"),
    ("connections", "entity", "connected by the thread trace"),
    ("byHost", "host", "carries the activity"),
    ("byUser", "user", "carries the activity"),
    ("byDetection", "detection", "fired on these events"),
    ("relatedEntities", "entity", "shares events with the subject"),
    ("topEntities", "entity", "prominent in this source"),
)
_TOP_PER_LIST = 6

# ---------------------------------------------------------------- findings not yet on the case
#
# The analyst's report (2026-09-27): "the model will often not post the second it has something and
# will wait a long time before posting". Measured on their own run: the objective's domain came back
# with 28 events at step 1 and its first note landed at step 5, eight minutes later — and ONLY after
# the record nudge fired. Every write burst in that run followed a nudge, and the nudge counted
# CALLS ("8 tool calls returned evidence"), not findings, so it fired late and named nothing.
#
# A FINDING here is a read that came back WITH HITS about a nameable thing — an entity that was
# profiled, a detection with events, a query that matched — and nothing written to the case since
# has named that thing or cited its ids. It is closed the same way a lead is: by a WRITE whose
# arguments carry the value or one of the ids, never by a sentence. This is the list the record
# nudge names, so the model can write the items in one reply instead of being told "you have
# written nothing" and answering with more reading.
MAX_FINDINGS = 120
RENDER_FINDINGS = 5        # lines in a rendered block (the brief); the nudge shows RECORD_SHOW of its own
FINDING_IDS = 3            # sample ids shown per finding line — enough to cite, not a page

# How strongly a result of each tool ASSERTS something. A profile or a detection with events is a
# claim about a THING — an address, an account, a rule that fired — which is what an indicator or a
# finding note is written about. A search, a count or a breakdown over a query is a number about a
# QUERY: it may carry the decisive lines, but "query X matched 40 rows" is not itself a thing to
# record, and a list of matched queries is what turned a brief 839 characters longer and tipped a
# small window's restart into a refusal. So only the STRONG ones (FINDING_WEIGHT_FLOOR) are ever
# named by the nudge or the brief; the query-shaped ones are tracked, and the call-count fallback in
# the investigator still covers a run that reads lines for six turns and writes nothing.
_FINDING_TOOL_WEIGHT = {
    "entity_profile": 1.0, "profile_entities": 1.0,
    "list_detections": 1.1, "list_anomalies": 1.1,
    "search_events": 0.7, "sample_events": 0.65,
    "batch_query": 0.6, "aggregate_events": 0.6, "count_events": 0.5, "events_over_time": 0.5,
}
FINDING_WEIGHT_FLOOR = 0.75

# Writes to the case, for a ledger built without the registry (tests, `from_records`). The live
# investigator passes the registry's own list; this is the fallback and it errs on the side of
# treating a call as a write, because a write mistaken for a read would harvest a "finding" out of
# its own arguments.
_WRITE_HINT = frozenset({
    "add_note", "update_note", "add_ioc", "update_ioc", "add_events_to_case", "annotate_case_event",
    "annotate_case_events", "add_graph_link", "build_case_graph", "create_case", "update_case",
    "create_chart", "create_detection_rule", "update_detection_rule", "add_exclusion",
})


@dataclass
class Finding:
    """A read that came back with hits, and whether anything on the case names it yet."""
    key: str
    kind: str            # entity | detection | query
    value: str
    hits: int
    ids: list[str] = field(default_factory=list)
    tool: str = ""
    step: int = 0
    weight: float = 1.0
    state: str = "open"      # open | recorded
    nudged: bool = False     # named in a record nudge already

    def line(self) -> str:
        n = f"{self.hits:,} event(s)" if self.hits else "hits"
        cite = (" e.g. " + ", ".join(f"`{i}`" for i in self.ids[:FINDING_IDS])) if self.ids else ""
        return f"{self.kind} {self.value} — {n} via {self.tool}{cite}"


@dataclass
class Checkpoint:
    """A milestone the MODEL declared: what is finished, what comes next, what it has concluded.

    The ledger already knows every CALL; what it cannot know is which LINES OF ENQUIRY the model
    regards as closed — "the brute force from 103.156.38.160 is fully characterised" is a judgement
    about twenty calls, and it is exactly the judgement a small-window model loses at a fold and then
    re-derives by making the twenty calls again. A checkpoint is that judgement written down where
    no fold can reach it. It is curation of the RUN, never of the case: it writes nothing on the case.
    """
    n: int
    step: int
    done: list[str] = field(default_factory=list)
    next: list[str] = field(default_factory=list)
    established: str = ""
    prior: str = ""          # '' = this run; else where it came from ("an earlier turn")

    def lines(self) -> list[str]:
        where = f" ({self.prior})" if self.prior else f" (step {self.step})"
        out = [f"#{self.n}{where}:"]
        out += [f"  DONE  {d}" for d in self.done]
        if self.established:
            out.append(f"  KNOWN {self.established}")
        out += [f"  NEXT  {x}" for x in self.next]
        return out


def _items(v: Any, cap: int = 12, chars: int = CHECKPOINT_ITEM_CHARS) -> list[str]:
    """A list argument as clipped strings. A model often sends one string with line breaks or
    bullets where the schema says array; that is the same answer and is accepted as one."""
    if isinstance(v, str):
        v = [ln.strip(" \t-*•") for ln in re.split(r"\n|;\s+(?=[A-Z])", v)]
    if not isinstance(v, (list, tuple)):
        return []
    out = []
    for x in v:
        s = _clip(x, chars)
        if s and s not in out:
            out.append(s)
        if len(out) >= cap:
            break
    return out


def _ids_of(rows: Any, cap: int = 12) -> list[str]:
    """Event ids from a list of row dicts (or of bare id strings)."""
    out: list[str] = []
    if not isinstance(rows, list):
        return out
    for r in rows:
        v = r.get("id") if isinstance(r, dict) else r
        if isinstance(v, str) and v and v not in out:
            out.append(v)
            if len(out) >= cap:
                break
    return out


def _hits(result: dict[str, Any], *keys: str) -> int:
    for k in keys:
        v = result.get(k)
        if isinstance(v, int) and not isinstance(v, bool) and v > 0:
            return v
    return 0


class Ledger:
    """The record of one investigation. Owned by the run; never part of the transcript."""

    def __init__(self, writers: Optional[Iterable[str]] = None) -> None:
        self.calls: dict[str, Call] = {}
        self.leads: dict[str, Lead] = {}
        self.findings: dict[str, Finding] = {}
        self.writes: list[str] = []
        self.checkpoints: list[Checkpoint] = []
        self.checkpoint_seq = 0
        self.shed_checkpoints = 0
        self.shed_calls = 0
        self.shed_leads = 0
        self.shed_findings = 0
        # What every call has asked and every write has said, as texts (a dict is an ordered set)
        self._asked: dict[str, None] = {}
        self._written: dict[str, None] = {}
        self._cited: set[str] = set()         # every id a write has cited
        self.writers: frozenset[str] = frozenset(writers) if writers is not None else _WRITE_HINT

    # ------------------------------------------------------------ observing
    def observe(self, name: str, args: dict[str, Any], ok: bool, result: Any, *,
                step: int = 0, productive: bool = True, state: str = "") -> None:
        """Record one finished tool call: the question, the answer, and the leads it turned up."""
        args = args if isinstance(args, dict) else {}
        key = call_key(name, args)
        existing = self.calls.get(key)
        if existing is not None:
            existing.n += 1
            if existing.prior and not (isinstance(result, dict) and result.get("alreadyDone")):
                # really re-run in THIS run: the answer it got is the current one
                existing.prior, existing.gist, existing.state = "", result_gist(result), state
                existing.ok = bool(ok)
        else:
            self.calls[key] = Call(name=name, args=_ident_args(args), gist=result_gist(result),
                                   step=step, ok=bool(ok), productive=bool(productive), state=state)
            self._shed_calls()
        # Anything this call NAMED is a thing somebody has now looked at — a lead about it is closed
        # whether it was the call's subject or one of its filters.
        self._close_from_args(name, args)
        if name in self.writers:
            # A write that LANDED puts what it names on the case. A refused one wrote nothing, and
            # counting it would mark a finding recorded on the strength of a call that did not run.
            if ok:
                self._record_from_args(args)
            return
        if ok:
            self._harvest(name, args, result, step)
            self._harvest_findings(name, args, result, step)

    def note_write(self, action: dict[str, Any]) -> None:
        line = f"{action.get('tool')}: {_clip(action.get('summary'), 160)}"
        if line not in self.writes:
            self.writes.append(line)
        # The summary names what was written ("recorded indicator domain:evil.fun"), so a finding
        # about that value is on the case — this is the only signal `from_records` has.
        summary = _strings_in(action.get("summary"))
        self._written.update(dict.fromkeys(summary))
        for f in self.findings.values():
            if f.state == "open" and _mentions(f.value, summary):
                f.state = "recorded"

    # ------------------------------------------------------------ findings
    def add_finding(self, kind: str, value: Any, hits: int, ids: list[str], tool: str,
                    step: int = 0) -> None:
        v = _norm(value)
        if not v or v.lower() in _NOISE_VALUES or len(v) > 200 or hits <= 0:
            return
        key = _lead_key(kind, v)
        weight = _FINDING_TOOL_WEIGHT.get(tool, 0.5) * _count_weight(hits)
        if key in self.findings:
            f = self.findings[key]
            f.hits = max(f.hits, hits)
            f.weight = max(f.weight, weight)
            for i in ids:
                if i not in f.ids and len(f.ids) < 12:
                    f.ids.append(i)
            return
        recorded = _mentions(v, self._written) or any(i in self._cited for i in ids)
        self.findings[key] = Finding(key=key, kind=kind, value=v, hits=hits, ids=list(ids),
                                     tool=tool, step=step, weight=weight,
                                     state="recorded" if recorded else "open")
        self._shed_findings()

    def unrecorded(self, floor: float = 0.0) -> list[Finding]:
        """What came back with hits and is not on the case, strongest first."""
        out = [f for f in self.findings.values() if f.state == "open" and f.weight >= floor]
        out.sort(key=lambda f: (-f.weight, f.step, f.value))
        return out

    def dismiss(self, kind: str, value: str, why: str = "") -> None:
        lead = self.leads.get(_lead_key(kind, _norm(value)))
        if lead is not None and lead.state == "open":
            lead.state = "dismissed"
            lead.closed_by = why

    # ------------------------------------------------------------ leads
    def add_lead(self, kind: str, value: Any, why: str = "", weight: float = 1.0, step: int = 0) -> None:
        v = _norm(value)
        if not v or v.lower() in _NOISE_VALUES or len(v) > 160:
            return
        key = _lead_key(kind, v)
        if key in self.leads:
            # Seen again by another call: it is more central than the first sighting suggested.
            self.leads[key].weight = max(self.leads[key].weight, weight)
            return
        state = "followed" if _mentions(v, self._asked) else "open"
        self.leads[key] = Lead(key=key, kind=kind, value=v, why=why,
                               weight=weight * _KIND_WEIGHT.get(kind, 1.0), step=step, state=state,
                               closed_by="already looked at when it was first seen" if state == "followed" else "")
        self._shed_leads()

    def open_leads(self) -> list[Lead]:
        out = [l for l in self.leads.values() if l.state == "open"]
        out.sort(key=lambda l: (-l.weight, l.step, l.value))
        return out

    def counts(self) -> dict[str, int]:
        states = {"open": 0, "followed": 0, "dismissed": 0}
        for l in self.leads.values():
            states[l.state] = states.get(l.state, 0) + 1
        return {"calls": len(self.calls), "writes": len(self.writes),
                "checkpoints": len(self.checkpoints) + self.shed_checkpoints,
                "unrecorded": sum(1 for f in self.findings.values() if f.state == "open"), **states}

    # ------------------------------------------------------------ checkpoints
    def checkpoint(self, done: Any = None, next_: Any = None, established: Any = "",
                   step: int = 0) -> dict[str, Any]:
        """Record a milestone the model declared. Returns what it changed, for the tool's answer.

        A `done` item that NAMES an open lead closes it — "rule out 10.0.0.9" is a line of enquiry the
        model has decided is finished, and leaving the lead open would hand it straight back after
        the next fold as unfinished work. Named = the lead's value appears in the item's text.
        """
        d, x = _items(done), _items(next_)
        est = _clip(established, 600)
        if not d and not x and not est:
            return {"saved": False}
        self.checkpoint_seq += 1
        self.checkpoints.append(Checkpoint(n=self.checkpoint_seq, step=step, done=d, next=x,
                                           established=est))
        if len(self.checkpoints) > MAX_CHECKPOINTS:
            drop = len(self.checkpoints) - MAX_CHECKPOINTS
            self.checkpoints = self.checkpoints[drop:]
            self.shed_checkpoints += drop
        text = _strings_in(d)
        closed = 0
        for lead in self.leads.values():
            if lead.state == "open" and _mentions(lead.value, text):
                lead.state, lead.closed_by = "followed", f"checkpoint #{self.checkpoint_seq}"
                closed += 1
        return {"saved": True, "checkpoint": self.checkpoint_seq, "closedLeads": closed}

    def done_items(self) -> list[str]:
        """Every DONE item across every checkpoint kept, oldest first, deduped."""
        out: list[str] = []
        for c in self.checkpoints:
            for d in c.done:
                if d not in out:
                    out.append(d)
        return out

    def render_checkpoints(self, limit: int = RENDER_CHECKPOINTS, max_chars: int = 0) -> str:
        """The checkpoints section, or '' when the model has declared none.

        The DONE items of EVERY checkpoint are listed (they are short and they are the point — a
        finished line of enquiry must never fall out of the record), while only the LATEST
        checkpoint's NEXT list is shown: an older plan has been acted on or superseded.

        Over `max_chars` the plan stays, then the newest DONE items, then the newest conclusions; what
        was left out is counted.
        """
        if not self.checkpoints:
            return ""
        done = self.done_items()
        latest = self.checkpoints[-1]
        lines = [f"- {d}" for d in done[-40:]]
        if len(done) > 40:
            lines.insert(0, f"- ({len(done) - 40} earlier finished item(s) not listed — also done)")
        if self.shed_checkpoints:
            lines.insert(0, f"- ({self.shed_checkpoints} older checkpoint(s) summarised away; their work is done)")
        lines = lines or ["- (no item marked done yet)"]
        known = [f"- {c.established}" for c in self.checkpoints[-limit:] if c.established]
        h_plan = f"\nYOUR PLAN AT CHECKPOINT #{latest.n} — resume HERE:\n"
        plan = [f"{i + 1}. {x}" for i, x in enumerate(latest.next)]
        out = H_CHECKPOINTS + "\n".join(lines) + (H_KNOWN + "\n".join(known) if known else "")
        tail = h_plan + "\n".join(plan) if plan else ""
        if not max_chars or len(out) + len(tail) <= max_chars:
            return out + tail
        if plan:
            tail = _squeeze(h_plan, plan, max_chars // 2)
        room = max_chars - len(tail)
        out = _squeeze(H_CHECKPOINTS, lines, room * 2 // 3 if known else room, newest=True)
        if known and room - len(out) > 80:
            out += _squeeze(H_KNOWN, known, room - len(out), newest=True)
        return out + tail

    # ------------------------------------------------------------ prior answers
    def prior_call(self, name: str, args: dict[str, Any], state: str) -> Optional[Call]:
        """This exact call, when an EARLIER TURN made it against the same world, else None.

        `state` must match exactly and be non-empty: an answer recorded against a pool that has since
        had a source ingested or deleted, a rule edited or the process restarted may no longer be
        true, and telling the model "you already have this" would then be a claim about evidence
        that is false. In that case the call simply runs.
        """
        c = self.calls.get(call_key(name, args if isinstance(args, dict) else {}))
        if c is None or not c.prior or not state or c.state != state or not c.ok:
            return None
        return c

    # ------------------------------------------------------------ persistence
    def to_state(self) -> dict[str, Any]:
        """A bounded, JSON-able snapshot — the CHECKPOINT that survives the run.

        Written into the run's history record after every step (investigator `persist_checkpoint`),
        so a follow-up turn, a Continue after an error, or a run interrupted by a restart inherits
        the leads and the findings too — the transcript record alone carries only call SUMMARIES.
        Calls are kept strongest-first by the same `weight` the renderer sheds by.
        """
        calls = sorted(self.calls.items(), key=lambda kv: (-kv[1].weight(), kv[1].step))[:STATE_CALLS]
        leads = sorted(self.leads.values(), key=lambda l: (l.state != "open", -l.weight))[:STATE_LEADS]
        finds = sorted(self.findings.values(), key=lambda f: (f.state != "open", -f.weight))[:STATE_FINDINGS]
        return {
            "v": 1,
            "calls": [{"k": k if len(k) <= STATE_KEY_CHARS else "~" + k[:120], "name": c.name, "args": c.args, "gist": c.gist, "n": c.n, "step": c.step,
                       "ok": c.ok, "productive": c.productive, "state": c.state, "prior": c.prior}
                      for k, c in calls],
            "leads": [{"kind": l.kind, "value": l.value, "why": l.why, "weight": round(l.weight, 3),
                       "step": l.step, "state": l.state, "closedBy": l.closed_by} for l in leads],
            "findings": [{"kind": f.kind, "value": f.value, "hits": f.hits, "ids": f.ids[:FINDING_IDS],
                          "tool": f.tool, "step": f.step, "weight": round(f.weight, 3), "state": f.state}
                         for f in finds],
            "checkpoints": [{"n": c.n, "step": c.step, "done": c.done, "next": c.next,
                             "established": c.established, "prior": c.prior} for c in self.checkpoints],
            "shed": {"calls": self.shed_calls + max(0, len(self.calls) - STATE_CALLS),
                     "checkpoints": self.shed_checkpoints},
        }

    def merge_state(self, state: Any, prior: str = "an earlier turn", *, later: bool = False) -> None:
        """Fold a persisted snapshot in, every item marked as coming from `prior`.

        Never overwrites what this ledger already holds: a live observation is newer than any
        snapshot. `later` is the exception (`from_records`, oldest turn first): each turn starts from
        the ledger of the ones before it, so its snapshot is the newer word on the same call, lead or
        finding, and its checkpoints repeat theirs. Malformed input is skipped item by item — the
        ledger is bookkeeping and may never be the thing that fails a run (see `_rows`).
        """
        if not isinstance(state, dict):
            return
        for c in state.get("calls") or []:
            try:
                k = str(c["k"])
                held = self.calls.get(k)
                if held is not None and not later:
                    continue
                # asked again in that turn: its label. Only carried through it: the label it had.
                label = held.prior if held is not None and c.get("prior") else str(c.get("prior") or prior)
                self.calls[k] = Call(name=str(c.get("name") or "tool"), args=str(c.get("args") or ""),
                                     gist=str(c.get("gist") or ""), n=int(c.get("n") or 1),
                                     step=int(c.get("step") or 0), ok=c.get("ok") is not False,
                                     productive=c.get("productive") is not False,
                                     state=str(c.get("state") or ""), prior=label)
            except (KeyError, TypeError, ValueError):
                continue
        self._shed_calls()
        for l in state.get("leads") or []:
            try:
                kind, value = str(l["kind"]), _norm(l["value"])
                key = _lead_key(kind, value)
                if not value or (key in self.leads and not later):
                    continue
                self.leads[key] = Lead(key=key, kind=kind, value=value, why=str(l.get("why") or ""),
                                       weight=float(l.get("weight") or 1.0), step=int(l.get("step") or 0),
                                       state=str(l.get("state") or "open"),
                                       closed_by=str(l.get("closedBy") or ""))
            except (KeyError, TypeError, ValueError):
                continue
        self._shed_leads()
        for f in state.get("findings") or []:
            try:
                kind, value = str(f["kind"]), _norm(f["value"])
                key = _lead_key(kind, value)
                if not value or (key in self.findings and not later):
                    continue
                self.findings[key] = Finding(key=key, kind=kind, value=value, hits=int(f.get("hits") or 0),
                                             ids=[str(i) for i in (f.get("ids") or [])][:12],
                                             tool=str(f.get("tool") or ""), step=int(f.get("step") or 0),
                                             weight=float(f.get("weight") or 0.5),
                                             state=str(f.get("state") or "open"), nudged=True)
            except (KeyError, TypeError, ValueError):
                continue
        self._shed_findings()
        rows = state.get("checkpoints") if isinstance(state.get("checkpoints"), list) else []
        shed = state.get("shed") if isinstance(state.get("shed"), dict) else {}
        try:
            theirs = len(rows) + max(0, int(shed.get("checkpoints") or 0))
        except (TypeError, ValueError):
            theirs = len(rows)
        ever = max(theirs, len(self.checkpoints) + self.shed_checkpoints)
        have = {(tuple(c.done), tuple(c.next), c.established) for c in self.checkpoints}
        for c in rows:
            try:
                new = Checkpoint(n=self.checkpoint_seq + 1, step=int(c.get("step") or 0),
                                 done=_items(c.get("done")), next=_items(c.get("next")),
                                 established=_clip(c.get("established"), 600), prior=str(c.get("prior") or prior))
            except (TypeError, ValueError, AttributeError):
                continue
            if (tuple(new.done), tuple(new.next), new.established) in have:
                continue
            self.checkpoint_seq = new.n
            self.checkpoints.append(new)
        ever = max(ever, len(self.checkpoints))
        self.checkpoints = self.checkpoints[-MAX_CHECKPOINTS:]
        self.shed_checkpoints = ever - len(self.checkpoints)

    def render_carry(self, max_chars: int = 3000) -> str:
        """What a FOLLOW-UP turn needs from the ledger that the transcript record cannot give it:
        the checkpoints, the findings not yet on the case, and the open leads. NOT the calls —
        `continuation._calls_of` already lists every one, and printing them twice is the cost the
        ledger exists to avoid."""
        parts = self._share([self.render_checkpoints, self.render_unrecorded, self.render_leads],
                            max_chars - len(H_CARRY))
        return H_CARRY + "\n".join(parts) if parts else ""

    # ------------------------------------------------------------ rendering
    def render(self, *, max_chars: int = 4000, leads: int = RENDER_LEADS,
               calls: int = RENDER_CALLS) -> str:
        """The block handed to the model. Empty when the run has not done anything yet."""
        work = self.render_work(calls)
        opened = self.render_leads(leads)
        found = self.render_unrecorded()
        marks = self.render_checkpoints()
        # `self.writes` counts too. Without it a ledger holding only writes rendered the empty
        # string, so a fold early in a run that had already put something on the case dropped the
        # one section that stops the model writing it a second time.
        if not work and not opened and not self.writes and not found and not marks:
            return ""
        parts = [H_LEDGER]
        # The CHECKPOINTS go first: they are the model's own statement of which lines of enquiry are
        # finished and where to resume, which is the single most useful thing to read after a fold.
        if marks:
            parts.append(marks)
        if work:
            parts.append(H_DONE + work)
        if self.writes:
            parts.append(H_WROTE + "\n".join("- " + w for w in self.writes[-30:]))
        if found:
            parts.append(found)
        parts.append(opened or H_NO_LEADS)
        block = "\n".join(parts)
        if len(block) <= max_chars:
            return block
        # The call list gives way first (never below a quarter of the block), then the longest of the
        # other sections. Every section keeps its place and says how much of it is not listed.
        room = max_chars - len(H_LEDGER) - 4
        keep = min(len(H_DONE) + len(work), max(400, room // 4)) if work else 0

        def wrote(max_chars: int = 0) -> str:
            rows = ["- " + w for w in self.writes[-30:]]
            return _squeeze(H_WROTE, rows, max_chars or 1 << 30, newest=True) if rows else ""

        rest = self._share([self.render_checkpoints, wrote, self.render_unrecorded,
                            lambda max_chars=0: self.render_leads(leads, max_chars=max_chars) or H_NO_LEADS],
                           room - keep)
        if work:
            left = room - sum(len(p) + 1 for p in rest) - len(H_DONE)
            rest.insert(1 if marks else 0, H_DONE + self.render_work(calls, max_chars=max(200, left)))
        return "\n".join([H_LEDGER] + rest)[:max_chars]

    @staticmethod
    def _share(sections: list[Any], room: int) -> list[str]:
        """Render each section, the long ones cut back equally until the lot fits in `room`."""
        full = [(f, f()) for f in sections]
        full = [(f, text) for f, text in full if text]
        room -= len(full)
        if sum(len(text) for _f, text in full) <= room:
            return [text for _f, text in full]
        cap, left = room, room
        by_size = sorted((len(text) for _f, text in full))
        for i, size in enumerate(by_size):
            cap = left // (len(by_size) - i)
            if size > cap:
                break
            left -= size
        return [text if len(text) <= cap else f(max_chars=cap) for f, text in full]

    def render_unrecorded(self, limit: int = RENDER_FINDINGS, floor: float = FINDING_WEIGHT_FLOOR,
                          max_chars: int = 0) -> str:
        """The FOUND BUT NOT YET ON THE CASE section, or nothing when everything found is written.

        STRONG findings only. A count or a breakdown over a query is already on its own line under
        ALREADY ASKED with its total, and printing it again here is the duplication the fold was
        measured to avoid (`test_a_fold_lists_each_call_ONCE`). A profiled entity or a detection with
        events is a claim about a THING, and the claim is what the case is missing.
        """
        open_ = self.unrecorded(floor)
        if not open_:
            return ""
        shown = open_[:limit]
        lines = [f"{i + 1}. {f.line()}" for i, f in enumerate(shown)]
        if len(open_) > len(shown):
            lines.append(f"… and {len(open_) - len(shown)} more.")
        return _squeeze(H_UNRECORDED, lines, max_chars or 1 << 30)

    def render_work(self, limit: int = RENDER_CALLS, max_chars: int = 0) -> str:
        if not self.calls:
            return ""
        ordered = sorted(self.calls.values(), key=lambda c: (-c.weight(), c.step))
        shown = ordered[:limit]
        if max_chars:
            left = max_chars - 160          # the note below
            for n, c in enumerate(shown):
                left -= len(c.line()) + 1
                if left < 0:
                    shown = shown[:n]
                    break
        dropped = len(ordered) - len(shown)
        lines = [c.line() for c in sorted(shown, key=lambda c: c.step)]
        if dropped > 0 or self.shed_calls:
            names = sorted({c.name for c in ordered[len(shown):]})
            lines.append(f"({dropped + self.shed_calls} further call(s) not listed"
                         + (": " + ", ".join(names[:10]) if names else "")
                         + " — they were made and answered; ask something NEW.)")
        return "\n".join(lines)

    def render_leads(self, limit: int = RENDER_LEADS, max_chars: int = 0) -> str:
        opened = self.open_leads()
        if not opened:
            return ""
        shown = opened[:limit]
        lines = [f"{i + 1}. {l.line()}" for i, l in enumerate(shown)]
        if len(opened) > len(shown):
            lines.append(f"… and {len(opened) - len(shown)} more.")
        done = sum(1 for l in self.leads.values() if l.state != "open")
        tail = f"\n({done} lead(s) already followed or ruled out.)" if done else ""
        return _squeeze(H_OPEN, lines, (max_chars or 1 << 30) - len(tail)) + tail

    # ------------------------------------------------------------ internals
    def _close_from_args(self, name: str, args: dict[str, Any]) -> None:
        """A call that NAMES a value has looked at it — every lead about it is closed.

        Every string in the arguments counts, not one parameter: the value can arrive as
        `query='entity:"10.0.0.5"'`, as `entities:[...]`, as `sourceId`, or inside a batch of twelve
        queries, and enumerating those per tool is a list that would go out of date the first time a
        tool grew a parameter.
        """
        texts = _strings_in(args)
        for lead in self.leads.values():
            if lead.state == "open" and _mentions(lead.value, texts):
                lead.state = "followed"
                lead.closed_by = name
        # Remembered, so a lead HARVESTED later for something already investigated is not open work.
        self._asked.update(dict.fromkeys(texts))

    def _harvest(self, name: str, args: dict[str, Any], result: Any, step: int) -> None:
        if not isinstance(result, dict):
            return
        # A tool that already ranks its own leads (trace_thread) is believed: it did the scoring
        # against the pool, which nothing here can do from a result body.
        for item in _rows(result, "leads")[:RENDER_LEADS]:
            if isinstance(item, dict):
                self.add_lead(str(item.get("kind") or "entity"), item.get("value"),
                              str(item.get("why") or ""), float(item.get("weight") or 1.0), step)
        for key, kind, why in _VALUE_LISTS:
            rows = result.get(key)
            if not isinstance(rows, list):
                continue
            for row in rows[:_TOP_PER_LIST]:
                value, count = _value_count(row)
                if value:
                    self.add_lead(kind, value, f"{why} ({count} events)" if count else why,
                                  _count_weight(count), step)
        # A breakdown is a list of leads when it is a breakdown BY something pivotable.
        group_by = str(args.get("groupBy") or "")
        kind = {"entity": "entity", "host": "host", "user": "user",
                "detection": "detection", "source": "source", "file": "source"}.get(group_by, "")
        if kind:
            for row in _rows(result, "groups")[:_TOP_PER_LIST]:
                value, count = _value_count(row)
                if value:
                    self.add_lead(kind, value, f"{count} events in the {group_by} breakdown" if count
                                  else f"a value of {group_by}", _count_weight(count), step)
        # A graph finding is about a PAIR, and the PEER is the half nobody has looked at.
        for f in _rows(result, "findings")[:RENDER_LEADS]:
            if not isinstance(f, dict):
                continue
            peer = f.get("peer") or f.get("peerValue") or _node_value(f.get("peerId"))
            subject = f.get("entity") or f.get("value") or _node_value(f.get("nodeId"))
            why = _clip(f.get("title") or f.get("summary") or f.get("ruleName") or "a graph finding", WHY_CHARS)
            if subject:
                self.add_lead("entity", subject, why, 1.4, step)
            if peer:
                self.add_lead("peer", peer, f"the other end of: {why}", 1.5, step)
        # A source nobody has read is a seam of evidence, and a RAW one is invisible to every
        # entity: query the run has made — which is the silent-omission case, not a preference.
        for s in _rows(result, "sources")[:24]:
            if not isinstance(s, dict):
                continue
            state = str(s.get("enrich") or s.get("state") or "").lower()
            if state == "raw":
                self.add_lead("source", s.get("file") or s.get("id"),
                              "still RAW — invisible to entity: and field: queries; read it as free text",
                              1.2, step)

    def _record_from_args(self, args: dict[str, Any]) -> None:
        """A write that LANDED names what it put on the case: every open finding whose value or ids
        appear anywhere in its arguments is recorded: the value arrives as `value`, inside a note's
        text, inside a `why`, or as one id among twenty in `eventIds`."""
        texts, ids = _strings_in(args), _ids_in(args)
        self._written.update(dict.fromkeys(texts))
        self._cited |= ids
        for f in self.findings.values():
            if f.state == "open" and (_mentions(f.value, texts) or any(i.lower() in ids for i in f.ids)):
                f.state = "recorded"

    def _harvest_findings(self, name: str, args: dict[str, Any], result: Any, step: int) -> None:
        """A read that came back with hits about something nameable is a finding until a write names it."""
        if name not in _FINDING_TOOL_WEIGHT or not isinstance(result, dict) or result.get("error"):
            return
        if name == "entity_profile":
            cov = result.get("coverage") if isinstance(result.get("coverage"), dict) else {}
            hits = _hits(result, "total") or _hits(cov, "textMentions")
            self.add_finding("entity", args.get("value"), hits, _ids_of(result.get("sampleEvents")), name, step)
        elif name == "profile_entities":
            for row in _rows(result, "entities")[:12]:
                if isinstance(row, dict):
                    hits = _hits(row, "total", "exactEntityMatches", "textMentions")
                    self.add_finding("entity", row.get("value"), hits, _ids_of(row.get("sampleEvents")), name, step)
        elif name in ("list_detections", "list_anomalies"):
            for row in _rows(result, "detections")[:RENDER_FINDINGS] + _rows(result, "anomalies")[:RENDER_FINDINGS]:
                if isinstance(row, dict):
                    label = " ".join(str(row.get(k) or "") for k in ("ruleId", "name") if row.get(k)).strip()
                    ids = _ids_of(row.get("eventIds")) or _ids_of(row.get("events"))
                    self.add_finding("detection", label, _hits(row, "hits", "count"), ids, name, step)
        elif name == "batch_query":
            for row in _rows(result, "results")[:12]:
                if isinstance(row, dict) and not row.get("error"):
                    self.add_finding("query", row.get("query"), _hits(row, "total"), [], name, step)
        else:   # search_events, sample_events, aggregate_events, count_events, events_over_time
            hits = _hits(result, "total", "count") or len(_ids_of(result.get("rows")))
            self.add_finding("query", args.get("query"), hits, _ids_of(result.get("rows")), name, step)

    def _shed_findings(self) -> None:
        if len(self.findings) <= MAX_FINDINGS:
            return
        # recorded ones first, then the weakest open ones
        ordered = sorted(self.findings.items(),
                         key=lambda kv: (kv[1].state == "open", kv[1].weight, -kv[1].step))
        for key, _f in ordered[: len(self.findings) - MAX_FINDINGS]:
            self.findings.pop(key, None)
            self.shed_findings += 1

    def _shed_calls(self) -> None:
        if len(self.calls) <= MAX_CALLS:
            return
        ordered = sorted(self.calls.items(), key=lambda kv: (kv[1].weight(), -kv[1].step))
        for key, _c in ordered[: len(self.calls) - MAX_CALLS]:
            self.calls.pop(key, None)
            self.shed_calls += 1

    def _shed_leads(self) -> None:
        if len(self.leads) <= MAX_LEADS:
            return
        # closed leads first, then the weakest open ones
        ordered = sorted(self.leads.items(),
                         key=lambda kv: (kv[1].state == "open", kv[1].weight, -kv[1].step))
        for key, _l in ordered[: len(self.leads) - MAX_LEADS]:
            self.leads.pop(key, None)
            self.shed_leads += 1

    # ------------------------------------------------------------ rebuilding from a record
    @classmethod
    def from_records(cls, records: Iterable[dict[str, Any]],
                     writers: Optional[Iterable[str]] = None) -> "Ledger":
        """The ledger of a conversation, rebuilt from the persisted run records.

        A follow-up turn inherits it, so "now build me the timeline" does not re-ask the twenty
        questions the previous turn already answered.

        A record that carries a CHECKPOINT (`to_state`, persisted after every step of a run) gives
        back the whole ledger — calls with the world they were true of, the leads, the findings not
        yet on the case, and the model's own checkpoints. A record from before checkpoints existed
        gives back only the CALLS and the WRITES: `ai/history.py` stores a tool entry's result
        SUMMARY, not its body, and an unfollowed lead nobody wrote down is not evidence that it is
        still open. Everything rebuilt here is marked `prior`, so the run can tell its own calls from
        the conversation's.
        """
        led = cls(writers)
        recs = list(records)
        for i, rec in enumerate(recs):
            label = ("the previous turn" if i == len(recs) - 1 else f"turn {i + 1}")
            snap = rec.get("checkpoint")
            if isinstance(snap, dict):
                led.merge_state(snap, prior=label, later=True)
            for e in rec.get("transcript") or []:
                if e.get("kind") != "tool":
                    continue
                args = e.get("args") if isinstance(e.get("args"), dict) else {}
                name = str(e.get("name") or "tool")
                led._close_from_args(name, args)
                if name in led.writers and e.get("ok") is True:
                    led._record_from_args(args)
                key = call_key(name, args)
                if key in led.calls:
                    if not isinstance(snap, dict):
                        led.calls[key].n += 1
                    continue
                led.calls[key] = Call(name=name, args=_ident_args(args),
                                      gist=_clip(e.get("summary"), GIST_CHARS),
                                      step=int(e.get("step") or 0), ok=e.get("ok") is not False,
                                      prior=label)
                led._shed_calls()
            for a in rec.get("actions") or []:
                if not a.get("undone"):
                    led.note_write(a)
        return led


# ---------------------------------------------------------------- headers
#
# Named constants because `ai/compaction.py` has to find these sections again in an EARLIER brief in
# order to carry them forward, exactly as it already does for its own — see its `_section`.
H_LEDGER = ("INVESTIGATION LEDGER — kept by Iris outside the conversation, so it is COMPLETE and "
            "was not summarised. It is authoritative: if a call is listed here it has been made, "
            "whatever the messages above do or do not still show.")
H_DONE = ("\nALREADY ASKED AND ANSWERED — do NOT make any of these calls again; the answer is on "
          "the line:\n")
H_WROTE = "\nALREADY WRITTEN TO THE CASE — do not write these again:\n"
H_OPEN = ("\nOPEN LEADS — things this investigation turned up and has NOT yet looked at. This is "
          "your work queue: take the next call from here rather than re-asking something above. A "
          "lead is closed by a CALL that looks at it, or by one sentence in your report saying why it "
          "does not matter — never by ignoring it.\n")
H_NO_LEADS = ("\nOPEN LEADS: none. Every lead the evidence produced has been followed. If the "
              "objective is answered, record what is left to record and write the report.")
# Short on purpose: this block rides in the compaction brief AND in the in-run restart, and a restart
# is only taken when the rebuilt transcript is SMALLER than the folded one (`_reset_transcript`'s
# callers). A 330-character header plus eight lines tipped a small window's restart into a refusal —
# measured in test_ai_recovery::test_the_context_recovery_is_bounded — and a run that ends is worse
# than a list that is terse.
H_UNRECORDED = ("\nFOUND BUT NOT YET ON THE CASE — came back with hits, nothing written names them. "
                "Record each (add_ioc / add_note kind='finding' / annotate_case_events, with the ids) "
                "or dismiss it in one line:\n")
# Short: it rides in every fold, every restart and every follow-up's brief.
H_CHECKPOINTS = ("\nCHECKPOINTS — lines of enquiry YOU declared finished. They are DONE: do not re-check, "
                 "re-count or re-search any of them; build on them:\n")
H_KNOWN = "\nCONCLUDED:\n"
H_CARRY = ("CARRIED FORWARD FROM THE EARLIER TURNS' CHECKPOINT (kept by Iris outside the conversation):")
_HEADERS = (H_DONE, H_WROTE, H_UNRECORDED, H_OPEN, H_CHECKPOINTS)


def _squeeze(header: str, lines: list[str], room: int, newest: bool = False) -> str:
    """`header` and as many whole lines as fit in `room` (the newest ones, or the first ones), with a
    count of the rest."""
    full = header + "\n".join(lines)
    if len(full) <= room:
        return full
    left = room - len(header) - 30
    kept: list[str] = []
    for line in (reversed(lines) if newest else lines):
        left -= len(line) + 1
        if left < 0:
            break
        kept.append(line)
    more = f"({len(lines) - len(kept)} more, not listed)"
    kept = [more] + kept[::-1] if newest else kept + [more]
    return header + "\n".join(kept)


def _ids_in(args: Any, out: Optional[set[str]] = None) -> set[str]:
    """Every string in an argument tree that is shaped like an event id (`e79f`, `l6e2c94f91078ed`)."""
    if out is None:
        out = set()
    if isinstance(args, dict):
        for v in args.values():
            _ids_in(v, out)
    elif isinstance(args, (list, tuple)):
        for v in args:
            _ids_in(v, out)
    elif isinstance(args, str):
        # the ONE definition of what an id looks like (ai/eventids.py) — three modules guessed once
        for m in eventids.BARE.finditer(args):
            out.add(m.group(1).lower())
    return out


def is_ledger(text: str) -> bool:
    return (text or "").lstrip().startswith(H_LEDGER[:48])


def _rows(result: dict[str, Any], key: str) -> list[Any]:
    """The value at `key` when it is a LIST, else nothing.

    Every one of these keys is a list in one tool and a NUMBER in another — `get_case_state` reports
    `sources` as a count, `workspace_overview` as the list — and a bare `result.get(key) or []`
    happily slices an int and raises `TypeError: 'int' object is not subscriptable` out of the
    ledger, which ends the RUN. The ledger is bookkeeping: it may never be the thing that fails an
    investigation, so every shape it reads is checked rather than assumed.
    """
    v = result.get(key)
    return v if isinstance(v, list) else []


def _value_count(row: Any) -> tuple[str, int]:
    if isinstance(row, dict):
        v = row.get("value") if row.get("value") is not None else row.get("name")
        n = row.get("count") if isinstance(row.get("count"), int) else row.get("hits")
        return _norm(v), int(n) if isinstance(n, int) else 0
    if isinstance(row, str):
        return _norm(row), 0
    return "", 0


def _count_weight(count: int) -> float:
    """How strong a lead is, from how much evidence sits behind it.

    Deliberately FLAT-ISH and deliberately capped. A value on ten thousand events is usually
    infrastructure — the proxy, the resolver, the domain controller — and a picker that ranked
    purely by count would put the least interesting thing in the workspace at the top of the queue
    every time. A lead seen a handful of times, in the company of something already suspicious, is
    the one worth a call.
    """
    if count <= 0:
        return 1.0
    if count > 50_000:
        return 0.55
    if count > 5_000:
        return 0.8
    if count < 5:
        return 1.15
    return 1.0


def _node_value(node_id: Any) -> str:
    """`ip:10.0.0.5` -> `10.0.0.5`. A graph node id is typed, and the TYPE is not the lead.

    Split ONLY on a known node type, never on any colon. A first attempt guessed from the shape of
    the rest ("does it look like an address?") and got `ip:103.156.38.160` wrong, which turned the
    peer of a graph finding into a lead nobody could search for. `graph.NODE_TYPES` is the exact
    answer and it is the same list the ids are built from, so the two cannot drift.
    """
    s = _norm(node_id)
    head, sep, rest = s.partition(":")
    if sep and rest:
        from ..graph import NODE_TYPES
        if head in NODE_TYPES:
            return rest
    return s


