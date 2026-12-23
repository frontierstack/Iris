"""The tools the investigative agent can call — the app's OWN operations, not a second implementation.

Every handler delegates to the existing router/service layer (search via routers.events → search.py,
the graph via store.graph_v2, the case set via Store.add_many_to_case, indicators via routers.iocs,
notes via cases.add_note). Nothing here re-derives evidence; if it did, the agent and the analyst
would be looking at two different cases.

Three rules the whole design rests on:

1. **Reads are free, writes are narrow.** Only additive curation is exposed — put an event in the case
   set, record an indicator, write a note, draw a graph link, name the case. There is deliberately NO
   tool that deletes a case, deletes a source, clears data, edits detection rules or resets anything:
   an agent that can destroy evidence is not an evidence tool.
2. **Every write is attributed.** `addedBy='ai'` / `author='AI assistant …'` / `ai=True` plus the run id
   go onto the artefact itself, so an analyst reading case.json six months later can tell which
   indicators a model proposed. Provenance is not a UI nicety, it is the audit trail.
3. **Every write is grounded.** A write tool that accepts `citedEventIds` REJECTS the call when any of
   those ids is not a real event in the workspace. A fabricated event id in an incident report is a
   serious harm, so the check is a hard refusal (the model is told which ids were bad and can retry),
   never a silent drop.

Handlers are synchronous and are executed off the event loop (asyncio.to_thread) by investigator.py —
a search over a million events would otherwise stall every other request on the process.
"""
from __future__ import annotations

import asyncio
import functools
import inspect
import ipaddress
import json
import os
import re
import time
from collections import Counter, deque
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime, timezone
from itertools import chain, repeat
from operator import attrgetter, methodcaller
from typing import Any, Callable, Optional

import orjson

from . import eventids

UTC = timezone.utc

MAX_ROWS = 50            # rows any single read tool may return
MAX_TEXT = 400           # per-field text clamp inside a tool result
MAX_GRAPH_LINKS = 40    # links one build_case_graph call may draw
MAX_CITED = 50           # cited event ids accepted on one write
MAX_GROUPS = 200         # buckets any single aggregation may return

# ---------------------------------------------------------------- time bounds on ONE tool call
#
# A tool call used to be unbounded. On the analyst's 11.4 M-event pool a single `entity_profile` at
# step 1 went through the BLOCKING `Store.graph_v2()` and never came back: the run showed
# `state: running, steps: 0` for minutes, the stop was accepted in 100 ms and had no effect, and the
# graph build's contention on `STORE.lock` stalled enrichment and `/api/library` at the same time.
# Nothing could interrupt it because all three stop checkpoints fire BETWEEN operations.
#
# The answer is NOT to kill the thread — a half-built derived structure or a partially swapped source
# is worse than a slow stop. It is (a) a deadline every handler can see, (b) a stop flag every handler
# can see, and (c) refusing with a ToolError that names the narrower call, which the model can act on.
TOOL_SECONDS_DEFAULT = 90     # wall clock one tool call may take before it must refuse
TOOL_SECONDS_CAP = 600
DERIVED_WAIT_DEFAULT = 60     # of that, how long a tool may WAIT for a derived structure to build
DERIVED_POLL = 0.25           # how often a wait re-checks the value AND the stop flag
QUERY_MAX = 8000              # characters of query one call may carry; longer is refused, never cut
# With no search index a full count walks the pool in Python (~15 us an event). Past this many events
# it would eat the call's whole budget, so the count is given as a floor and says so.
RECOUNT_SCAN_MAX = 1_000_000


def _env_seconds(name: str, default: int, cap: int) -> int:
    try:
        v = int(os.environ.get(name, "") or default)
    except ValueError:
        return default
    return max(1, min(cap, v))


def _limits_enforced() -> bool:
    try:
        from ..config import get_settings
        return bool(getattr(get_settings().ai, "enforceLimits", True))
    except Exception:  # noqa: BLE001 — a settings read may never decide whether a tool runs
        return True


def tool_budget_seconds() -> int:
    """Wall clock a single tool call gets. `IRIS_AI_TOOL_SECONDS`, capped.

    With the run limits switched off (Settings -> AI assistant) this is the CAP rather than the
    default: the analyst has said this case is worth the time, and a build that takes four minutes
    should be waited for rather than refused at ninety seconds. It never becomes unbounded — a call
    that cannot be interrupted at all is the failure `_watch` exists for, and that reasoning does not
    change with a setting.
    """
    if not _limits_enforced():
        return _env_seconds("IRIS_AI_TOOL_SECONDS", TOOL_SECONDS_CAP, TOOL_SECONDS_CAP)
    return _env_seconds("IRIS_AI_TOOL_SECONDS", TOOL_SECONDS_DEFAULT, TOOL_SECONDS_CAP)


def derived_wait_seconds() -> int:
    """How long a graph/analysis/anomaly tool may wait for a background build before refusing.

    Deliberately shorter than the tool budget, so the COOPERATIVE refusal (which names what is still
    building, how far along it is and what to call instead) wins the race against the investigator's
    hard deadline, which can only say "this took too long".

    Scales with the tool budget rather than sitting at a flat 60 s, so switching the run limits off
    lifts this too — otherwise a deep investigation still gave up on the entity graph after a minute,
    which is exactly the cut-off the switch exists to remove.
    """
    default = max(DERIVED_WAIT_DEFAULT, int(tool_budget_seconds() * 0.7))
    return _env_seconds("IRIS_AI_DERIVED_WAIT", default, TOOL_SECONDS_CAP)


# The grammar the agent is expected to write. Repeated in the tool descriptions AND in the system
# prompt: a model that guesses the syntax burns steps discovering it, and a malformed query that the
# lenient parser turns into zero matches reads exactly like real absence of evidence.
DSL_HELP = (
    "Query syntax: `field:value` terms and bare free text, combined with AND / OR / NOT (a leading `-` "
    "also negates), grouped with ( ), phrases in \"double quotes\". Escape a literal colon with a "
    "backslash: `10.0.0.9\\:3001`. Fields: source, file, host, user, sev, msg, raw, id, entity, plus any "
    "parsed field name (call list_event_fields to discover them). "
    "`entity:\"<value>\"` is the one field that matches EXACTLY — it is the right way to pull every event "
    "involving an IP, user, host, process, file or hash, because free text also matches 10.0.0.100 when "
    "you meant 10.0.0.1 and every line that merely mentions the string. Example: "
    "`user:svc_deploy AND src_ip:10.0.0.100 AND NOT host:bastion-1`.")

# The full grammar rides on ONE schema (search_events) and in the system prompt. It was appended to
# five tool descriptions, ~180 tokens each, on every request the lead makes — ~720 tokens of fixed
# prompt teaching nothing the model had not already read twice. The other query tools point at it.
DSL_REF = ("Same query DSL as search_events (field:value, free text, AND/OR/NOT, \"phrases\", "
           "entity:\"<value>\" exact). A result of 0 carries a zeroHint saying why.")


class ToolError(Exception):
    """A tool refused the call. The message goes back to the model as the tool result."""


# The call in flight, per TASK rather than per RunContext. Two reads of one turn now run at the same
# time on one shared context (see investigator._lanes), and `deadline`/`tool_name` are the only state
# on it that belongs to ONE call: written as plain fields, the second dispatch overwrote the first, so
# a handler calling ctx.check() read its neighbour's deadline and refused citing its neighbour's name.
# A ContextVar set inside each call's own Task is private to that task, and `asyncio.to_thread` copies
# the context into the worker thread, so a handler sees its own budget whichever thread it is on. The
# dataclass fields stay and are still written: a tool called directly (tests, MCP) has no Task of its
# own, and anything reading ctx.tool_name keeps working.
_CALL_DEADLINE: ContextVar[float] = ContextVar("iris_tool_deadline", default=-1.0)
_CALL_NAME: ContextVar[str] = ContextVar("iris_tool_name", default="")
# How many characters THIS call's result will be clipped at by whoever reads it — the lead's window-
# scaled room for row reads, or a worker agent's much smaller clip. Per CALL, like the deadline, and
# for the same reason: the lead and its workers share one RunContext. 0 = not set (tests, MCP), which
# keeps the fixed ROW_BUDGET. Without it a worker's row read was packed to 5.6 kB and then clipped at
# 3 kB from the END — its last rows vanished without a word.
_RESULT_ROOM: ContextVar[int] = ContextVar("iris_result_room", default=0)
# The tools whose results are fitted with `_fit_rows`, i.e. whose size follows the result room.
ROW_TOOLS = frozenset({"search_events", "get_events", "sample_events", "find_related_events",
                       "source_profile"})


def set_result_room(chars: int) -> None:
    _RESULT_ROOM.set(max(0, int(chars or 0)))


def row_budget() -> int:
    """The byte budget a row read must fit in for THIS call (a margin under its clip)."""
    room = _RESULT_ROOM.get()
    return ROW_BUDGET if room <= 0 else max(1200, room - 400)


def refit_rows(result: Any) -> Any:
    """A cached row result, re-fitted for THIS call's room when it was fitted for a larger one.

    The read cache is shared by the lead and its worker agents, so a result built for the lead's
    12 kB room can be served to a worker that clips at 3 kB — which would cut its last rows off the
    end. Fitting only ever shrinks, so a result that already fits is returned unchanged.
    """
    if not isinstance(result, dict) or not isinstance(result.get("rows"), list):
        return result
    budget = row_budget()
    if _size(result) <= budget:
        return result
    import orjson
    return _fit_rows(orjson.loads(orjson.dumps(result)), budget)


# Undo kinds that change a CASE. The case is recorded with them and checked before they are reversed.
_CASE_UNDO = frozenset({"case_meta", "case_active", "case_set", "case_set_removed", "case_set_annotated",
                        "case_set_annotated_many", "ioc", "ioc_updated", "ioc_deleted", "graph_link",
                        "graph_batch", "graph_link_deleted", "event_link", "event_link_deleted", "chart",
                        "chart_deleted"})


@dataclass
class RunContext:
    """State shared by every tool call of one investigation."""
    run_id: str
    model: str = ""
    writes: int = 0
    max_writes: int = 200
    actions: list[dict[str, Any]] = field(default_factory=list)
    # Results of READ tools already answered in this run, keyed by tool + canonical arguments. An agent
    # that re-issues a query it has already run pays for it twice: once in wall clock, once in context —
    # and repeated identical tool results are the emptiest thing compaction has to summarise. Any write
    # invalidates the whole cache, because a write can change what a read returns.
    cache: dict[str, Any] = field(default_factory=dict)
    cache_hits: int = 0
    # The two things a long-running handler needs in order to be interruptible at all. Both are
    # optional: a tool called directly (tests, MCP) gets the default budget and no stop flag, which
    # is exactly the old behaviour plus a ceiling.
    stopper: Optional[Callable[[], bool]] = None   # investigator wires this to runs.stop_requested
    deadline: float = 0.0                          # time.monotonic() the CURRENT call must give up at
    tool_name: str = ""                            # the call in flight, for the refusal message
    # The provider this run is talking to. Only `delegate_investigation` needs it — its worker agents
    # are model loops of their own and must run on the SAME model the analyst chose for this run, not
    # on whatever settings.json says at the moment the tool happens to fire. A caller with no client
    # (MCP, a direct call in a test) falls back to the settings, which is the old behaviour.
    client: Any = None
    # The run's investigation ledger (ai/ledger.py) — the record that lives OUTSIDE the transcript.
    # Only the `checkpoint` tool writes to it from here; a direct call (MCP, a test) has none.
    ledger: Any = None
    step: int = 0                                  # the lead's current model turn, for checkpoints
    # The case this run records into. Writes go to whichever case is ACTIVE, and the analyst may open
    # another one while the run works: `_require_case` compares the two before anything is written.
    case_id: str = ""

    # ---------------------------------------------------------------- interruption
    def begin_call(self, name: str, budget: Optional[float] = None) -> None:
        """Start the clock for one tool call. Called by the investigator before it dispatches."""
        deadline = time.monotonic() + float(budget if budget is not None else tool_budget_seconds())
        self.tool_name = name
        self.deadline = deadline
        # ...and the same two values where a CONCURRENT sibling cannot overwrite them.
        _CALL_NAME.set(name)
        _CALL_DEADLINE.set(deadline)

    def _my_deadline(self) -> float:
        """This call's deadline: the task-local one when there is one, else the shared field."""
        mine = _CALL_DEADLINE.get()
        return mine if mine >= 0.0 else self.deadline

    def _my_name(self) -> str:
        return _CALL_NAME.get() or self.tool_name

    def stopping(self) -> bool:
        """True once the analyst has pressed Stop. Safe to call from a handler thread."""
        try:
            return bool(self.stopper and self.stopper())
        except Exception:  # noqa: BLE001 — a broken stopper must never break a tool
            return False

    def remaining(self) -> float:
        """Seconds left in this call's budget. Unset deadline = the default budget, not infinity."""
        deadline = self._my_deadline()
        if not deadline:
            return float(tool_budget_seconds())
        return max(0.0, deadline - time.monotonic())

    def check(self, what: str = "") -> None:
        """Cooperative checkpoint: raise a ToolError if the analyst stopped or the budget is spent.

        A handler that loops or waits calls this. It is the ONLY way a stop can land inside a tool —
        killing the thread is not an option (see the module note on `TOOL_SECONDS_DEFAULT`)."""
        label = what or self._my_name() or "this call"
        if self.stopping():
            raise ToolError(f"stopped by the analyst while {label} was running — nothing was left half done.")
        deadline = self._my_deadline()
        if deadline and time.monotonic() >= deadline:
            raise ToolError(f"{label} ran out of its time budget ({tool_budget_seconds()}s) and was "
                            "abandoned cleanly. Try a narrower call.")

    def record(self, tool: str, summary: str, undo: dict[str, Any]) -> dict[str, Any]:
        self.cache.clear()
        self.writes += 1
        store = _store()
        if undo.get("kind") in _CASE_UNDO and not store.pending:
            undo = {"caseId": store.case_id, **undo}
        action = {"id": f"{self.run_id}-{self.writes}", "runId": self.run_id, "tool": tool,
                  "at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), "summary": summary,
                  "undo": undo, "undone": False}
        self.actions.append(action)
        return action


@dataclass
class Tool:
    name: str
    description: str
    properties: dict[str, Any]
    required: list[str]
    writes: bool
    fn: Callable[[dict[str, Any], RunContext], dict[str, Any]]
    # Multiplier on `tool_budget_seconds()` for THIS tool's watchdog (investigator._watch). Almost
    # every tool is one query and 1.0 is right for it. `delegate_investigation` is not: it runs
    # several agents, each with a tool loop of its own, so the default 90 s would abandon the call
    # while the agents were still working and throw away every report at once. A per-tool factor is
    # the honest way to say "this one is legitimately long" — raising the global budget instead would
    # also raise the ceiling on the single runaway search the watchdog exists to catch.
    budget_factor: float = 1.0
    # This tool may not share a lane, even though it only READS. `delegate_investigation` is a fan-out
    # of its own: two of them in one turn would be eight worker agents against a ceiling of four, each
    # holding a provider stream and a tool call in flight. A write is a barrier for CORRECTNESS (the
    # undo order, the read cache); this is a barrier for RESOURCE, and folding it into `writes` would
    # make `_lanes` claim a read changes the case.
    solo: bool = False

    def schema(self) -> dict[str, Any]:
        return {"type": "function", "function": {
            "name": self.name, "description": self.description,
            "parameters": {"type": "object", "properties": self.properties,
                           "required": self.required, "additionalProperties": False}}}

    def validate_args(self, args: dict[str, Any]) -> None:
        """Refuse arguments this tool does not declare, and say what it DOES take.

        A model that invents parameters (`create_case(severity=…, status=…)` — neither exists on the Case
        model) is guessing rather than reading the schema, and silently dropping the extras would let it
        believe it had set something it had not. Missing required parameters are named here too, rather
        than surfacing later as a confusing TypeError from a handler.
        """
        unknown = [k for k in args if k not in self.properties]
        # absent or explicitly null only: `query:""` is a legitimate "match everything", and a handler
        # gives a better message than a schema check for the values it considers empty.
        missing = [k for k in self.required if k not in args or args[k] is None]
        if not unknown and not missing:
            return
        parts = []
        if unknown:
            parts.append(f"{self.name} has no parameter(s) {', '.join(sorted(unknown))}")
        if missing:
            parts.append(f"{self.name} requires {', '.join(missing)}")
        raise ToolError(
            "; ".join(parts) + ". Its schema is: " +
            ", ".join(f"{k}{' (required)' if k in self.required else ''}" for k in self.properties) +
            ". Call it again with only these parameters.")


REGISTRY: dict[str, Tool] = {}

# String arguments whose value is a comma-separated list, so a JSON array means the same thing.
_CSV_ARGS = frozenset({"sources", "sev", "include", "types", "relations"})
# Lists whose entries are queries or sentences: a single string is ONE entry, commas and all.
_TEXT_LISTS = frozenset({"queries", "searchRefs", "done", "next"})
_TRUE, _FALSE = frozenset({"true", "yes", "1", "on"}), frozenset({"false", "no", "0", "off", ""})


def coerce_args(properties: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
    """The arguments in the types the schema declares, or a ToolError when a value cannot mean one.

    Models mix the shapes up constantly, and Python accepts every mix quietly: a list of source ids
    became the text "['a']" and matched nothing, a string of entities was read letter by letter, and
    "false" was true. A wrong type must give the intended answer or a refusal, never a different one.
    """
    out = dict(args)
    for key, spec in properties.items():
        v = out.get(key)
        if v is None:
            continue
        want = spec.get("type")
        if want in ("array", "object") and isinstance(v, str) and v.lstrip()[:1] in ("[", "{"):
            try:
                parsed = json.loads(v)
            except ValueError:
                parsed = None
            if isinstance(parsed, list if want == "array" else dict):
                v = out[key] = parsed
        if want == "array" and isinstance(v, str) and (spec.get("items") or {}).get("type") == "string":
            parts = [v] if key in _TEXT_LISTS else v.split(",")
            out[key] = [p.strip() for p in parts if p.strip()]
        elif want == "string" and isinstance(v, (list, tuple, dict)):
            flat = not isinstance(v, dict) and all(isinstance(x, (str, int, float)) for x in v)
            if flat and (key in _CSV_ARGS or len(v) <= 1):
                out[key] = ",".join(str(x) for x in v)
            else:
                raise ToolError(f"{key} must be one string, not a {type(v).__name__}.")
        elif want == "boolean" and not isinstance(v, bool):
            word = str(v).strip().lower()
            if word not in _TRUE and word not in _FALSE:
                raise ToolError(f"{key} must be true or false, not {v!r}.")
            out[key] = word in _TRUE
    return out


def tool(name: str, description: str, properties: dict[str, Any], required: Optional[list[str]] = None,
         writes: bool = False, budget_factor: float = 1.0,
         solo: bool = False) -> Callable[[Callable], Callable]:
    def deco(fn: Callable[[dict[str, Any], RunContext], dict[str, Any]]) -> Callable:
        @functools.wraps(fn)
        def run(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
            return fn(coerce_args(properties, args), ctx)
        REGISTRY[name] = Tool(name, description, properties, required or [], writes, run,
                              budget_factor, solo)
        return run
    return deco


#: sentence boundary, for the compact schemas below. Deliberately naive: it only ever has to find a
#: reasonable place to stop a description written in this file.
_SENTENCE = re.compile(r"(?<=[.!?]) +")


def _compact(text: str, sentences: int = 2) -> str:
    return " ".join(_SENTENCE.split(text or "")[:sentences])


def compact_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """The same tool, described in a sentence or two instead of a paragraph.

    The descriptions here are TEACHING — when to reach for aggregation instead of rows, why an
    entity: query cannot see a raw source, what a preview number means. That teaching is worth its
    tokens on any model with room for it, and it is why the registry's schemas measure ~13k tokens.
    On a small window it is worth less than nothing: the schemas are sent on EVERY request and cannot
    be folded away, so past a certain size no amount of compacting the transcript can make a request
    fit — measured, a fold that got the messages down to 8k still missed a 21k ceiling by 244 tokens,
    because 13.2k of it was schema. Shorter descriptions are worse teaching; no tools at all is worse
    still, and that is the actual alternative.
    """
    fn = dict(schema.get("function") or {})
    fn["description"] = _compact(str(fn.get("description") or ""))
    params = dict(fn.get("parameters") or {})
    props = {}
    for name, spec in (params.get("properties") or {}).items():
        if isinstance(spec, dict) and spec.get("description"):
            spec = {**spec, "description": _compact(str(spec["description"]), 1)}
        props[name] = spec
    params["properties"] = props
    fn["parameters"] = params
    return {**schema, "function": fn}


def tool_schemas(compact: bool = False) -> list[dict[str, Any]]:
    """Every tool's JSON Schema. `compact` trims the prose for a model that cannot afford it."""
    out = [t.schema() for t in REGISTRY.values()]
    return [compact_schema(s) for s in out] if compact else out


# --------------------------------------------------- calling a route handler directly
# A FastAPI handler declared `scope: str = Query("all", pattern=...)` does NOT have "all" as its Python
# default — it has a `fastapi.params.Query` OBJECT. FastAPI substitutes the real value only when it
# invokes the handler through the request pipeline. Calling one straight from a tool and omitting a
# parameter therefore hands the body a `Query` instance where it expects a string, and the first
# `.strip()` downstream raises `'Query' object has no attribute 'strip'`.
#
# That is exactly what `list_event_fields` did to the analyst: it omitted `from_`, so the field-facet
# tool failed on EVERY call and the agent could not tell whether an IP was a structured field or only a
# free-text match. It is a whole class of latent bug — events.py, graph.py, timeline.py, iocs.py and
# sources.py all carry `Query(...)` defaults — so the fix is structural rather than one extra argument:
# every direct handler call in this module goes through `call_route`, which fills in the REAL default
# for any parameter the caller did not supply. `tests/test_ai_tool_calls.py` asserts no sentinel can
# reach a handler again.
def _real_default(param: inspect.Parameter) -> Any:
    """The value FastAPI would have used for a parameter nobody passed."""
    d = param.default
    if d is inspect.Parameter.empty:
        return None
    inner = getattr(d, "default", inspect.Parameter.empty)
    if inner is inspect.Parameter.empty:
        return d                       # a plain Python default — use it as-is
    # a Query/Path/Body/Header FieldInfo: its `.default` is the real one (Ellipsis / PydanticUndefined
    # both mean "required", and a required parameter the caller omitted can only sensibly be None)
    if inner is Ellipsis or type(inner).__name__ == "PydanticUndefinedType":
        return None
    return inner


def is_fastapi_sentinel(value: Any) -> bool:
    """True for a `Query(...)`/`Depends(...)` object that leaked into a handler as a value."""
    mod = type(value).__module__ or ""
    return mod.startswith("fastapi.params") or mod.startswith("pydantic.fields")


def call_route(fn: Callable[..., Any], /, **kwargs: Any) -> Any:
    """Call a FastAPI route handler as a plain function, with its declared defaults resolved."""
    call: dict[str, Any] = {}
    for name, p in inspect.signature(fn).parameters.items():
        if p.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD):
            continue
        call[name] = kwargs[name] if name in kwargs else _real_default(p)
    unknown = set(kwargs) - set(call)
    if unknown:
        raise TypeError(f"{fn.__name__}() has no parameter(s) {sorted(unknown)}")
    return fn(**call)


# ------------------------------------------------------------------ helpers
def _s(v: Any, limit: int = MAX_TEXT) -> str:
    return str(v or "")[:limit]


# A model that DOUBLE-ESCAPES its tool arguments sends the two characters backslash-n where it means a
# line break, so a note arrives as one wall of text with visible \n in it. Measured on the analyst's
# own case: all four AI-written notes were stored that way, headings and markdown tables included, and
# the panel rendered them as a single unreadable paragraph.
_ESCAPED = re.compile(r"\\(?:r\\n|n|r)")


def _prose(v: Any, limit: int = MAX_TEXT) -> str:
    """A free-text field the analyst will READ, with double-escaped line breaks repaired.

    Only when the text has no real line break of its own and carries at least two escape sequences.
    That narrowness is the point: a backslash-n inside a quoted evidence line (a Windows path, a regex,
    a raw log excerpt) is DATA, and rewriting it would corrupt what the note claims the log said. A
    model that double-escapes does it to the whole argument, so the all-or-nothing test is exactly the
    signal — and when it is ambiguous, nothing is touched.

    Never used for `query`: the search DSL has its own backslash escape (`\\:` for a literal colon).
    """
    text = str(v or "")
    if "\n" not in text and "\r" not in text and len(_ESCAPED.findall(text)) >= 2:
        text = _ESCAPED.sub("\n", text).replace("\\t", "\t")
    return text[:limit]


def _int(args: dict[str, Any], key: str, default: int, lo: int, hi: int) -> int:
    try:
        n = int(args.get(key, default))
    except (TypeError, ValueError, OverflowError):
        return default
    return max(lo, min(hi, n))


def _scope(args: dict[str, Any]) -> str:
    return "case" if str(args.get("scope") or "all").lower() == "case" else "all"


def _all_ids(args: dict[str, Any], key: str) -> list[str]:
    raw = args.get(key)
    if isinstance(raw, str):
        raw = raw.split(",")
    if not isinstance(raw, list):
        return []
    return [s for s in dict.fromkeys(str(x).strip() for x in raw) if s]


def _ids(args: dict[str, Any], key: str, cap: int = MAX_CITED) -> list[str]:
    return _all_ids(args, key)[:cap]


def _ids_or_refuse(args: dict[str, Any], key: str) -> list[str]:
    """The ids a write acts on. Too many is refused: the rest would be left out without a word."""
    ids = _all_ids(args, key)
    if not ids:
        raise ToolError(f"{key} is empty")
    if len(ids) > MAX_CITED:
        raise ToolError(f"{len(ids)} events is more than one call takes (maximum {MAX_CITED}). Split them.")
    return ids


# ------------------------------------------------- reading events: ONE row shape, shared by three tools
# The agent went back for events one at a time because the tool that FOUND them did not return what it
# needed: search_events gave identity and a 300-char message, but never the raw log line, the parsed
# fields or the entities. `get_event` was the only way to get those, and it takes one id — so reading
# twenty hits cost twenty steps of a forty-step budget and the run ended with no answer. The fix is in
# the result shape (`include`) and in a batch read (`get_events`), not in a faster per-event fetch.
DETAIL_PARTS = ("raw", "fields", "entities")
MAX_FETCH = 25           # events one get_events call may return
DETAIL_BUDGET = 4500     # total chars of optional raw/field text one multi-event result may carry


def _include(args: dict[str, Any]) -> set[str]:
    """Parse `include` — which heavy parts of an event row the caller actually wants."""
    want = {p.strip().lower() for p in _s(args.get("include"), 200).replace(" ", ",").split(",") if p.strip()}
    bad = sorted(want - set(DETAIL_PARTS))
    if bad:
        raise ToolError(f"include does not accept {', '.join(bad)}. It takes any of: "
                        f"{', '.join(DETAIL_PARTS)} (comma-separated).")
    return want


ROW_BUDGET = 5600        # bytes one multi-event tool result may occupy (under TOOL_RESULT_CHARS)
RAW_MAX = 1200           # the longest raw line a multi-event read carries, before any fitting
RAW_FLOOR = 100          # raw is shortened no further than this before other detail goes first
# Row keys that are usually the SAME on every row of a read (one file, one parser, one host): stated
# once in `common` instead of 25 times. Lossless — `common` says exactly what every row carries.
COMMON_KEYS = ("source", "file", "host", "user")


def _detail_caps(n: int) -> tuple[int, int]:
    """(raw chars, parsed fields) per event so that n events still fit inside ONE tool result.

    investigator._clip truncates a tool result at TOOL_RESULT_CHARS and the truncation takes the END of
    the payload — so an unclamped twenty-event read does not come back slightly short, it comes back
    missing its last events entirely, which is the silent-omission failure this codebase keeps fighting.
    Clamping every row a little is the honest trade, and the clamp is reported per row.
    """
    # RAW is not pre-clamped by row count any more. It used to be DETAIL_BUDGET / n — 180 characters
    # at 25 rows, before anything had measured whether the result was actually full — and on a proxy
    # log that cut every line before its URL, so the agent reported "the rows are being trimmed" and
    # went looking for another tool. `_fit_rows` now finds the longest raw length that genuinely fits.
    per = DETAIL_BUDGET // max(1, n)
    return RAW_MAX, (4 if per < 300 else (10 if per < 700 else 30))


def _size(obj: Any) -> int:
    import orjson
    try:
        return len(orjson.dumps(obj))
    except TypeError:
        return len(str(obj))


def _shed(out: dict[str, Any], budget: int, steps: list[tuple[str, Callable[[], None]]],
          why: str) -> dict[str, Any]:
    """Shrink a result until it fits ONE tool result, in a DEFINED order, and say what went.

    A fixed per-row clamp is not a budget: the same twenty-five events can be 4 kB or 13 kB depending
    on how long the log lines are, and `_clip` cuts from the END — so the overflow is paid entirely by
    the last rows, which vanish without a word. Shedding in a stated order keeps the shape of the
    answer (every row the caller asked for, every count) and gives up the detail, which is the right
    way round. Never drop a ROW here: the caller named those ids.
    """
    # THE EXPLANATION COSTS BYTES TOO, and it is added AFTER the loop — so a budget measured without
    # it is a budget the result then overshoots by exactly the length of the sentence saying what was
    # shed. Harmless while `why` was one line; `_fit_trace`'s is a paragraph, and a trace that shed
    # its way to 5,469 bytes came back at 6,047 and was clipped mid-JSON by the very mechanism this
    # function exists to avoid.
    #
    # The note is MEASURED each pass rather than reserved up front, because the labels in it are the
    # ones actually applied. Reserving for the whole ladder was tried first and is much worse than
    # the bug: a caller with thirty rungs then hands the loop a budget of a few hundred bytes and it
    # sheds the entire answer to make room for a sentence about having shed it.
    def note_for(labels: list[str]) -> str:
        return ", ".join(labels) + " — " + why

    def projected(labels: list[str]) -> int:
        return 0 if not labels else _size({"trimmed": note_for(labels)}) - 1   # -1 for the outer brace

    shed: list[str] = []
    for label, apply in steps:
        if _size(out) + projected(shed) <= budget:
            break
        apply()
        shed.append(label)
    if shed:
        out["trimmed"] = note_for(shed)
    return out


CUT_NOTE = ("this answer was too long for one result: the lists named in `cut` are shortened, every count and "
            "total still covers everything. Ask for less at once, or narrow the query, to see the rest.")


def _chars(obj: Any) -> int:
    return len(orjson.dumps(obj).decode())


def _cuttable(value: Any, path: str, at: tuple[Any, Any], floors: tuple[int, int],
              nested: bool = False) -> dict[str, list[tuple[int, Any, Any]]]:
    """What may be shortened under `value`: path -> [(characters, container, key)].

    A list whose items are mostly their own long lists or texts gives those up first, so twelve answers
    with thirty groups each become twelve shorter answers and not four whole ones.
    """
    if isinstance(value, str):
        return {path: [(len(value), *at)]} if len(value) > floors[1] else {}
    found: dict[str, list[tuple[int, Any, Any]]] = {}
    if isinstance(value, dict):
        for k, v in value.items():
            for p, targets in _cuttable(v, f"{path}.{k}" if path else str(k), (value, k), floors, nested).items():
                found.setdefault(p, []).extend(targets)
    elif isinstance(value, list):
        for i, v in enumerate(value):
            for p, targets in _cuttable(v, path + "[]", (value, i), floors, True).items():
                found.setdefault(p, []).extend(targets)
        if len(value) > (floors[0] if nested else 1):
            mine = _chars(value)
            if sum(n for targets in found.values() for n, _c, _k in targets) <= mine / 2:
                return {path: [(mine, *at)]}
    return found


def fit_result(out: Any, budget: int) -> Any:
    """`out` as one tool result of at most `budget` characters, whole JSON, saying what was left out.

    The caller used to cut the text at the budget, so a long first list cost the model every key after
    it: past fifteen sources, workspace_overview arrived without its case or its detections. Works on a
    copy, because the run's cache holds the original.
    """
    if not isinstance(out, dict) or _chars(out) <= budget:
        return out
    whole = orjson.loads(orjson.dumps(out))
    full: dict[str, int] = {}
    for floors in ((5, 400), (1, 80)):
        while (over := _chars(whole) - budget) > 0:
            found = _cuttable({k: v for k, v in whole.items() if k not in ("cut", "cutNote")}, "", (None, None), floors)
            if not found:
                break
            path, targets = max(found.items(), key=lambda kv: sum(n for n, _c, _k in kv[1]))
            biggest = max(n for n, _c, _k in targets)
            left = 0
            for n, box, key in targets:
                box = whole if "." not in path and "[]" not in path else box
                value = box[key]
                full[path] = max(full.get(path, 0), len(value))
                if n > biggest / 2:
                    drop = len(value) // 2
                    if len(targets) == 1:      # no more than is needed, plus room for the note
                        drop = min(drop, int((over + (0 if "cut" in whole else 300)) * len(value) / n) + 1)
                    floor = floors[1] if isinstance(value, str) else (floors[0] if "[]" in path else 1)
                    value = value[:max(floor, len(value) - max(1, drop))]
                    box[key] = value
                left = max(left, len(value))
            unit = "characters" if isinstance(value, str) else "shown"
            whole.setdefault("cut", {})[path] = (f"first {left} of {full[path]} {unit}"
                                                 + (" at most, per item" if "[]" in path else ""))
            whole["cutNote"] = CUT_NOTE
        else:
            break
    return whole


def _hoist_common(out: dict[str, Any]) -> None:
    """State a value every row shares ONCE, in `out['common']`, instead of on each row. Lossless."""
    rows = out.get("rows") or []
    if len(rows) < 2:
        return
    common: dict[str, Any] = {}
    for k in COMMON_KEYS:
        vals = {r.get(k) for r in rows if isinstance(r, dict)}
        if len(vals) == 1 and all(k in r for r in rows):
            common[k] = next(iter(vals))
    if common:
        for r in rows:
            for k in common:
                r.pop(k, None)
        out["common"] = common


def _fit_rows(out: dict[str, Any], budget: Optional[int] = None) -> dict[str, Any]:
    """Fit a multi-event read into one tool result WITHOUT losing any of its rows.

    The RAW LINE is what a reader of these rows came for, so it is the last thing given up: first the
    redundancy goes (values every row shares are stated once; `_row` already omitted a `msg` that
    only restated the line), then the summary text, then raw is shortened to the LONGEST length that
    fits (searched, not a fixed rung), and only then does it go. Reported as "the rows came back
    without the raw lines" when the old ladder dropped raw while keeping a 300-character message
    that was the same line re-joined.
    """
    if budget is None:
        budget = row_budget()      # this call's room: the lead's window-scaled one, or a worker's
    rows = out.get("rows") or []
    _hoist_common(out)
    # Each row's untrimmed raw length, so `rawTruncated` stays exact however many times raw is cut.
    full = [(str(r.get("raw", "")), len(str(r.get("raw", ""))) + int(r.get("rawTruncated", 0) or 0))
            if "raw" in r else None for r in rows]

    def set_raw(n: int) -> None:
        for r, f in zip(rows, full):
            if f is None or "raw" not in r:
                continue
            text, whole = f
            r["raw"] = text[:n]
            cut = whole - len(r["raw"])
            if cut > 0:
                r["rawTruncated"] = cut
            else:
                r.pop("rawTruncated", None)

    note_room = [0]      # set below, once the ladder's labels are known

    def fit_raw(floor: int) -> Callable[[], None]:
        """Shorten raw to the longest uniform length (>= floor) at which the result fits."""
        def go() -> None:
            # `_shed` adds its `trimmed` note AFTER the rungs and counts it on every check, so a
            # length fitted to the whole budget fails the very next check by the note's size — and
            # the ladder then DROPPED raw from a result that had room (measured: 2.6 kB of 5.6 kB).
            room = budget - note_room[0]
            lo, hi = floor, RAW_MAX
            set_raw(lo)
            if _size(out) > room:
                return                  # even the floor does not fit: later rungs take over
            while lo < hi:
                mid = (lo + hi + 1) // 2
                set_raw(mid)
                if _size(out) <= room:
                    lo = mid
                else:
                    hi = mid - 1
            set_raw(lo)
        return go

    def clamp_raw(n: int) -> Callable[[], None]:
        def go() -> None:
            set_raw(n)
        return go

    def drop_msg_beside_raw() -> Callable[[], None]:
        """`msg` is a normalized SUMMARY of the line; where the line itself is shown, it goes first."""
        def go() -> None:
            for r in rows:
                if "raw" in r:
                    r.pop("msg", None)
        return go

    def drop(key: str) -> Callable[[], None]:
        def go() -> None:
            for r in rows:
                r.pop(key, None)
                r.pop(key + "Truncated", None)
        return go

    def thin_fields(n: int) -> Callable[[], None]:
        def go() -> None:
            for r in rows:
                if isinstance(r.get("fields"), dict):
                    r["fields"] = dict(list(r["fields"].items())[:n])
        return go

    def thin_detections(n: int) -> Callable[[], None]:
        """Keep the first n rule ids per row and say how many were dropped.

        Last on the ladder on purpose — a detection id is the most citable thing on a row. It exists at
        all because the catalogue GREW: an event that fires six rules carries six ids, and at 25 rows
        that is the difference between fitting in one tool result and having the last rows silently cut
        off the end. Never drop the key entirely: "no detections" and "detections not shown" are
        different claims about the evidence.
        """
        def go() -> None:
            for r in rows:
                d = r.get("detections")
                if isinstance(d, list) and len(d) > n:
                    r["detections"] = d[:n]
                    r["detectionsTruncated"] = len(d) - n
        return go

    def keep_identity() -> Callable[[], None]:
        """The floor of the ladder: id, timestamp, severity, source and detections, nothing else.

        A ladder that can RUN OUT is not a budget — and this one could, because the identity of 25 rows
        (id, ts, sev, source, file, host, user, a 300-character msg, and the JSON key names for all of
        them) is ~6 kB before a single log line is included. When it ran out, `_clip` took the overflow
        off the END and the last rows vanished without a word, which is the failure this whole function
        exists to prevent. So the last step gives up everything that is not needed to CITE the row and
        go and read it. It is a real loss, and it is stated in `trimmed` — but a row the model can
        still open beats a row it never saw.
        """
        keep = ("id", "ts", "sev", "source", "detections", "detectionsTruncated", "inCase")
        def go() -> None:
            for r in rows:
                for k in [k for k in r if k not in keep]:
                    r.pop(k, None)
        return go

    def clamp_msg(n: int) -> Callable[[], None]:
        def go() -> None:
            for r in rows:
                if len(str(r.get("msg", ""))) > n:
                    r["msg"] = str(r["msg"])[:n]
        return go

    # The last three steps exist because the BASE row grew: `msg` is capped at 300 characters and the
    # detection list is as long as the number of rules that fired, so 25 rows of ordinary events can
    # exceed the budget with raw, fields and entities ALREADY dropped — and then the ladder ran out and
    # `_clip` cut the last rows off the end without a word, which is the exact failure this exists to
    # prevent. `msg` is a normalized summary and goes before `raw`; a detection id is the most citable
    # thing on a row, so it is trimmed last and never removed (an empty list would say "nothing fired").
    # Say how to get the lines WHOLE, with a number: "ask for fewer" left the agent guessing, and it
    # answered by switching tools rather than by asking for a smaller batch. Estimated from the rows
    # as they are NOW (full raw), and put into `why` rather than appended afterwards, because `_shed`
    # measures `why` on every pass — a sentence added after it would overshoot the budget it fitted.
    why = "to keep every row you asked for inside one tool result."
    if rows and any(f is not None for f in full):
        head = _size({k: v for k, v in out.items() if k != "rows"})
        per_row = (_size(out) - head) / len(rows)
        fits = int((budget - head) // max(1.0, per_row))
        if 0 < fits < len(rows):
            why += (f" To read the raw lines whole, ask for about {fits} ids at a time "
                    "(get_events), or a smaller limit.")
        else:
            why += " Ask for fewer ids, or a smaller limit, to read each line in full."
    # RAW LAST. The order used to drop raw while a 300-character `msg` survived, and on a delimited
    # log that msg is the same cells re-joined — the one part of the row the caller asked for was
    # given up to keep a copy of it.
    ladder = [
        ("shorter messages", clamp_msg(120)),
        ("fewer parsed fields", thin_fields(4)),
        ("entities dropped", drop("entities")),
        ("raw lines shortened to fit", fit_raw(RAW_FLOOR)),
        ("parsed fields dropped", drop("fields")),
        ("messages dropped where the raw line is shown", drop_msg_beside_raw()),
        ("raw lines shortened further", fit_raw(40)),
        ("fewer detection ids per row", thin_detections(2)),
        ("raw lines dropped", drop("raw")),
        ("shorter messages again", clamp_msg(80)),
        ("everything but the identity of each row", keep_identity()),
    ]
    # The note's worst case (every label), reserved for `fit_raw` — over by the labels never applied,
    # a few dozen bytes; under would drop raw from a result that had room for it.
    note_room[0] = _size({"trimmed": ", ".join(lbl for lbl, _ in ladder) + " — " + why})
    return _shed(out, budget, ladder, why)


def _restates(msg: str, raw: str) -> bool:
    """True when every word of `msg` appears in `raw` — the message adds nothing the line lacks."""
    words = msg.split()
    return bool(words) and bool(raw) and all(w in raw for w in words)


def _row(r: dict[str, Any], want: set[str] = frozenset(), raw_cap: int = 400,
         field_cap: int = 30) -> dict[str, Any]:
    """One event as the agent reads it: the identity every read tool returns, plus what `include` asked
    for. ONE implementation for search_events / get_events / sample_events, so the three can never drift
    into describing the same event differently. `r` is an API row (Store.stamp_membership / model_dump).
    """
    out: dict[str, Any] = {
        "id": r["id"], "ts": r["ts"], "sev": r["sev"], "source": r["source"], "file": r["file"],
        "host": r.get("host") or "", "user": r.get("user") or "", "msg": _s(r.get("msg"), 300),
        "detections": [d["id"] if isinstance(d, dict) else d.id for d in (r.get("detections") or [])],
        "inCase": bool(r.get("inCase"))}
    if "raw" in want:
        full = str(r.get("raw") or "")
        out["raw"] = full[:raw_cap]
        if len(full) > raw_cap:
            out["rawTruncated"] = len(full) - raw_cap
        # A message that only RESTATES the line (a delimited row's cells re-joined, a syslog body) is
        # the same evidence twice, and it was paid for out of the room the line itself needed. Omitted
        # only when every one of its words is in the raw line, so nothing it says is lost.
        if _restates(str(r.get("msg") or ""), full):
            out.pop("msg", None)
    if "fields" in want:
        f = r.get("fields") or {}
        out["fields"] = {k: _s(v, 120) for k, v in list(f.items())[:field_cap]}
        if len(f) > field_cap:
            out["fieldsTruncated"] = len(f) - field_cap
    if "entities" in want:
        out["entities"] = list(r.get("entities") or [])[:20]
    return out


def _store():
    from ..store import STORE
    return STORE


def _require_case(what: str, ctx: RunContext) -> None:
    """Refuse a case-scoped write when there is no case, or when it would land in somebody else's.

    Creating one is an EXPLICIT tool call (create_case). A write that quietly conjured a case would
    make `Case.pending` a lie and leave a case on disk the analyst never asked for.
    """
    store = _store()
    if store.pending:
        raise ToolError(f"there is no active case, so {what} cannot be stored. "
                        "Call create_case(name=…) first if the investigation warrants one.")
    if ctx.case_id and ctx.case_id != store.case_id:
        raise ToolError(f"{what} was NOT stored: this run has been recording in {ctx.case_id}, and the analyst "
                        f"has since opened {store.case_id} ({store.name!r}). Call activate_case with "
                        f"{ctx.case_id} to go back to it, or with {store.case_id} to record there from now on.")
    ctx.case_id = store.case_id


def verify_event_ids(ids: list[str]) -> list[str]:
    """Return the ids that are NOT real events in the workspace pool."""
    store = _store()
    return [i for i in ids if store.event(i) is None]


def _cited(args: dict[str, Any], text: str, what: str, how: str) -> list[str]:
    """The event ids backing a write — from `citedEventIds`, or from the ids written in the text itself.

    The rule that every finding must be traceable is not negotiable, but WHERE the analyst-visible
    citation lives is. A model that writes "every one of the 64 events, e.g. `l6e2c94f91078ed`" into the
    note and forgets the parameter has cited its evidence; refusing that call outright cost the analyst
    a whole round trip and, measured on their own run, several more as the model retried. So the ids in
    the prose are adopted — VERIFIED against the pool exactly like the parameter, so a fabricated id is
    still refused and still named. An empty result is still a refusal: a finding with no evidence must
    not go in the case file.
    """
    ids = _ids(args, "citedEventIds")
    if ids:
        _check_citations(ids, what)
        return ids
    store = _store()
    found = [v for v in eventids.find(text or "") if store.event(v) is not None][:MAX_CITED]
    if found:
        return found
    raise ToolError(
        f"citedEventIds is required: {what} with no evidence cannot go in the case file. Pass the event "
        f"ids you actually saw (from search_events / sample_events / entity_profile / get_events) in "
        f"citedEventIds — {how}. Ids written in the text are used when the parameter is missing, but only "
        f"if they are real ids from this workspace.")


def _check_citations(ids: list[str], what: str) -> None:
    unknown = verify_event_ids(ids)
    if unknown:
        raise ToolError(
            f"refusing to save {what}: these cited event ids do not exist in this workspace: "
            f"{', '.join(unknown[:10])}. Cite only ids returned by search_events / get_event / "
            f"get_timeline, verbatim, and try again.")


def _budget(ctx: RunContext) -> None:
    if ctx.writes >= ctx.max_writes:
        raise ToolError(f"this run has already made {ctx.writes} changes, which is the per-run limit. "
                        "Summarise what you found instead of writing more.")


# ------------------------------------------------- waiting for a derived structure, with a deadline
# The entity graph, the correlation analysis and the anomaly roll-up are O(the whole pool) to build:
# CLAUDE.md's own table puts a graph build at 55 s parallel / 187 s serial at 1.2 M events, and the
# analyst's pool is 11.4 M. Calling the BLOCKING accessor from a tool handler therefore parks the run
# — and, because the build contends `STORE.lock`, stalls ingest and `/api/library` with it.
#
# CLAUDE.md is right that an agent cannot poll a `building` status and that an empty list would make it
# report "no detections fired". The answer is not the blocking accessor, and it is not an empty result
# either: it is a BOUNDED wait on the non-blocking accessor (which starts the background build), with a
# refusal that says exactly what is still building, how far along it is, and what to call instead. A
# ToolError is data the model can act on; a run that never returns is not.
def _await_derived(ctx: RunContext, what: str, ready: Callable[[], Any],
                   status: Callable[[], dict[str, Any]], alternative: str) -> Any:
    """Poll a `derived.AsyncCache` accessor until it has a value, the analyst stops, or time runs out."""
    v = ready()
    if v is not None:
        return v
    st = status() or {}
    note = st.get("note")
    if note:
        # Paused, not building: `Store.derived_builds_paused()` refuses to start a build while the pool
        # is loading or the enrichment queue is working. Waiting would be waiting for nothing.
        raise ToolError(f"the {what} is not built and cannot be built right now — Iris is {note}. "
                        f"{alternative}")
    budget = min(float(derived_wait_seconds()), ctx.remaining())
    until = time.monotonic() + budget
    while time.monotonic() < until:
        ctx.check(f"waiting for the {what}")
        time.sleep(DERIVED_POLL)
        v = ready()
        if v is not None:
            return v
    st = status() or {}
    pct = st.get("pct")
    where = f" (it is {pct:.0f}% built)" if isinstance(pct, (int, float)) and st.get("state") == "building" else ""
    raise ToolError(
        f"the {what} is still building after {int(budget)}s{where} and this workspace is large enough "
        f"that it may take minutes. This is NOT an empty result — do not report it as an absence of "
        f"evidence. {alternative}")


GRAPH_ALTERNATIVE = ("Answer from the search index instead: entity_profile(value=…) gives the exact "
                     "counts, the time window, the breakdown by source/host/user/severity and citable "
                     "log lines for one entity without the graph, and search_events / aggregate_events "
                     "answer the rest. Retry the graph later in the run if relations are essential.")


def _graph(ctx: RunContext, scope: str):
    """The entity graph for `scope`, waiting a BOUNDED time for a background build. Never blocks forever.

    Used by every tool whose answer genuinely requires the graph (the relations are the answer).
    `entity_profile` deliberately does NOT use this — it omits the relations and says so, because the
    rest of its answer needs no graph at all and it is the first tool the prompt sends the model to.
    """
    store = _store()
    return _await_derived(ctx, "entity graph",
                          lambda: store.graph_v2_ready(scope),
                          lambda: store.graph_status(scope),
                          GRAPH_ALTERNATIVE)


def _analysis(ctx: RunContext, scope: str) -> dict[str, Any]:
    store = _store()
    return _await_derived(ctx, "correlation analysis",
                          lambda: store.analysis_ready(scope),
                          lambda: store.analysis_status(scope),
                          "Build the timeline yourself instead: search_events / events_over_time over "
                          "the entity or query you care about, then add_events_to_case + "
                          "annotate_case_events. That needs no correlation pass.")


def _anomalies(ctx: RunContext) -> list[Any]:
    from .. import anomalies
    return _await_derived(ctx, "detection roll-up",
                          anomalies.ready, anomalies.status,
                          "search_events with `sev:critical OR sev:high` reaches detection-bearing "
                          "events directly, and list_detection_rules says which rules exist at all.")


# ------------------------------------------------------- the query language, used correctly
# app/query.py is deliberately FORGIVING: an unbalanced quote or a dangling AND does not raise, it just
# parses to something that matches nothing. For a human at the search box that is the right trade — for
# an agent it is a trap, because "0 matches" from a broken query is indistinguishable from "this is not
# in the logs", and that is precisely how an analyst gets told something is absent when it is present.
# So the tool layer screens the query first and refuses with a corrected example.
def validate_query(q: str) -> str:
    s = (q or "").strip()
    if not s:
        return ""
    quotes = depth = 0
    esc = False
    for ch in s:
        if esc:
            esc = False
            continue
        if ch == "\\":
            esc = True
        elif ch == '"':
            quotes += 1
        elif quotes % 2 == 0 and ch == "(":
            depth += 1
        elif quotes % 2 == 0 and ch == ")":
            depth -= 1
            if depth < 0:
                raise ToolError(f"unbalanced ')' in the query {s!r}. {DSL_HELP}")
    if quotes % 2:
        raise ToolError(f'unbalanced double quote in the query {s!r} — every phrase needs a closing ". {DSL_HELP}')
    if depth:
        raise ToolError(f"unclosed '(' in the query {s!r}. {DSL_HELP}")
    words = s.split()
    if words and words[-1].upper() in ("AND", "OR", "NOT"):
        raise ToolError(f"the query {s!r} ends with {words[-1].upper()} and has no right-hand term. {DSL_HELP}")
    for w in words:
        if w.upper() in ("AND", "OR"):
            continue
        # `user:` with nothing after it matches every event that has the field at all, which is almost
        # never what was meant — and silently so.
        if w.endswith(":") and not w.endswith("\\:") and len(w) > 1:
            raise ToolError(f"the term {w!r} has a field but no value. Write `{w}<value>`, or escape the "
                            f"colon as `{w[:-1]}\\:` to search for the literal text. {DSL_HELP}")
    return s


def _query(args: dict[str, Any]) -> str:
    """The query, checked. One too long is refused: cut short it is a different question."""
    q = str(args.get("query") or "")
    if len(q) > QUERY_MAX:
        raise ToolError(f"the query is too long ({len(q):,} characters, the limit is {QUERY_MAX:,}). Split it "
                        "into several calls; batch_query takes up to twelve at once.")
    return validate_query(q)


def _sources(args: dict[str, Any]) -> str:
    """The `sources` filter, with every entry known to exist.

    The filter matches a source id, a file name or a parser label, and an entry that is none of those
    matches nothing: "0 events" would then be a statement about a typing mistake, not about the logs.
    """
    from .. import search as search_engine
    wanted = [x.strip() for x in str(args.get("sources") or "").split(",") if x.strip()]
    if not wanted:
        return ""
    store = _store()
    with store.lock:
        srcs = list(store.sources.items())
        events, ts, version = store.events, store.ts, store.version
    known = {sid for sid, _s_ in srcs} | {s.file for _sid, s in srcs}
    bad = [x for x in wanted if x not in known and not search_engine.search(
        events, ts, version, "", 0, len(events), {x}, set(), 0, 1)["total"]]
    if bad:
        have = ", ".join(f"{sid} ({s.file})" for sid, s in srcs[:20])
        raise ToolError(f"no source called {', '.join(map(repr, bad[:5]))}. `sources` takes source ids; the "
                        f"sources here are: {have or 'none'}" + (" ..." if len(srcs) > 20 else "") + ".")
    return ",".join(wanted)


def _window(args: dict[str, Any]) -> tuple[Optional[str], Optional[str]]:
    """The `from`/`to` bounds. One that does not parse is refused: ignored, it answers for all time."""
    from ..normalize import parse_ts
    got: list[Optional[str]] = []
    at = []
    for key in ("from", "to"):
        v = str(args.get(key) or "").strip()
        dt = parse_ts(v) if v else None
        if v and dt is None:
            raise ToolError(f"{key}={v!r} is not a time Iris can read. Use ISO-8601 UTC, e.g. "
                            "2026-08-21T10:14:00Z (workspace_overview gives the window of the logs).")
        got.append(v or None)
        at.append(dt)
    if at[0] and at[1] and at[1] < at[0]:
        raise ToolError(f"to={got[1]} is before from={got[0]}, so the window is empty. Swap them.")
    return got[0], got[1]


def _filters(args: dict[str, Any]) -> tuple:
    """(events, ts, version, lo, hi, src_set, sev_set) for the same filter set GET /api/events takes.

    Goes through the events router's own resolver so an aggregation and a search of the same query can
    never disagree about what "the result set" is.
    """
    from ..routers.events import _search_filters
    frm, to = _window(args)
    return call_route(_search_filters, sources=_sources(args), sev=_s(args.get("sev"), 100),
                      from_=frm, to=to, scope=_scope(args))


def _uninterpreted_sources() -> list[dict[str, Any]]:
    """Sources still in phase 1 — raw lines, no parsed fields and no extracted entities.

    Load-bearing for COVERAGE. `entity:"x"` and `field:value` can only match what phase 2 extracted, so
    on a raw-first workspace they answer over a SUBSET of the pool. The analyst reported it exactly:
    *"the assistant is not including all log sources in its investigation, only enriched data is being
    searched against."* Free text still reaches every raw line, so the evidence is all there — what was
    missing is any signal that the two query forms cover different amounts of it.
    """
    store = _store()
    out: list[dict[str, Any]] = []
    try:
        for src in store.sources.values():
            if str(getattr(src, "enrich", "") or "") in ("raw", "queued", "enriching", "skipped", "error"):
                out.append({"sourceId": src.id, "file": src.file, "events": int(src.events or 0),
                            "state": str(getattr(src, "enrich", "") or "raw")})
    except Exception:  # noqa: BLE001 — coverage reporting must never sink a tool call
        return []
    return sorted(out, key=lambda r: -r["events"])


def _matching(args: dict[str, Any], *, cap: int = 0, positions: bool = False,
              count: bool = True) -> dict[str, Any]:
    """Every event matching the query — the backend does the work, the model never counts rows itself.

    `search_engine.search` is the same code path the search screen uses (vector/CUDA index when the pool
    is big enough, exact predicate confirmation), so an aggregate is exact, not sampled.

    `cap` returns only the first `cap` rows. The engine then stops counting 10,000 matches past them and
    reports a floor, so the total is counted out here: these tools promise the model exact numbers.
    Where that is not worth it (`count=False`, or a scan too long for one call) `totalExact` stays False
    and `_floor` says so next to the number.
    """
    from .. import search as search_engine
    q = _query(args)
    events, ts, version, lo, hi, src_set, sev_set = _filters(args)

    def run(limit: int) -> dict[str, Any]:
        return search_engine.search(events, ts, version, q, lo, hi, src_set, sev_set, 0, limit, desc=False,
                                    whole_pool=_scope(args) != "case", positions=positions)

    everything = max(1, len(events))
    res = run(cap or everything)
    if cap and count and not res.get("totalExact", True) and (
            (res.get("index") or {}).get("used") or len(events) <= RECOUNT_SCAN_MAX):
        full = run(everything)
        res["total"], res["totalExact"] = full["total"], True
        res["tookMs"] = round((res.get("tookMs") or 0) + (full.get("tookMs") or 0), 1)
    if positions:
        # The epoch array of the SAME snapshot the positions index - see `_epochs_of`.
        res["ts"] = ts
    return res


def _floor(res: dict[str, Any]) -> dict[str, Any]:
    """What to print beside a total that is only a lower bound; nothing when it is exact."""
    if res.get("totalExact", True):
        return {}
    return {"atLeast": True,
            "totalNote": f"at least {res['total']:,}: counting stopped there because the search index is not "
                         "ready and the full count would take too long. Ask again later for the exact number."}


# ------------------------------------------------------- what fields each source actually carries
# A model on a local gateway pays ~30 s per turn, and the most common waste measured in real runs is
# the turn spent DISCOVERING field names (`srcip` vs `src_ip` vs `SourceIP`) — or worse, the turn that
# guesses, gets 0, and reads 0 as "not in the logs". The catalogue below answers "which parsed fields
# does each source carry, and what does a value look like" from a bounded STRIDE SAMPLE of the pool:
# O(sample), never O(pool), memoised per store version. It is a sample and every consumer says so —
# it feeds orientation (build_context, workspace_overview) and the zero-result hint, never a count.
CATALOG_SAMPLE = 20_000          # events visited per catalogue build, spread evenly over the pool
_CATALOG_SMALL_SOURCE_ROWS = 40  # rows read (via the index) for a source the stride sample missed
_catalog_memo: dict[str, Any] = {"key": None, "value": None}

# Fields the DSL resolves itself (query._field_pred) — never "unknown", whatever the parsed fields say.
_DSL_FIXED = frozenset({"sev", "source", "host", "user", "file", "id", "msg", "raw", "_ip", "_entity",
                        "detection", "rule", "sigma", "ts", "severity", "level", "src", "parser", "hostname",
                        "username", "message", "text", "ip", "entity"})


def _fold_rows_into(per: dict[str, dict[str, list]], rows: Any) -> None:
    for e in rows:
        f = e.fields
        if not f:
            continue
        d = per.setdefault(e.sourceId, {})
        for k, v in f.items():
            slot = d.get(k)
            if slot is None:
                d[k] = [1, v if isinstance(v, str) else str(v)]
            else:
                slot[0] += 1
                if not slot[1] and v not in (None, ""):
                    slot[1] = v if isinstance(v, str) else str(v)


from ..query import FIELD_ALIASES  # noqa: E402 — the DSL's own names; never re-declared here


def field_catalog() -> dict[str, list[tuple[str, int, str]]]:
    """{sourceId: [(field, events in the sample carrying it, an example value)]}, commonest first.

    Stride-sampled (`CATALOG_SAMPLE` events evenly over the pool), so a source smaller than the stride
    can be missed; those are topped up with a few rows read through the search INDEX when it is ready
    (an exact source mask, no pool walk) and otherwise simply absent — a caller must never present
    this as a complete field list. Memoised per (store version, pool length).
    """
    store = _store()
    evs = store.events
    n = len(evs)
    # The store INSTANCE is part of the key: a fresh store (clear-all re-init, tests) restarts its
    # version counter, and (version, n) alone then served one pool's field list for another.
    key = (id(store), getattr(store, "version", None), n)
    if _catalog_memo["key"] == key and _catalog_memo["value"] is not None:
        return _catalog_memo["value"]
    per: dict[str, dict[str, list]] = {}
    step = max(1, n // CATALOG_SAMPLE)
    try:
        _fold_rows_into(per, (evs[i] for i in range(0, n, step)))
    except IndexError:              # the pool was swapped under us — a sample is best effort
        pass
    # Sources the stride stepped over: only through a READY index (never a scan of the pool).
    try:
        from .. import search as search_engine
        missed = [s for s in store.sources.values()
                  if s.id not in per and str(getattr(s, "enrich", "") or "enriched") == "enriched"
                  and int(s.events or 0) > 0]
        if missed and search_engine.index_ready(evs, store.ts, store.version) is not None:
            for s in missed[:50]:
                res = search_engine.search(evs, store.ts, store.version, "", 0, len(evs), {s.id}, set(), 0,
                                           _CATALOG_SMALL_SOURCE_ROWS, desc=False, whole_pool=True)
                _fold_rows_into(per, res.get("rows") or [])
    except Exception:  # noqa: BLE001 — orientation data is best effort
        pass
    out = {sid: sorted(((k, c, _s(ex, 60)) for k, (c, ex) in d.items()), key=lambda r: (-r[1], r[0]))
           for sid, d in per.items()}
    _catalog_memo.update(key=key, value=out)
    return out


def source_fields_text(sid: str, max_fields: int = 14, ex_chars: int = 22,
                       catalog: Optional[dict] = None) -> str:
    """`src_ip=10.0.3.4, dst_port=443, …` for one source, commonest first — '' when none were sampled.

    The example value is what makes the field usable on turn one: it shows the CASING
    (`log_subtype=Denied`, not `denied`), the format (`443` vs `https`) and whether a timestamp field
    is epoch or ISO, which a bare name cannot.
    """
    cat = catalog if catalog is not None else field_catalog()
    rows = cat.get(sid) or []
    parts = []
    for k, _c, ex in rows[:max_fields]:
        ex = (ex or "").replace("\n", " ").strip()
        if len(ex) > ex_chars:
            ex = ex[:ex_chars - 1] + "…"
        # A field whose name is a DSL alias (`src` -> source:, `level` -> sev:, `ip` -> any address)
        # cannot be queried as itself — `src:1.2.3.4` asks for a SOURCE of that name. Say so, or the
        # one example that looks most usable is the one query that silently answers 0.
        alias = FIELD_ALIASES.get(k.lower())
        tag = f" [{k}: means {alias.lstrip('_')}:]" if alias and alias != k.lower() else ""
        parts.append((f"{k}={ex}" if ex else k) + tag)
    more = len(rows) - len(parts)
    return ", ".join(parts) + (f" (+{more} more)" if more > 0 else "")


def _norm_field(name: str) -> str:
    return re.sub(r"[\s_.\-]", "", name.lower())


def suggest_fields(name: str, catalog: Optional[dict] = None, n: int = 4) -> list[str]:
    """Known parsed field names closest to `name`: same letters once case/_/./- are ignored first
    (`srcip` -> `src_ip`), then one containing the other, then difflib's close matches."""
    import difflib
    cat = catalog if catalog is not None else field_catalog()
    names: dict[str, int] = {}
    for rows in cat.values():
        for k, c, _ex in rows:
            names[k] = names.get(k, 0) + c
    want = _norm_field(name)
    if not want:
        return []
    by_norm: dict[str, list[str]] = {}
    for k in names:
        by_norm.setdefault(_norm_field(k), []).append(k)
    out: list[str] = list(by_norm.get(want, []))
    if len(want) >= 2:
        out += [k for k in sorted(names, key=lambda k: -names[k])
                if k not in out and (want in _norm_field(k) or (len(_norm_field(k)) >= 3 and _norm_field(k) in want))]
    for m in difflib.get_close_matches(want, list(by_norm), n=n, cutoff=0.6):
        out += [k for k in by_norm[m] if k not in out]
    return out[:n]


def _known_field(name: str, catalog: dict) -> bool:
    low = name.lower()
    return any(k.lower() == low for rows in catalog.values() for k, _c, _e in rows)


def _field_atoms(q: str) -> list[tuple[str, str]]:
    """(field, value) for every non-builtin `field:value` term in the query, in order."""
    from ..query import atom_parts, parse_query
    out: list[tuple[str, str]] = []

    def walk(node: Any) -> None:
        if node.kind == "atom" and node.tok is not None:
            f, v = atom_parts(node.tok)
            if f is not None and f not in _DSL_FIXED:
                out.append((f, v))
        for ch in node.children:
            walk(ch)
    try:
        walk(parse_query(q))
    except Exception:  # noqa: BLE001
        return []
    return out


def explain_zero(args: dict[str, Any]) -> Optional[dict[str, Any]]:
    """WHY a query matched nothing, and the query that would work — or None when there is nothing to add.

    A 0 from a structured query has three different causes with three different fixes, and a model that
    cannot tell them apart concludes "not in the logs": (1) no source has a parsed field of that name
    (a guessed spelling — suggest the real one); (2) the field exists but the value is written
    differently — say how often the value occurs as FREE TEXT, with the same filters; (3) the value
    lives only in RAW sources, which carry no parsed fields at all. Only ever computed for a 0, and every
    count it reports is an exact search, never the sample.
    """
    atoms = _field_atoms(str(args.get("query") or ""))[:3]
    if not atoms:
        return None
    cat = field_catalog()
    items: list[dict[str, Any]] = []
    for f, v in atoms:
        item: dict[str, Any] = {"term": f"{f}:{v}"}
        if not _known_field(f, cat):
            item["problem"] = f"no source's parsed fields include `{f}` (checked on a sample of every source)"
            sug = suggest_fields(f, cat)
            if sug:
                item["didYouMean"] = sug
        vv = v.replace("*", "").strip()
        if vv:
            try:
                ft = _matching({**args, "query": _phrase(vv)}, cap=1)
                item["freeTextMatches"] = ft["total"]
                if ft["total"]:
                    item["tryFreeText"] = _phrase(vv)
                kv = _matching({**args, "query": _phrase(f"{f}={vv}")}, cap=1)
                if kv["total"]:
                    item["rawKeyValueMatches"] = kv["total"]
                    item["tryRawKeyValue"] = _phrase(f"{f}={vv}")
                if _floor(ft) or _floor(kv):
                    item["atLeast"] = True
            except ToolError:
                pass
        items.append(item)
    out: dict[str, Any] = {"terms": items}
    raw = _uninterpreted_sources()
    if raw:
        out["rawSources"] = [r["file"] for r in raw][:8]
    out["note"] = ("0 from a field:value query is NOT evidence of absence until these are ruled out: a "
                   "wrong field name (didYouMean), a value written differently (freeTextMatches > 0 means "
                   "the text IS in the logs — run tryFreeText), or raw sources that no field query can "
                   "reach (rawSources).")
    return out


# `key=value` / `key="quoted value"` inside a RAW line: how firewall (iptables/UFW), Cisco ASA, Fortinet,
# CEF-ish and many app logs carry their structure before (or without) a parser splitting it out.
def _raw_kv_regex(field: str) -> "re.Pattern[str]":
    return re.compile(r'(?<![\w.\-])' + re.escape(field) + r'=(?:"([^"]*)"|([^\s,;"]+))', re.I)


def _raw_kv_column(field: str) -> Callable[[list[Any]], tuple[list[Any], None]]:
    """The `field=value` text in each event's RAW line; the first occurrence in a line is the one read."""
    find = _raw_kv_regex(field).search
    literal = field.lower() + "="

    def column(events: list[Any]) -> tuple[list[Any], None]:
        out: list[Any] = []
        for e in events:
            raw = e.raw or ""
            # the regex tries every position of every line; most lines do not even hold the literal
            m = find(raw) if literal in raw.lower() or not raw.isascii() else None
            out.append((m.group(1) if m.group(1) is not None else m.group(2)) if m else None)
        return out, None
    return column


def _grouped(rows: list[Any], field: str, top: int, *, need_span: bool) -> dict[str, Any]:
    """The `top` groups, with the two fallbacks a model needs: raw `key=value` text when the field is not
    parsed, and a did-you-mean when it is neither. `need_span` keeps first/last per group."""
    t = _tally(rows, _column(field), span=need_span)
    out: dict[str, Any] = {}
    if rows and t["missing"] == len(rows) and field not in _GROUP_FIXED:
        kv = _tally(rows, _raw_kv_column(field), span=need_span)
        if kv["counts"]:
            t = kv
            out["groupedFrom"] = (f"raw text: no matched event has a PARSED field `{field}`, so the groups "
                                  f"are the `{field}=value` pairs written in the log lines themselves "
                                  "(exact over every match; the first occurrence per line)")
        else:
            sug = suggest_fields(field)
            out["fieldHint"] = (f"none of the {len(rows):,} matched events carries a field `{field}` (parsed, "
                                f"or as `{field}=value` in the raw line)"
                                + (f". Known fields with a similar name: {', '.join(sug)}" if sug else
                                   ". Call list_event_fields with the same query to see the real names"))
    return {"groups": _group_rows(t, top, need_span), "distinct": len(t["counts"]), "missing": t["missing"], **out}


_COUNT_ATTRS = frozenset({"source", "sourceId", "file", "host", "user", "sev"})
_GROUP_FIXED = _COUNT_ATTRS | {"detection", "entity"}
_TALLY_CHUNK = 50_000        # events read at once: a pool of millions never holds every value of a column


def _column(field: str) -> Callable[[list[Any]], tuple[list[Any], Optional[list[Any]]]]:
    """A reader of one column: events -> (their values, and for a many-valued column each event's list)."""
    if field in _COUNT_ATTRS:
        attr = attrgetter(field)
        return lambda events: (list(map(attr, events)), None)
    if field in ("detection", "entity"):
        many = attrgetter("detections" if field == "detection" else "entities")

        def column(events: list[Any]) -> tuple[list[Any], list[Any]]:
            lists = list(map(many, events))
            flat = chain.from_iterable(lists)
            return list(map(attrgetter("id"), flat) if field == "detection" else flat), lists
        return column
    parsed, get = attrgetter("fields"), methodcaller("get", field)
    return lambda events: (list(map(get, map(parsed, events))), None)


def _tally(rows: list[Any], column: Callable[[list[Any]], tuple[list[Any], Optional[list[Any]]]],
           span: bool = False) -> dict[str, Any]:
    """{counts: value -> events, missing: events with no value, first/last: value -> timestamp}.

    One implementation for every tool that counts, so two of them can never disagree. `rows` are in
    pool order - by timestamp, unstamped events last - so a group's first and last timestamp are those
    of the first and the last stamped event that carries the value, and need no comparison. Everything
    per event happens inside dict and Counter, in C; the Python is per chunk.
    """
    counts: Counter = Counter()
    first: dict[Any, str] = {}
    last: dict[Any, str] = {}
    missing, many = 0, False
    for a in range(0, len(rows), _TALLY_CHUNK):
        events = rows[a:a + _TALLY_CHUNK]
        values, lists = column(events)
        counts.update(values)
        if lists is not None:
            many = True
            missing += len(events) - sum(map(any, lists))
        if not span or not values:
            continue
        ts: Any = list(map(attrgetter("ts"), events))
        if lists is not None:
            ts = list(chain.from_iterable(map(repeat, ts, map(len, lists))))
        if not ts[-1]:
            stamped = [(v, t) for v, t in zip(values, ts) if t]
            values, ts = [v for v, _t in stamped], [t for _v, t in stamped]
        latest = dict(zip(values, ts))
        last.update(latest)
        new = latest.keys() - first.keys()
        if len(new) <= 16:
            for v in new:
                first[v] = ts[values.index(v)]
        else:
            deque(map(first.setdefault, values, ts), maxlen=0)
    none = counts.pop(None, 0) + counts.pop("", 0)
    for v in [v for v in counts if not isinstance(v, str)]:      # an int a parser left in, beside its text
        s = str(v)
        counts[s] += counts.pop(v)
        if v in last:
            first[s], last[s] = min(first.pop(v), first.get(s, "~")), max(last.pop(v), last.get(s, ""))
    return {"counts": counts, "first": first, "last": last, "missing": missing if many else none}


def _group_rows(t: dict[str, Any], top: int, span: bool) -> list[dict[str, Any]]:
    from ..routers.events import _top_values
    return [{"value": _s(v, 200), "count": n,
             **({"first": t["first"].get(v, ""), "last": t["last"].get(v, "")} if span else {})}
            for v, n in _top_values(t["counts"], top)]


def _aggregate(rows: list[Any], field: str, top: int = 0) -> tuple[list[dict[str, Any]], int, int]:
    """(groups by count desc then value, distinct group count, events with no value for the field)."""
    t = _tally(rows, _column(field), span=True)
    return _group_rows(t, top or len(t["counts"]), True), len(t["counts"]), t["missing"]


def _count_by(rows: list[Any], field: str, top: int = 0) -> tuple[list[tuple[str, int]], int]:
    """`_aggregate` without the timestamps: ([(value, events)], how many distinct values there are)."""
    from ..routers.events import _top_values
    counts = _tally(rows, _column(field))["counts"]
    return [(_s(v, 200), n) for v, n in _top_values(counts, top or len(counts))], len(counts)


def _cost(res: dict[str, Any]) -> dict[str, Any]:
    return {"engine": res.get("engine"), "tookMs": res.get("tookMs")}


# ================================================================== READ tools
@tool("search_events",
      "Retrieve individual matching events so you can READ them. Pass include='raw,fields' to get the "
      "original log lines and parsed fields in the SAME call — do not search and then fetch the hits one "
      "by one. Do NOT use it to count or to work out which logs something appears in: it returns at most "
      "50 rows and counting them yourself will be wrong; use aggregate_events / count_events for that. "
      + DSL_HELP,
      {"query": {"type": "string", "description": "DSL query; empty string matches everything"},
       "include": {"type": "string",
                   "description": "comma-separated extras to return per row: raw (the original log line), "
                                  "fields (parsed fields), entities. Omit for identity + message only."},
       "limit": {"type": "integer", "description": "rows to return, 1-50 (default 20)"},
       "offset": {"type": "integer", "description": "skip this many matches before returning rows"},
       "sources": {"type": "string", "description": "comma-separated source ids to restrict to"},
       "sev": {"type": "string", "description": "comma-separated severities: critical,high,medium,low,info"},
       "from": {"type": "string", "description": "ISO-8601 UTC lower bound on the timestamp"},
       "to": {"type": "string", "description": "ISO-8601 UTC upper bound on the timestamp"},
       "scope": {"type": "string", "enum": ["all", "case"], "description": "'all' = everything ingested (default), 'case' = the curated case set only"},
       "sort": {"type": "string", "enum": ["ts_asc", "ts_desc"], "description": "chronological or newest-first (default ts_asc)"}},
      ["query"])
def _search_events(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    from ..routers.events import list_events
    q = _query(args)
    limit = _int(args, "limit", 20, 1, MAX_ROWS)
    want = _include(args)
    frm, to = _window(args)
    res = call_route(list_events, q=q, sources=_sources(args), sev=_s(args.get("sev"), 100), from_=frm,
                     to=to, limit=limit, offset=_int(args, "offset", 0, 0, 1 << 40),
                     scope=_scope(args), sort="ts_desc" if str(args.get("sort")) == "ts_desc" else "ts_asc")
    if not res.get("totalExact", True):
        res = {**res, **{k: v for k, v in _matching(args, cap=1).items() if k in ("total", "totalExact")}}
    rows = res["rows"]
    raw_cap, field_cap = _detail_caps(len(rows))
    out = {"total": res["total"], **_floor(res), "returned": len(rows), "engine": res.get("engine"),
           "tookMs": res.get("tookMs"),
           "rows": [_row(r, want, raw_cap, field_cap) for r in rows]}
    if not res["total"]:
        hint = explain_zero(args)
        if hint:
            out["zeroHint"] = hint
    if res["total"] > len(rows):
        out["note"] = (f"{res['total']:,} events match but only {len(rows)} are shown. Do not infer counts or "
                       "coverage from these rows — call aggregate_events to get exact per-source counts.")
    if not want:
        out["hint"] = ("these rows carry identity and the normalized message only. If you need the original "
                       "log lines or the parsed fields, re-run this search with include='raw,fields' rather "
                       "than fetching the hits one at a time.")
    return _fit_rows(out)


@tool("checkpoint",
      "Save a progress CHECKPOINT. Iris keeps it outside the conversation and gives it back after every "
      "context fold, restart and follow-up, so finished work is never redone. Call it whenever you finish "
      "a line of enquiry, in the same reply as your next calls. It writes nothing to the case.",
      {"done": {"type": "array", "items": {"type": "string"},
                "description": "lines of enquiry now FINISHED, each with its result and numbers "
                               "('10.0.0.9: 412 failed logons, 3 accounts, ruled out as scanner')"},
       "next": {"type": "array", "items": {"type": "string"},
                "description": "what you will do next, in order"},
       "established": {"type": "string", "description": "the conclusion so far, in one or two sentences"}})
def _checkpoint(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    led = getattr(ctx, "ledger", None)
    if led is None:
        # MCP or a direct call: there is no run to hold it. Said, never pretended.
        return {"saved": False, "note": "no investigation run is holding a ledger here; nothing kept"}
    out = led.checkpoint(args.get("done"), args.get("next"), args.get("established") or "",
                         step=int(getattr(ctx, "step", 0) or 0))
    if not out.get("saved"):
        raise ToolError("checkpoint needs at least one of done / next / established")
    out["doneTotal"] = len(led.done_items())
    out["note"] = "kept — it will be handed back after any fold or restart. Carry on with your next call."
    return out


@tool("count_events",
      "EXACT number of events matching a query — no rows, no sampling, no arithmetic on your part. "
      "Use it for 'does this appear at all' and 'how much of it is there'. " + DSL_REF,
      {"query": {"type": "string", "description": "DSL query; '' matches everything"},
       "sources": {"type": "string", "description": "comma-separated source ids to restrict to"},
       "sev": {"type": "string", "description": "comma-separated severities"},
       "from": {"type": "string"}, "to": {"type": "string"},
       "scope": {"type": "string", "enum": ["all", "case"]}},
      ["query"])
def _count_events(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    res = _matching(args, cap=1)
    out = {"query": _s(args.get("query"), 2000), "scope": _scope(args), "total": res["total"], **_floor(res),
           **_cost(res)}
    if not res["total"]:
        hint = explain_zero(args)
        if hint:
            out["zeroHint"] = hint
    return out


@tool("aggregate_events",
      "Count matching events GROUPED BY a field — the fastest and only exact way to answer 'which logs / "
      "hosts / users does X appear in', 'where is it most frequent', 'what is the breakdown by severity'. "
      "One call replaces paging through rows, and the counts are computed over EVERY match, not a sample. "
      "groupBy accepts source, sourceId, file, host, user, sev, detection, entity, or any parsed field "
      "name from list_event_fields. Groups with zero matches are simply not returned. " + DSL_REF,
      {"query": {"type": "string", "description": "DSL query; '' matches everything"},
       "groupBy": {"type": "string", "description": "field to group by, e.g. 'source'"},
       "top": {"type": "integer", "description": "groups to return, 1-200 (default 25); they come back count-descending"},
       "sources": {"type": "string"}, "sev": {"type": "string"},
       "from": {"type": "string"}, "to": {"type": "string"},
       "scope": {"type": "string", "enum": ["all", "case"]}},
      ["query", "groupBy"])
def _aggregate_events(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    field = _s(args.get("groupBy"), 80).strip()
    if not field:
        raise ToolError("groupBy is required — name the field to count by, e.g. 'source'.")
    top = _int(args, "top", 25, 1, MAX_GROUPS)
    res = _matching(args)
    g = _grouped(res["rows"], field, top, need_span=True)
    distinct = g["distinct"]
    out = {"query": _s(args.get("query"), 2000), "scope": _scope(args), "groupBy": field,
           "total": res["total"], "distinctGroups": distinct, "withoutField": g["missing"],
           "groups": g["groups"], "truncated": distinct > top, **_cost(res)}
    for k in ("groupedFrom", "fieldHint"):
        if k in g:
            out[k] = g[k]
    if not res["total"]:
        hint = explain_zero(args)
        if hint:
            out["zeroHint"] = hint
    return out


@tool("distinct_values",
      "The distinct values a field takes within a result set, with how many events carry each. Use it to "
      "answer 'which users', 'which destination ports', 'what statuses' without reading rows. " + DSL_REF,
      {"query": {"type": "string"}, "field": {"type": "string", "description": "field name"},
       "limit": {"type": "integer", "description": "values to return, 1-200 (default 50)"},
       "sources": {"type": "string"}, "sev": {"type": "string"},
       "from": {"type": "string"}, "to": {"type": "string"},
       "scope": {"type": "string", "enum": ["all", "case"]}},
      ["query", "field"])
def _distinct_values(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    field = _s(args.get("field"), 80).strip()
    if not field:
        raise ToolError("field is required")
    limit = _int(args, "limit", 50, 1, MAX_GROUPS)
    res = _matching(args)
    g = _grouped(res["rows"], field, limit, need_span=False)
    distinct = g["distinct"]
    out = {"field": field, "total": res["total"], "distinct": distinct, "withoutField": g["missing"],
           "values": g["groups"], "truncated": distinct > limit, **_cost(res)}
    for k in ("groupedFrom", "fieldHint"):
        if k in g:
            out[k] = g[k]
    if not res["total"]:
        hint = explain_zero(args)
        if hint:
            out["zeroHint"] = hint
    return out


_BUCKETS = {"minute": 60, "hour": 3600, "day": 86400}


def _epochs_of(res: dict[str, Any], rows: list[Any]) -> Any:
    """The matched rows' epochs straight from the search that matched them, or None.

    `search(positions=True)` hands back the index of every match into the very `events` list it
    searched, and `_matching` keeps the `ts` array of that same snapshot beside it - so
    `ts[positions]` is each row's epoch with no lookup and nothing to re-verify: the pair cannot
    disagree, because neither was read from the store a second time. `_row_epochs` recovers the
    same thing AFTER the fact (150,000 dictionary lookups plus an identity check per row, ~60 ms)
    and stays as the fallback for whenever this cannot vouch for itself: the positions were capped
    (`positionsExact` false), or do not line up one-to-one with the rows the caller is holding.
    """
    pos, ts = res.get("positions"), res.get("ts")
    if pos is None or ts is None or not res.get("positionsExact"):
        return None
    n = len(rows)
    if int(pos.shape[0]) != n or (n and int(pos[-1]) >= int(ts.shape[0])):
        return None
    return ts[pos]


def _row_epochs(rows: list[Any]) -> Any:
    """`STORE.ts` gathered for these rows, or None when that cannot be PROVEN right.

    A position is only used if the event AT that position is this very row (`is`, not `==`). The
    pool is re-sorted by merges that can land between the search and this call, and an index that
    points one row along is a histogram of the wrong evidence with nothing looking broken - so
    any doubt at all means the caller parses the timestamps itself, which is always correct.
    """
    import numpy as np
    from ..store import STORE
    if len(rows) < 2000:                 # below this the parse is already cheap
        return None
    idx, ts, evs = STORE.event_index, STORE.ts, STORE.events
    try:
        pos = [idx[e.id] for e in rows]
        if len(ts) != len(evs) or any(evs[p] is not e for p, e in zip(pos, rows)):
            return None
        return ts[np.asarray(pos, dtype=np.int64)]
    except (KeyError, IndexError, TypeError):
        return None


def _histogram(rows: list[Any], want: str, limit: int, epochs: Any = None) -> dict[str, Any]:
    """Timestamp histogram over already-matched events.

    ONE implementation, shared by events_over_time and entity_profile — the two must never be able to
    describe the same activity differently. Events with no parsed timestamp are counted separately
    rather than folded into a bucket they cannot honestly claim (see "Raw is never a lie").
    """
    from math import isfinite
    from ..store import _iso_to_epoch
    # THE STORE ALREADY HOLDS EVERY EVENT'S EPOCH, in an array aligned with the pool. Re-parsing the
    # ISO string of each matched row was ~5 us an event - 150,000 of them, a fifth of a
    # `source_profile`, to recompute numbers sitting in `STORE.ts`. `_row_epochs` gathers them and
    # answers None whenever it cannot PROVE a row is the event at that position (a re-sort landing
    # mid-call, a row that is not in the pool), in which case the strings are parsed as before.
    arr = epochs if epochs is not None else _row_epochs(rows)
    if arr is not None:
        import numpy as np
        ep = arr[np.isfinite(arr)]
        undated = len(rows) - int(ep.shape[0])
        if not ep.shape[0]:
            return {"bucket": "", "buckets": [], "distinctBuckets": 0, "truncated": False,
                    "first": None, "last": None, "peak": None, "withoutTimestamp": undated}
        lo, hi = float(ep.min()), float(ep.max())
        if want not in _BUCKETS:
            span = max(1.0, hi - lo)
            want = "minute" if span <= 3 * 3600 else ("hour" if span <= 5 * 86400 else "day")
        size = _BUCKETS[want]
        b = np.floor_divide(ep, size).astype(np.int64) * int(size)
        uniq, first_at, cnt = np.unique(b, return_index=True, return_counts=True)
        counts = {int(k): int(c) for k, c in zip(uniq.tolist(), cnt.tolist())}
        keys = sorted(counts)
        # the same tie-break as the loop below: among equally full buckets, the one met FIRST
        top = cnt == cnt.max()
        k = int(uniq[top][np.argmin(first_at[top])])
        peak = (k, counts[k])
    else:
        epochs = [x for x in (_iso_to_epoch(e.ts) for e in rows) if isfinite(x)]
        undated = len(rows) - len(epochs)
        if not epochs:
            return {"bucket": "", "buckets": [], "distinctBuckets": 0, "truncated": False,
                    "first": None, "last": None, "peak": None, "withoutTimestamp": undated}
        lo, hi = min(epochs), max(epochs)
        if want not in _BUCKETS:
            span = max(1.0, hi - lo)
            want = "minute" if span <= 3 * 3600 else ("hour" if span <= 5 * 86400 else "day")
        size = _BUCKETS[want]
        counts = {}
        for x in epochs:
            bk = int(x // size) * size
            counts[bk] = counts.get(bk, 0) + 1
        keys = sorted(counts)
        peak = max(counts.items(), key=lambda kv: kv[1])

    def iso(ep: float) -> str:
        return datetime.fromtimestamp(ep, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    return {"bucket": want, "buckets": [{"start": iso(k), "count": counts[k]} for k in keys[:limit]],
            "distinctBuckets": len(keys), "truncated": len(keys) > limit,
            "first": iso(lo), "last": iso(hi),
            "peak": {"start": iso(peak[0]), "count": peak[1]}, "withoutTimestamp": undated}


@tool("events_over_time",
      "A timestamp histogram of the matching events — when the activity started, when it stopped, when it "
      "peaked — without pulling a single row. bucket is minute, hour, day or auto.",
      {"query": {"type": "string"}, "bucket": {"type": "string", "enum": ["auto", "minute", "hour", "day"]},
       "limit": {"type": "integer", "description": "buckets to return, 1-200 (default 60)"},
       "sources": {"type": "string"}, "sev": {"type": "string"},
       "from": {"type": "string"}, "to": {"type": "string"},
       "scope": {"type": "string", "enum": ["all", "case"]}},
      ["query"])
def _events_over_time(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    res = _matching(args, positions=True)
    rows = res["rows"]
    if not rows:
        return {"total": 0, "buckets": [], "first": None, "last": None, **_cost(res)}
    want = _s(args.get("bucket"), 20).strip().lower() or "auto"
    return {"total": res["total"],
            **_histogram(rows, want, _int(args, "limit", 60, 1, MAX_GROUPS), _epochs_of(res, rows)),
            **_cost(res)}


@tool("sample_events",
      "A small, evenly spread sample of the matching events, for READING actual log lines when you need "
      "to see what they look like. It is a sample, never a census: never count from it or conclude "
      "coverage from it — use count_events / aggregate_events for that.",
      {"query": {"type": "string"}, "n": {"type": "integer", "description": "sample size, 1-20 (default 5)"},
       "include": {"type": "string",
                   "description": "comma-separated extras per row: raw (default), fields, entities"},
       "sources": {"type": "string"}, "sev": {"type": "string"},
       "from": {"type": "string"}, "to": {"type": "string"},
       "scope": {"type": "string", "enum": ["all", "case"]}},
      ["query"])
def _sample_events(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    n = _int(args, "n", 5, 1, 20)
    want = _include(args) or {"raw"}
    res = _matching(args)
    rows = res["rows"]
    total = len(rows)
    if total <= n:
        picked = rows
    else:
        step = total / float(n)
        picked = [rows[min(total - 1, int(i * step))] for i in range(n)]
    raw_cap, field_cap = _detail_caps(len(picked))
    return _fit_rows({"total": res["total"], "sampled": len(picked),
                      "note": "a spread sample for reading — not a count",
                      "rows": [_row(r, want, raw_cap, field_cap) for r in _store().stamp_membership(picked)],
                      **_cost(res)})


@tool("get_events",
      "Read MANY events in ONE call — pass every id you want. This is the tool for 'now show me those "
      "lines': fetching ids one at a time with get_event spends a whole step per event and exhausts the "
      "step budget before there is an answer. Returns each event's identity, message, detections and "
      "whatever `include` asks for (the raw log line by default). Ids that do not exist come back named "
      "in `missing` rather than silently dropped. Use get_event (singular) only for the DEEP DIVE on one "
      f"event — correlations, baseline and surrounding file lines. Maximum {MAX_FETCH} ids per call.",
      {"eventIds": {"type": "array", "items": {"type": "string"},
                    "description": f"event ids exactly as returned by search_events, up to {MAX_FETCH}"},
       "include": {"type": "string",
                   "description": "comma-separated extras per event: raw (default), fields, entities"}},
      ["eventIds"])
def _get_events(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    store = _store()
    ids = _ids(args, "eventIds", cap=MAX_FETCH * 8)
    if not ids:
        raise ToolError("eventIds is required — pass the ids you want to read, e.g. "
                        "[\"e12\", \"e13\"]. To find ids first, call search_events.")
    if len(ids) > MAX_FETCH:
        raise ToolError(
            f"{len(ids)} ids is more than get_events returns in one call (maximum {MAX_FETCH}). Ask for "
            f"the {MAX_FETCH} that matter most, or — if what you actually need is a count or a breakdown "
            "rather than the lines themselves — use count_events / aggregate_events, which are exact over "
            "every match.")
    want = _include(args) or {"raw"}
    found: list[Any] = []
    missing: list[str] = []
    for eid in ids:
        e = store.event(eid)
        if e is None:
            missing.append(eid)
        else:
            found.append(e)
    raw_cap, field_cap = _detail_caps(max(1, len(found)))
    # stamp_membership is the same pool→API conversion list_events uses for a page of results: the batch
    # read is the SEARCH path's shape, not a second implementation of the detail endpoint (which computes
    # correlations and a baseline per event — an O(pool) analyzer call each, and never what a batch wants).
    out: dict[str, Any] = {"requested": len(ids), "returned": len(found),
                           "rows": [_row(r, want, raw_cap, field_cap)
                                    for r in store.stamp_membership(found)]}
    if missing:
        out["missing"] = missing
        out["note"] = ("no event exists in this workspace with these ids: " + ", ".join(missing[:10]) +
                       ". Do not cite them — go back to search_events for the real ids.")
    return _fit_rows(out)


@tool("get_event",
      "DEEP DIVE on ONE event: every parsed field, the raw log line, its detections, the events Iris "
      "correlated with it and the baseline. With contextLines > 0 it also returns the surrounding lines "
      "of the original log file. Call it when you need the correlations or the file context for a single "
      "decisive event. To read SEVERAL events, call get_events once with all their ids instead — one "
      "get_event per id burns the step budget and is never the right way to read a result set.",
      {"eventId": {"type": "string", "description": "event id exactly as returned by search_events"},
       "includeRaw": {"type": "boolean", "description": "include the raw log line (default true)"},
       "contextLines": {"type": "integer", "description": "lines of the source file either side, 0-10 (default 0)"}},
      ["eventId"])
def _get_event(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    from ..routers.events import get_event
    from fastapi import HTTPException
    eid = _s(args.get("eventId"), 200)
    try:
        d = call_route(get_event, eid=eid)
    except HTTPException:
        raise ToolError(f"no event with id {eid!r} exists in this workspace")
    out = d.model_dump()
    out["fields"] = {k: _s(v, 200) for k, v in list(out.get("fields", {}).items())[:60]}
    out["msg"] = _s(out.get("msg"), 600)
    out["raw"] = _s(out.get("raw"), 1200) if args.get("includeRaw", True) else ""
    out["correlations"] = [{"id": c["id"], "ts": c["ts"], "sev": c["sev"], "msg": _s(c["msg"], 200),
                            "reason": _s(c["reason"], 200)} for c in out.get("correlations", [])[:10]]
    out["entities"] = out.get("entities", [])[:40]
    n = _int(args, "contextLines", 0, 0, 10)
    if n:
        from ..routers.events import event_location
        loc = call_route(event_location, eid=eid, context=n)
        out["fileContext"] = {"file": loc["file"], "line": loc["line"], "exact": loc["exact"],
                              "lines": [{"n": c["n"], "text": _s(c["text"], 300), "current": c["current"]}
                                        for c in loc["context"]]}
    return out


@tool("list_sources",
      "List every ingested log source (case sources and case-less library sources) with its parser, "
      "event count and time range. Use it to know what evidence exists before searching.",
      {})
def _list_sources(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    store = _store()
    c = store.case()
    def row(s: Any, origin: str) -> dict[str, Any]:
        return {"id": s.id, "file": s.file, "parser": s.parser, "events": s.events, "state": s.state,
                "enrich": str(getattr(s, "enrich", "") or "enriched"),
                "range": list(s.range) if s.range else None, "origin": origin}
    return {"caseSources": [row(s, "case") for s in c.sources],
            "librarySources": [row(s, "library") for s in c.librarySources],
            "poolEventCount": c.poolEventCount, "poolLoading": c.poolLoading}


@tool("get_timeline",
      "The correlated incident clusters over the pool (or the case set): what Iris already grouped "
      "together, when, why, and the event ids in each cluster. The best starting point for 'build me a timeline'.",
      {"scope": {"type": "string", "enum": ["all", "case"]},
       "limit": {"type": "integer", "description": "clusters to return, 1-40 (default 20)"}})
def _get_timeline(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    store = _store()
    scope = _scope(args)
    # A BOUNDED wait on the non-blocking accessor, not the blocking one: at 11.4 M events the
    # correlation pass is minutes of work and a blocking call parks the whole run inside step 1.
    a = _analysis(ctx, scope)
    limit = _int(args, "limit", 20, 1, 40)
    clusters = [{"id": c.id, "title": c.title, "start": c.start, "end": c.end, "span": c.span, "tag": c.tag,
                 "sev": c.sev, "count": c.count, "sources": c.sources, "why": _s(c.why, 300),
                 "eventIds": c.eventIds[:20]} for c in a["clusters"][:limit]]
    return {"stats": a["stats"], "clusters": clusters, "totalClusters": len(a["clusters"])}


@tool("list_detections",
      "Every detection rule that fired, with hit counts, first/last seen and sample event ids. "
      "Answers 'what did the detections catch' without searching.",
      {"sev": {"type": "string", "description": "comma-separated severities to keep"},
       "limit": {"type": "integer", "description": "rules to return, 1-50 (default 20)"}})
def _list_detections(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    # A screen can render "building, 42 %" and poll; an agent cannot, and handing it an empty list
    # while the aggregation is still building would have it report "no detections fired" — a false
    # statement about the evidence. That reasoning still holds, and it is why this waits rather than
    # returning `[]`. What changed is that the wait is BOUNDED: on an 11.4 M-event pool the blocking
    # accessor parked the whole run with no way to stop it. `_anomalies` waits, checks the stop flag
    # every 250 ms, and refuses with a message that says the roll-up is BUILDING, not empty.
    sev = {s.strip().lower() for s in (_s(args.get("sev"), 100) or "").split(",") if s.strip()}
    rows = [a for a in _anomalies(ctx) if not sev or a.sev in sev]
    limit = _int(args, "limit", 20, 1, MAX_ROWS)
    return {"total": len(rows),
            "detections": [{"ruleId": a.ruleId, "name": a.name, "sev": a.sev, "hits": a.hits,
                            "firstSeen": a.firstSeen, "lastSeen": a.lastSeen, "sources": a.sources,
                            "sampleEventIds": [e.id for e in a.sample]} for a in rows[:limit]]}


@tool("list_event_fields",
      "Field facets for a query: which parsed fields the matching events carry and their most common "
      "values. Use it to discover what field:value terms are worth searching before guessing. Scope it "
      "with `sources` to ask what ONE log file actually carries — field names differ per parser, and a "
      "facet taken over the whole pool answers a question you did not ask (source_profile is the fuller "
      "version of that question).",
      {"query": {"type": "string", "description": "the same DSL query as search_events ('' = everything)"},
       "scope": {"type": "string", "enum": ["all", "case"]},
       "sources": {"type": "string", "description": "comma-separated source ids to restrict to"},
       "sev": {"type": "string", "description": "comma-separated severities to restrict to"},
       "from": {"type": "string", "description": "ISO-8601 UTC lower bound"},
       "to": {"type": "string", "description": "ISO-8601 UTC upper bound"},
       "limit": {"type": "integer", "description": "fields to return, 1-40 (default 20)"}})
def _list_fields(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    from ..routers.events import list_fields
    frm, to = _window(args)
    # every omitted parameter gets its REAL default here — see call_route. The filters were NOT passed
    # through before, so `list_event_fields(sources=…)` silently answered over the whole pool: a facet
    # about the wrong evidence, which is the one kind of wrong answer this tool layer must not give.
    res = call_route(list_fields, q=_query(args), scope=_scope(args),
                     sources=_sources(args), sev=_s(args.get("sev"), 100), from_=frm, to=to,
                     limit=_int(args, "limit", 20, 1, 40))
    # The facets read a bounded number of events and the route stops counting soon after them, so once
    # they are a sample the number of matches is asked for on its own.
    n = _matching(args, cap=1) if res["sampled"] else {"total": res["events"]}
    return {"events": n["total"], **_floor(n), "sampled": res["sampled"],
            **({"scanned": res["scanned"],
                "sampledNote": f"field counts and values are from the newest {res['scanned']:,} of those events; "
                               "aggregate_events counts one field over all of them"} if res["sampled"] else {}),
            "fields": [{"name": f["name"], "count": f["count"], "topValues": f["topValues"][:6],
                        **({} if f["exact"] else {"valuesAtLeast": True})} for f in res["fields"]]}


@tool("build_graph",
      "BUILD the entity graph for a chosen set of logs (or the case set) and return it: the entities, the "
      "typed relations between them, and what each is made of. This is the tool for 'map what is going "
      "on in these logs' — graph_find/graph_node answer questions about ONE entity, this one gives the "
      "picture. Restricting it to the sources you care about is the difference between a map and a "
      "hairball.",
      {"sources": {"type": "string",
                   "description": "comma-separated source ids (list_sources) — the logs to graph. Omit for the whole pool."},
       "scope": {"type": "string", "enum": ["all", "case"],
                 "description": "'case' graphs ONLY the events curated into the case timeline"},
       "types": {"type": "string", "description": "comma-separated entity types to keep"},
       "relations": {"type": "string",
                     "description": "comma-separated relations to keep (auth_from, connected_to, ran, spawned, "
                                    "wrote, read, deleted, resolved, requested, used_key, on_host, session, "
                                    "co_occurred). co_occurred is 'appeared in the same event' — noise on a busy "
                                    "log, and excluded unless you ask for it."},
       "minLinkEvents": {"type": "integer", "description": "drop relations supported by fewer than N events (default 1)"},
       "limit": {"type": "integer", "description": "max entities to return, 1-50 (default 30)"}})
def _build_graph(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    from ..graph import RELATIONS
    store = _store()
    scope = _scope(args)
    gb = _graph(ctx, scope)             # bounded wait: never parks the run on a multi-minute build
    sids = [x.strip() for x in str(args.get("sources") or "").split(",") if x.strip()]
    files: Optional[set[str]] = None
    unknown: list[str] = []
    if sids:
        with store.lock:
            files = {store.sources[x].file for x in sids if x in store.sources}
            unknown = [x for x in sids if x not in store.sources]
        if not files:
            raise ToolError(f"none of those source ids exist: {', '.join(sids[:8])}. Call list_sources first.")
    tset = {t.strip() for t in _s(args.get("types"), 200).split(",") if t.strip()} or None
    rset = {r.strip() for r in _s(args.get("relations"), 300).split(",") if r.strip()} or None
    if rset:
        bad = sorted(rset - set(RELATIONS))
        if bad:
            raise ToolError(f"unknown relation(s): {', '.join(bad)}. Valid: {', '.join(RELATIONS)}")
    else:
        rset = {r for r in RELATIONS if r != "co_occurred"}
    limit = _int(args, "limit", 30, 1, MAX_ROWS)
    nodes, edges, stats = gb.select(types=tset, relations=rset,
                                    min_count=_int(args, "minLinkEvents", 1, 1, 10_000),
                                    limit=limit, in_case=set(store.case_set.keys()), files=files)
    # The summary blocks come FIRST and the long lists last, because investigator._clip truncates a tool
    # result from the END: with `totals`/`byType`/`byRelation` after the relations list, the default call
    # (22 kB against a 6 kB clip) lost precisely the counts that say what the graph contains. Relations
    # are capped to what survives that clip rather than to a number that merely looks generous.
    rel_cap = min(len(edges), MAX_ROWS)
    return {
        "scope": scope,
        "sources": sids,
        "unknownSources": unknown,
        "totals": {"entitiesShown": len(nodes), "entitiesTotal": stats.get("totalNodes", 0),
                   "relationsShown": rel_cap, "relationsTotal": stats.get("totalEdges", 0),
                   "truncated": bool(stats.get("truncated")) or rel_cap < len(edges)},
        "byType": stats.get("byType", {}),
        "byRelation": stats.get("byRelation", {}),
        "note": ("co_occurred (entities merely appearing in the same event) is excluded unless you ask for it"
                 if "co_occurred" not in rset else ""),
        "entities": [{"id": n.id, "type": n.type, "value": n.value, "events": n.count, "detections": n.detections,
                      "sev": n.sev, "first": n.first, "last": n.last, "inCase": n.inCase,
                      "facts": [{"k": k, "v": _s(v, 120)} for k, v in n.facts[:4]]} for n in nodes],
        "relations": [{"source": e.source, "relation": e.relation, "target": e.target, "events": e.count,
                       "first": e.first, "last": e.last, "outcome": e.outcome, "why": _s(e.why, 120),
                       "eventIds": e.eventIds[:3], "ai": bool(e.ai)} for e in edges[:rel_cap]],
    }


@tool("graph_sources",
      "Which log files the entity graph can be built from, with how many entities and relations each one "
      "actually contributes. Call it before build_graph: a package or proxy log has plenty of entities and "
      "no relations at all, and picking one of those is why a graph comes back with nothing to connect.",
      {"scope": {"type": "string", "enum": ["all", "case"]}})
def _graph_sources(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    store = _store()
    gb = _graph(ctx, _scope(args))
    ent: dict[str, int] = {}
    for agg in gb.nodes.values():
        for f in agg.files:
            ent[f] = ent.get(f, 0) + 1
    rel: dict[str, int] = {}
    for ed in gb.edges.values():
        for f in ed.files:
            rel[f] = rel.get(f, 0) + 1
    with store.lock:
        rows = [{"sourceId": s.id, "file": s.file, "events": s.events,
                 "entities": ent.get(s.file, 0), "relations": rel.get(s.file, 0)}
                for s in store.sources.values()]
    rows.sort(key=lambda r: (-r["relations"], -r["entities"]))
    return {"total": len(rows), "sources": rows[:MAX_ROWS],
            "note": "a source with entities but no relations records things, not interactions between them"}


@tool("graph_find",
      "Find entity-graph nodes by substring. Node ids are '<type>:<value>' (e.g. 'ip:45.83.140.22', "
      "'user:svc_deploy'). Use it to get the exact node id before calling graph_node, graph_path or add_graph_link.",
      {"query": {"type": "string", "description": "substring of the node value or label"},
       "types": {"type": "string", "description": "comma-separated entity types to keep (ip,user,host,process,pid,file,hash,domain,url,port,email,key,session,pod,service,registry)"},
       "scope": {"type": "string", "enum": ["all", "case"]},
       "limit": {"type": "integer", "description": "nodes to return, 1-50 (default 20)"}},
      ["query"])
def _graph_find(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    store = _store()
    gb = _graph(ctx, _scope(args))
    needle = _s(args.get("query"), 200).lower()
    tset = {t.strip() for t in _s(args.get("types"), 200).split(",") if t.strip()} or None
    limit = _int(args, "limit", 20, 1, MAX_ROWS)
    out: list[dict[str, Any]] = []
    for nid in gb.ranked_ids():
        agg = gb.nodes.get(nid)
        if agg is None:
            continue
        if tset and agg.type not in tset:
            continue
        if needle and needle not in agg.value.lower() and needle not in agg.label.lower():
            continue
        out.append({"id": nid, "type": agg.type, "label": agg.label, "count": agg.count,
                    "sev": agg.sev, "detections": agg.detections, "first": agg.first, "last": agg.last})
        if len(out) >= limit:
            break
    return {"nodes": out, "totalNodes": len(gb.nodes)}


@tool("graph_node",
      "Everything the entity graph knows about one node: its facts, its typed relations to other nodes "
      "(with counts, outcomes and a plain-English reason) and a sample of the events it appears in.",
      {"nodeId": {"type": "string", "description": "'<type>:<value>', e.g. 'ip:45.83.140.22'"},
       "scope": {"type": "string", "enum": ["all", "case"]}},
      ["nodeId"])
def _graph_node(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    store = _store()
    gb = _graph(ctx, _scope(args))
    nid = _s(args.get("nodeId"), 300)
    # node_detail returns the node's own fields FLAT, plus `neighbours` (GraphEdge) and `timeline`
    d = gb.node_detail(nid, set(store.case_set.keys()))
    if d is None:
        raise ToolError(f"no graph node with id {nid!r}. Call graph_find first to get exact node ids.")
    return {"node": {k: v for k, v in d.items() if k not in ("neighbours", "timeline")},
            "neighbours": [{"source": e.source, "relation": e.relation, "target": e.target, "count": e.count,
                            "sev": e.sev, "outcome": e.outcome, "first": e.first, "last": e.last,
                            "why": _s(e.why, 200), "eventIds": e.eventIds[:5]} for e in d["neighbours"][:30]],
            "timeline": d["timeline"][-20:]}


PROFILE_BUCKETS = 16     # activity buckets an entity profile starts with
PROFILE_RAW = 300        # chars of raw log line per sample row in a profile
PROFILE_BUDGET = 5600    # bytes: must stay under investigator.TOOL_RESULT_CHARS or the tail is cut


def _fit_profile(out: dict[str, Any]) -> dict[str, Any]:
    """Shed detail until the profile fits ONE tool result — in a defined order, and say what went.

    A constant tuned to one corpus is not a budget: measured on the sample pool the profile ran from
    1.1 kB to 8.1 kB depending on how busy the entity is, and investigator._clip cuts from the END, so
    the busiest entities — the ones actually worth profiling — would silently lose their sample events
    and their graph relations. Shedding in a stated order keeps the ANSWER (counts, breakdown, window)
    and gives up the illustration, which is the right way round.
    """
    graph = out.get("graph") or {}

    def _trim_relations(cap: int) -> None:
        # ONLY when the block actually carries relations. Writing `relations: []` onto a graph block
        # that says the graph is not built would turn a declared omission into "this entity has no
        # relations" — the exact confusion the omission notice exists to prevent.
        if isinstance(graph.get("relations"), list):
            graph["relations"] = graph["relations"][:cap]

    return _shed(out, PROFILE_BUDGET, [
        ("shorter sample lines",
         lambda: [r.__setitem__("raw", str(r.get("raw", ""))[:120]) for r in out.get("sampleEvents") or []]),
        ("fewer graph relations", lambda: _trim_relations(8)),
        ("fewer activity buckets",
         lambda: (out.get("activity") or {}).__setitem__(
             "buckets", ((out.get("activity") or {}).get("buckets") or [])[:8])),
        # The coverage BLOCK can lose its per-source detail; its `note` and its two totals never go —
        # they are the statement that this answer covers the whole pool (or does not).
        ("fewer mention sources",
         lambda: (out.get("coverage") or {}).__setitem__(
             "mentionsBySource", ((out.get("coverage") or {}).get("mentionsBySource") or [])[:5])),
        ("shallower breakdown",
         lambda: [f.__setitem__("top", (f.get("top") or [])[:4]) for f in (out.get("breakdown") or {}).values()]),
        ("fewer sample events",
         lambda: out.__setitem__("sampleEvents", (out.get("sampleEvents") or [])[:2])),
        ("fewer graph relations again", lambda: _trim_relations(4)),
    ], "to keep this profile inside one tool result. The counts, the time window and the breakdown are "
       "complete and exact; only the illustrative detail was reduced. Use search_events with the "
       "`query` above for more.")


@tool("entity_profile",
      "EVERYTHING Iris knows about ONE entity — an IP, user, host, process, file, hash or domain — in a "
      "SINGLE call. This is the tool for 'tell me everything this IP is involved with', 'what has this "
      "user been doing', 'is this host implicated'. It returns the exact event count, the first and last "
      "time it was seen, the breakdown by source / host / user / severity / detection, an activity "
      "histogram, and a few representative log lines with ids ready to cite. It also returns the "
      "entity's typed graph relations WHEN the entity graph is already built; on a large workspace it "
      "will say `graph.available: false` and omit them rather than make you wait minutes for a build — "
      "that is a stated omission, never a claim that the entity has no relations. "
      "Answer from THIS, then drill into anything that looks wrong — do not rebuild it "
      "out of six separate calls. The `query` it returns (entity:\"<value>\") is the exact-match query "
      "for this entity's events; pass it to search_events / aggregate_events to go deeper. "
      "It also returns a `coverage` block: entity:\"…\" only matches sources that have been INTERPRETED, "
      "so on a workspace with raw sources it reports the free-text mention count over the whole pool as "
      "well, with the sources those mentions are in. Read it before making any claim about totals.",
      {"value": {"type": "string",
                 "description": "the entity value, e.g. '45.83.140.22' or 'svc_deploy'. A graph node id "
                                "('ip:45.83.140.22') is accepted too."},
       "scope": {"type": "string", "enum": ["all", "case"]},
       "from": {"type": "string", "description": "ISO-8601 UTC lower bound"},
       "to": {"type": "string", "description": "ISO-8601 UTC upper bound"},
       "sources": {"type": "string", "description": "comma-separated source ids to restrict to"},
       "sampleEvents": {"type": "integer", "description": "representative lines to return, 0-10 (default 5)"}},
      ["value"])
def _entity_profile(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    """The whole answer to "what is this entity involved with", composed from the existing services.

    Nothing here derives evidence of its own: the count and every breakdown come from the same
    `search.search` + `_aggregate` path aggregate_events uses, the relations come from the built entity
    graph, and the sample rows go through the same `_row` shape as search_events. It exists because the
    model was spending six or seven steps stapling those calls together — and, on a real run, ran out of
    budget before it had stapled them. One call, one search pass, one graph lookup.
    """
    from ..graph import GraphBuilder, NODE_TYPES
    store = _store()
    raw_value = _s(args.get("value"), 300).strip()
    if not raw_value:
        raise ToolError("value is required — the entity to profile, e.g. '45.83.140.22' or 'svc_deploy'.")
    # a graph node id ('ip:45.83.140.22') is a perfectly reasonable thing for the model to pass here,
    # since graph_find hands them out. Accept it rather than searching for the literal string.
    node_id, value = "", raw_value
    head, _, tail = raw_value.partition(":")
    if tail and head in NODE_TYPES:
        node_id, value = raw_value, tail

    scope = _scope(args)
    query = GraphBuilder.node_query(value)      # entity:"…" — the ONE query form that matches exactly
    res = _matching({**args, "query": query, "scope": scope}, positions=True)
    rows = res["rows"]

    facets: dict[str, Any] = {}
    for field in ("source", "file", "host", "user", "sev", "detection"):
        groups, distinct = _count_by(rows, field, 8)
        if groups:
            facets[field] = {"distinct": distinct, "top": [{"value": v, "count": n} for v, n in groups]}

    # The graph half: typed relations to other entities, which no amount of searching produces.
    #
    # This is the ONE tool that must never wait for the graph. The prompt sends the model here FIRST for
    # any entity question, so a blocking `store.graph_v2()` made the common path run a full extraction:
    # measured on the analyst's 11.4 M-event pool the run sat at `steps: 0` for minutes, the Stop it
    # accepted in 100 ms had no effect, and the build's `STORE.lock` contention stalled enrichment and
    # `/api/library` at the same time. Everything above — the exact count, the window, the breakdown, the
    # histogram, the citable samples — comes from the search index and needs no graph at all.
    #
    # So: the NON-blocking accessor, which returns the graph when it is current and otherwise starts the
    # background build and answers None. When it answers None the relations block is OMITTED — and the
    # omission is DECLARED, loudly, with the build's own state. An undeclared omission is exactly the
    # silent-absence bug this project keeps fighting: "no relations" and "relations not computed yet"
    # are different facts about the evidence and must never be rendered the same way.
    graph: dict[str, Any] = {}
    try:
        gb = store.graph_v2_ready(scope)
        if gb is None:
            st = store.graph_status(scope) or {}
            graph = {"available": False, "state": st.get("state", "building"), "pct": st.get("pct", 0.0),
                     "omitted": "relations",
                     "why": (st.get("note") or
                             "the entity graph for this workspace is not built yet; a background build "
                             "has been started rather than making you wait for it"),
                     "note": ("RELATIONS ARE NOT INCLUDED IN THIS PROFILE and this does NOT mean the "
                              "entity has none — nothing has been computed about them yet. Everything "
                              "else here (the count, the window, the breakdown, the samples) is complete "
                              "and exact: it comes from the search index, not the graph. Answer from it. "
                              "If typed relations are essential, call graph_node/build_graph later in the "
                              "run, which waits for the build and reports its progress.")}
        else:
            nid = node_id if node_id in gb.nodes else next(
                (f"{t}:{value}" for t in NODE_TYPES if f"{t}:{value}" in gb.nodes), "")
            if nid:
                d = gb.node_detail(nid, set(store.case_set.keys()))
                if d is not None:
                    graph = {"available": True,
                             "nodeId": nid, "type": d.get("type"), "label": d.get("label"),
                             "sev": d.get("sev"), "inCase": bool(d.get("inCase")),
                             "facts": [{"k": k, "v": _s(v, 120)} for k, v in (d.get("facts") or [])[:6]],
                             "relations": [{"source": e.source, "relation": e.relation, "target": e.target,
                                            "events": e.count, "outcome": e.outcome, "first": e.first,
                                            "last": e.last, "why": _s(e.why, 140)}
                                           for e in (d.get("neighbours") or [])[:15]],
                             "totalRelations": d.get("neighbourTotal", 0)}
    except Exception as exc:  # noqa: BLE001 — the counts are the answer; the graph is the bonus
        graph = {"available": False, "omitted": "relations",
                 "unavailable": f"{type(exc).__name__}: {exc}",
                 "note": "relations could not be read; the counts and samples above are unaffected"}

    # COVERAGE. `entity:"…"` matches EXTRACTED entities, and only an interpreted (phase 2) source has
    # any — so on a raw-first workspace this profile silently covered a subset of the pool. The bare
    # value as free text reaches every raw line, so both numbers are computed and BOTH are reported.
    # They answer different questions and neither is a correction of the other: the exact count is what
    # Iris knows this entity IS, the mention count is every line the string appears in (which also
    # matches 10.0.0.100 when you meant 10.0.0.1, and any line that merely quotes it).
    coverage: dict[str, Any] = {}
    phrase = _phrase(value)
    raw_sources = _uninterpreted_sources()
    try:
        mention = _matching({**args, "query": phrase, "scope": scope})
        m_groups, _d = _count_by(mention["rows"], "source", 12)
        coverage = {
            "exactEntityMatches": res["total"],
            "textMentions": mention["total"],
            "mentionsBySource": [{"value": v, "count": n} for v, n in m_groups],
            "mentionQuery": phrase,
        }
        if raw_sources:
            coverage["uninterpretedSources"] = [
                {"file": r["file"], "events": r["events"], "state": r["state"]} for r in raw_sources[:12]]
            coverage["note"] = (
                f"{len(raw_sources)} source(s) in this workspace are NOT interpreted yet (phase 1: raw "
                f"lines only). They have no extracted entities and no parsed fields, so entity:\"…\" and "
                f"field:value CANNOT match them — free text can, and does: `textMentions` is the count "
                f"over the WHOLE pool. Use the mention query for coverage claims, read the lines with "
                f"search_events(query='{phrase}', include='raw') and cite those ids. Never report the "
                f"exact-entity count as the total for the workspace while sources are uninterpreted.")
        elif mention["total"] > res["total"]:
            coverage["note"] = (
                "every source is interpreted, so the exact count is complete for this entity; the extra "
                "mentions are lines that merely contain the string (a longer IP, a substring, a quoted "
                "reference). Prefer the exact count and cite mentions only when you have read them.")
    except Exception as exc:  # noqa: BLE001 — the profile is still the answer
        coverage = {"available": False, "why": f"{type(exc).__name__}: {exc}"}

    n = _int(args, "sampleEvents", 5, 0, 10)
    picked: list[Any] = []
    if n and rows:
        step = len(rows) / float(n)
        picked = [rows[min(len(rows) - 1, int(i * step))] for i in range(min(n, len(rows)))]

    out: dict[str, Any] = {
        "value": value, "scope": scope, "query": query, "total": res["total"],
        "queryNote": "entity:\"…\" matches this entity EXACTLY, unlike free text.",
        "coverage": coverage,
        "activity": _histogram(rows, "auto", PROFILE_BUCKETS, _epochs_of(res, rows)),
        "breakdown": facets,
        "graph": graph or {"available": True, "relations": [], "totalRelations": 0,
                           "note": "the entity graph IS built and this value is not a node in it — the "
                                   "counts above still stand, they come from the search index"},
        "sampleEvents": [_row(r, {"raw"}, PROFILE_RAW, 0) for r in store.stamp_membership(picked)],
        **_cost(res)}
    if not res["total"]:
        mentions = int((coverage or {}).get("textMentions") or 0)
        if mentions:
            # The case the analyst hit: nothing extracted, thousands of lines. Absence of an EXTRACTED
            # entity is not absence of evidence, and reporting it as such would be the silent-omission bug.
            why = ("Some sources are still raw (not interpreted) and carry no extracted entities at all."
                   if raw_sources else
                   "Every source is interpreted, so Iris read those lines and does not treat this value as "
                   "an entity (it may be a field value, part of a longer one, or text in a message).")
            out["note"] = (
                f"no event carries {value!r} as an EXTRACTED entity — but {mentions:,} log line(s) contain "
                f"the string. {why} This is NOT absence of evidence: answer from the mentions, read them "
                f"with search_events(query='{phrase}', include='raw') and cite those ids.")
        else:
            out["note"] = (f"no event in this workspace carries {value!r} as an extracted entity, and no log "
                           "line contains the string either — it is genuinely not in the ingested logs, "
                           "which is itself a finding.")
    return _fit_profile(out)


@tool("graph_path",
      "Shortest chain of typed relations between two entities — 'how does this IP reach that file?'. "
      "Use it to prove or disprove a pivot before claiming one.",
      {"from": {"type": "string", "description": "start node id"},
       "to": {"type": "string", "description": "end node id"},
       "maxHops": {"type": "integer", "description": "1-8 (default 4)"},
       "scope": {"type": "string", "enum": ["all", "case"]}},
      ["from", "to"])
def _graph_path(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    store = _store()
    gb = _graph(ctx, _scope(args))
    a, b = _s(args.get("from"), 300), _s(args.get("to"), 300)
    nodes, edges = gb.shortest_path(a, b, _int(args, "maxHops", 4, 1, 8))
    return {"found": bool(nodes), "path": [n.id for n in nodes],
            "edges": [{"source": e.source, "relation": e.relation, "target": e.target, "count": e.count,
                       "why": _s(e.why, 200)} for e in edges]}


@tool("list_iocs",
      "Indicators of compromise already known: extracted from detection-bearing events plus any recorded "
      "by hand or by a previous run, each with first/last seen and the events it was seen in.",
      {"scope": {"type": "string", "enum": ["all", "case"]},
       "limit": {"type": "integer", "description": "1-50 (default 30)"}})
def _list_iocs(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    from ..routers.iocs import _all_iocs
    every = _all_iocs(_scope(args))
    out = every[: _int(args, "limit", 30, 1, MAX_ROWS)]
    return {"total": len(every), "shown": len(out),
            "iocs": [{"id": i.id, "kind": i.kind, "value": i.value, "count": i.count, "manual": i.manual,
                      "addedBy": i.addedBy, "firstSeen": i.firstSeen, "lastSeen": i.lastSeen,
                      "files": i.files[:5], "eventIds": [h.eventId for h in i.hits]} for i in out]}


@tool("list_notes",
      "The analyst's case notes, oldest first, with their authors — including notes written by earlier AI runs.",
      {"limit": {"type": "integer", "description": "1-50 (default 20)"}})
def _list_notes(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    store = _store()
    with store.lock:
        notes = list(store.notes)
    total = len(notes)
    notes = notes[-_int(args, "limit", 20, 1, MAX_ROWS):]
    return {"total": total, "shown": len(notes),
            "notes": [{"id": n.id, "author": n.author, "createdAt": n.createdAt, "text": _s(n.text, 1000),
                       **({"textCut": len(n.text) - 1000} if len(n.text) > 1000 else {}),
                       "refs": [{"kind": r.kind, "value": r.value} for r in n.refs]} for n in notes]}


@tool("get_case_state",
      "The current workspace: whether a case exists at all, its id/name/summary, how many events are in "
      "the pool, how many are curated into the case set, and the labels in use. Call this first.",
      {})
def _get_case_state(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    store = _store()
    c = store.case()
    out = {"hasCase": not c.pending, "caseId": c.id, "name": c.name, "summary": getattr(store, "summary", ""),
           "analyst": c.analyst, "poolEventCount": c.poolEventCount, "caseEventCount": c.eventCount,
           "caseSetSize": len(c.caseSet), "labels": store.case_labels(), "notes": len(c.notes),
           "sources": len(c.sources), "librarySources": len(c.librarySources),
           "poolLoading": c.poolLoading}
    if c.pending:
        # The analyst's rule: a case-less workspace is not a reason to leave findings in the chat.
        out["note"] = ("no case exists — the workspace is case-less. Search, counts and the graph work "
                       "without one, but every write (events, timeline, indicators, notes, links) needs a "
                       "case. If this objective is an investigation, call create_case NOW (name it for the "
                       "objective) before your first finding, then record as you go.")
    else:
        # The active case is whatever was open when this run started — NOT, by itself, the case for
        # this objective. Say so in the answer the model reads first, with enough of the case (name,
        # summary, what is in it) to judge whether the objective is about it.
        made_here = any(a.get("tool") == "create_case" and not a.get("undone") for a in ctx.actions)
        out["createdAt"] = c.createdAt
        out["createdByThisRun"] = made_here
        if not made_here:
            out["note"] = (f"case {c.id} '{c.name}' is active because it was open when this run started, "
                           "not because it is about this objective. Write into it ONLY if the objective is "
                           "about this case (its name / summary / notes match, or the analyst said 'this "
                           "case'). If the analyst asked for a NEW case, or this is a different "
                           "investigation, call create_case; if they named another existing case, "
                           "list_cases + activate_case. Never rename or re-summarise this case to fit a "
                           "different investigation.")
    return out


# ================================================== READ tools that answer N questions in ONE call
#
# Every tool above answers one question. That is the right shape for a tool and the wrong shape for an
# investigation: orienting in a workspace is five questions, triaging a list of addresses is one
# question per address, and a model that has to spend a whole model turn on each of them runs out of
# steps before it runs out of leads. Each tool here is a BATCH of an existing question, computed in
# the backend, and none of them can disagree with the single-question version because they go through
# the same `_matching` / `_aggregate` / store accessors.
#
# They are also what makes a WORKER agent (ai/subagents.py) worth delegating to: a worker has ten
# steps, so "twelve counts in one call" is the difference between an answer and a partial one.

BATCH_MAX = 12          # queries one batch_query call may carry
PROFILE_MAX = 10        # entities one profile_entities call may carry
PIVOT_ENTITIES = 8      # entities find_related_events will pivot on
MIN_AGENTS = 2          # delegate_investigation refuses fewer — see ai/subagents.py
# The key a task's question arrives under. `objective` is what the schema declares, but a local
# model writes `task` or `question` at least as often, and the old filter simply dropped anything
# that was not `objective` — so a perfectly good three-agent delegation became "you sent 0 tasks"
# and the lead gave up and did the work itself. The value is free text whatever it is called, so
# accepting the obvious spellings costs nothing and is the difference between agents running and
# never running at all. A bare string is a task too.
TASK_KEYS = ("objective", "task", "question", "goal", "prompt", "description", "instruction")
MAX_AGENT_TASKS = 6
# `delegate_investigation` runs several agents, each with a tool loop of its own, so the 90 s that is
# right for one query would abandon the call while they were still working and throw away every report
# at once. The agents size their own clock from what is left of THIS factor (subagents.run_tasks).
DELEGATE_BUDGET_FACTOR = 4.0


def _entity_query(value: str) -> str:
    """`entity:"..."` for one value, escaped by the graph's own definition of that query.

    `GraphBuilder.node_query` is the single implementation: a colon inside the value (a URL, an
    ip:port) splits into another field:value term if it is not escaped, so a hand-rolled quote here
    would silently search for something else. One definition, or the graph and the tools disagree
    about what "this entity's events" means.
    """
    from ..graph import GraphBuilder
    return GraphBuilder.node_query(value)


def _phrase(value: str) -> str:
    """The FREE-TEXT form of a value: a quoted phrase, which reaches raw (phase 1) lines too."""
    return '"' + value.replace(chr(92), chr(92) * 2).replace(chr(34), chr(92) + chr(34)) + '"'


@tool("workspace_overview",
      "ORIENT IN ONE CALL — what is in this workspace, what state it is in, and what has already "
      "fired. Returns the sources with their event counts, parsers, time ranges, parsed field names and "
      "whether each is still RAW (phase 1, so entity:/field: queries cannot reach it), the pool totals and window, the "
      "active case, the detection roll-up and the entity-graph findings when those are already built, "
      "and the enrichment backlog. This replaces the get_case_state + list_sources + list_detections + "
      "list_graph_findings opening and costs one step instead of four. It NEVER builds anything: if "
      "the detection roll-up or the graph is still building it says so in `omitted` rather than "
      "waiting or returning an empty list — an omission is not an absence of evidence.",
      {"sources": {"type": "integer", "description": "source rows to return, 1-100 (default 25), largest first"},
       "detections": {"type": "integer", "description": "detection rules to return, 1-40 (default 10)"}})
def _workspace_overview(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    from .. import anomalies as anomalies_mod
    from .. import graph_findings
    store = _store()
    c = store.case()
    n_src = _int(args, "sources", 25, 1, 100)
    n_det = _int(args, "detections", 10, 1, 40)

    rows: list[dict[str, Any]] = []
    raw_events = 0
    try:
        catalog = field_catalog()
    except Exception:  # noqa: BLE001 — orientation must never fail on a reporting detail
        catalog = {}
    for src, origin in [(s, "case") for s in c.sources] + [(s, "library") for s in c.librarySources]:
        enrich = str(getattr(src, "enrich", "") or "enriched")
        interpreted = enrich == "enriched"
        if not interpreted:
            raw_events += int(src.events or 0)
        # the parsed field NAMES this source carries (sampled, commonest first) — what a field:value
        # term can actually name, so the next call does not have to be a discovery call
        fnames = [k for k, _c, _e in (catalog.get(src.id) or [])[:24]]
        rows.append({"id": src.id, "file": src.file, "parser": src.parser, "events": int(src.events or 0),
                     "state": src.state, "origin": origin, "enrich": enrich,
                     "interpreted": interpreted,
                     "range": list(src.range) if src.range else None,
                     **({"fields": fnames} if fnames else {}),
                     **({"error": _s(getattr(src, "error", ""), 200)} if getattr(src, "error", "") else {})})
    rows.sort(key=lambda r: -r["events"])
    # The pool's window is the union of the sources' own ranges — O(sources), never a walk of the pool.
    lo = min((r["range"][0] for r in rows if r["range"]), default=None)
    hi = max((r["range"][1] for r in rows if r["range"]), default=None)

    out: dict[str, Any] = {
        "pool": {"events": c.poolEventCount, "sources": len(rows), "caseSources": len(c.sources),
                 "librarySources": len(c.librarySources), "loading": c.poolLoading,
                 "first": lo, "last": hi},
        "sources": rows[:n_src],
        "moreSources": max(0, len(rows) - n_src),
        "case": {"hasCase": not c.pending, "caseId": c.id, "name": c.name,
                 "summary": _s(getattr(store, "summary", ""), 600), "caseSetSize": len(c.caseSet),
                 "notes": len(c.notes), "eventCount": c.eventCount},
    }
    omitted: list[dict[str, Any]] = []
    try:
        enr = c.enrichment
        out["enrichment"] = {"counts": dict(getattr(enr, "counts", {}) or {}),
                             "pending": getattr(enr, "pending", 0), "outstanding": getattr(enr, "outstanding", 0)}
    except Exception:  # noqa: BLE001 — orientation must never fail on a reporting detail
        pass
    if raw_events:
        out["coverage"] = {
            "uninterpretedSources": [r["file"] for r in rows if not r["interpreted"]][:20],
            "uninterpretedEvents": raw_events,
            "note": "these sources are still RAW: their lines are in the pool and fully searchable by "
                    "FREE TEXT, but they carry no parsed fields and no extracted entities, so "
                    "entity:\"…\" and field:value cannot match them. Use the bare value as free text "
                    "for any coverage question, and never call something absent on an entity: query "
                    "alone while this list is non-empty."}

    # NON-BLOCKING, both of them. This is the first call of a run and the rule the whole tool layer is
    # built on (see `entity_profile`) is that the first call may never start or wait for a derived
    # build: at 11 M events that is minutes with the run parked at step 1.
    dets = anomalies_mod.ready()
    if dets is None:
        st = anomalies_mod.status() or {}
        omitted.append({"what": "detections", "state": st.get("state"), "pct": st.get("pct"),
                        "note": st.get("note") or "the detection roll-up is still building",
                        "instead": "call list_detections later in the run (it waits, bounded), or "
                                   "search sev:critical OR sev:high directly"})
    else:
        out["detections"] = [{"ruleId": a.ruleId, "name": a.name, "sev": a.sev, "hits": a.hits,
                              "firstSeen": a.firstSeen, "lastSeen": a.lastSeen,
                              "sampleEventIds": [e.id for e in a.sample][:3]} for a in dets[:n_det]]
        out["detectionRules"] = len(dets)
    # WHOLE POOL, always: this is the orientation call, and the case set is a curated subset that
    # answers a different question (get_case_set does). The tool declares no `scope` parameter, and
    # `validate_args` refuses anything it does not declare, so there is nothing to read from `args`.
    gf, gstat = graph_findings.ready("all")
    if gf is None:
        omitted.append({"what": "graphFindings", "state": (gstat or {}).get("state"),
                        "note": "the entity graph has not been built for this pool yet",
                        "instead": "call list_graph_findings later (it waits, bounded); entity_profile "
                                   "and aggregate_events need no graph at all"})
    else:
        out["graphFindings"] = {"total": len(gf),
                                "top": [{"rule": f.name, "sev": f.sev, "entity": f.nodeValue,
                                         "what": _s(f.summary, 200)} for f in gf[:8]]}
    if omitted:
        out["omitted"] = omitted
    return out


@tool("batch_query",
      "ASK UP TO TWELVE QUESTIONS IN ONE CALL — the fastest way to explore. Each entry is a DSL query "
      "with a label; you get back the EXACT number of matching events for each, and a grouped "
      "breakdown for any entry that names a `groupBy`. This is how you test a hypothesis against a "
      "list of candidates (twelve accounts, twelve ports, twelve sources, a rule's condition against "
      "each log) without spending twelve model turns on it. A query that is malformed comes back with "
      "its own `error` and the other entries still answer — one bad query never costs you the batch. "
      "Counts are computed over every match, never sampled. " + DSL_REF,
      {"queries": {"type": "array",
                   "description": f"1-{BATCH_MAX} questions. Each: {{label, query, groupBy?, top?}} — "
                                  "`label` is your own name for it and comes back on the result; "
                                  "`groupBy` is any field name (source, host, user, sev, detection, "
                                  "entity, or a parsed field) and adds a count-descending breakdown.",
                   "items": {"type": "object", "properties": {
                       "label": {"type": "string"},
                       "query": {"type": "string"},
                       "groupBy": {"type": "string"},
                       "top": {"type": "integer", "description": "groups to return for this entry (default 10)"}}}},
       "sources": {"type": "string", "description": "comma-separated source ids applied to EVERY query"},
       "sev": {"type": "string"}, "from": {"type": "string"}, "to": {"type": "string"},
       "scope": {"type": "string", "enum": ["all", "case"]}},
      ["queries"])
def _batch_query(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    raw = args.get("queries")
    if not isinstance(raw, list) or not raw:
        raise ToolError("queries must be a non-empty array of {label, query, groupBy?} objects.")
    if len(raw) > BATCH_MAX:
        raise ToolError(f"batch_query takes at most {BATCH_MAX} queries per call — you sent {len(raw)}. "
                        "Split them across two calls (you can send both calls in the same reply and "
                        "they will run at the same time).")
    shared = {k: args.get(k) for k in ("sources", "sev", "from", "to", "scope") if args.get(k) is not None}
    results: list[dict[str, Any]] = []
    for i, item in enumerate(raw):
        # Interruptible between entries: twelve queries over a large pool is real work, and the whole
        # point of ctx.check() is that a Stop lands inside a tool rather than after it.
        ctx.check("batch_query")
        if not isinstance(item, dict):
            results.append({"label": f"#{i + 1}", "error": "each entry must be an object with a `query`"})
            continue
        label = _s(item.get("label"), 120) or f"#{i + 1}"
        q = str(item.get("query") or "")
        group = _s(item.get("groupBy"), 80).strip()
        try:
            call = {**shared, "query": q}
            if group:
                res = _matching(call)
                top = _int(item, "top", 10, 1, MAX_GROUPS)
                g = _grouped(res["rows"], group, top, need_span=False)
                entry = {"label": label, "query": q, "total": res["total"], "groupBy": group,
                         "distinctGroups": g["distinct"], "withoutField": g["missing"],
                         "groups": g["groups"], "truncated": g["distinct"] > top, **_cost(res)}
                for k in ("groupedFrom", "fieldHint"):
                    if k in g:
                        entry[k] = g[k]
            else:
                res = _matching(call, cap=1)
                entry = {"label": label, "query": q, "total": res["total"], **_floor(res), **_cost(res)}
            if not res["total"]:
                hint = explain_zero(call)
                if hint:
                    entry["zeroHint"] = hint
            results.append(entry)
        except ToolError as exc:
            # A malformed query is the common case and it must not cost the other eleven answers.
            results.append({"label": label, "query": _s(q, 300), "error": str(exc)})
        except Exception as exc:  # noqa: BLE001
            results.append({"label": label, "query": _s(q, 300), "error": f"{type(exc).__name__}: {exc}"})
    hits = [r for r in results if r.get("total")]
    return {"queries": len(results), "withMatches": len(hits),
            "results": results,
            "note": "counts are exact over every match, not sampled (one marked atLeast is a lower bound). "
                    "A query with total 0 matched "
                    "nothing — check it is not a raw-source coverage problem before calling it absence "
                    "(see workspace_overview → coverage)."}


def _entity_row(value: str, args: dict[str, Any], samples: int) -> dict[str, Any]:
    """One compact entity profile: what the extractor found, what the raw text says, and where."""
    exact = _matching({**args, "query": _entity_query(value)})
    rows = exact["rows"]
    row: dict[str, Any] = {"value": value, "extractedEvents": exact["total"]}
    if rows:
        srcs, _n = _count_by(rows, "source", 4)
        hosts, _n = _count_by(rows, "host", 4)
        users, _n = _count_by(rows, "user", 4)
        sevs, _n = _count_by(rows, "sev", 10)
        dets, ndet = _count_by(rows, "detection", 4)
        stamped = [e.ts for e in rows if e.ts]
        row.update({
            "first": min(stamped) if stamped else None,
            "last": max(stamped) if stamped else None,
            "sources": [{"value": v, "count": n} for v, n in srcs],
            "hosts": [{"value": v, "count": n} for v, n in hosts],
            "users": [{"value": v, "count": n} for v, n in users],
            "severity": dict(sevs),
            "detections": [{"ruleId": v, "count": n} for v, n in dets],
            "detectionRules": ndet,
            "sampleEventIds": [e.id for e in rows[:samples]],
        })
    # The free-text count is the COVERAGE half and it is the whole reason this tool is not just N
    # count_events calls: on a raw-first workspace the extracted count is a count of the INTERPRETED
    # subset, and reporting it as the total is the silent-omission bug this project keeps fighting.
    mention = _matching({**args, "query": _phrase(value)}, cap=1)
    row["mentions"] = mention["total"]
    if _floor(mention):
        row["mentionsAtLeast"] = True
    if mention["total"] > exact["total"]:
        why = ("the difference can be sources that are still raw, or longer values that contain it"
               if _uninterpreted_sources() else
               "every source is interpreted, so the rest are longer values or messages that contain it")
        row["coverageNote"] = (f"{mention['total']} lines MENTION this value but only "
                               f"{exact['total']} have it as an extracted entity — {why}. Use the "
                               "free-text form for coverage.")
    return row


@tool("profile_entities",
      "PROFILE UP TO TEN ENTITIES IN ONE CALL — triage a list of addresses, accounts, hosts or hashes "
      "without a call each. For every value: the exact number of events that carry it as an extracted "
      "entity, the number of lines that MENTION it (which is larger wherever sources are still raw, "
      "and that gap is reported), first and last seen, the top sources / hosts / users, the severity "
      "mix, which detection rules fired on it, and citable sample event ids. Use entity_profile "
      "(singular) when you want ONE entity in full — its histogram, its graph relations and more "
      "sample lines. Use this when you have a LIST and need to know which of them matter.",
      {"values": {"type": "array", "items": {"type": "string"},
                  "description": f"1-{PROFILE_MAX} entity values exactly as they appear in the logs — "
                                 "an IP, a user, a host, a process, a file path, a hash, a domain"},
       "samples": {"type": "integer", "description": "sample event ids per entity, 0-5 (default 3)"},
       "sources": {"type": "string"}, "sev": {"type": "string"},
       "from": {"type": "string"}, "to": {"type": "string"},
       "scope": {"type": "string", "enum": ["all", "case"]}},
      ["values"])
def _profile_entities(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    raw = args.get("values")
    if isinstance(raw, str):
        raw = [v.strip() for v in raw.split(",")]
    if not isinstance(raw, list) or not raw:
        raise ToolError("values must be a non-empty array of entity values.")
    values = [_s(v, 200).strip() for v in raw if _s(v, 200).strip()]
    if not values:
        raise ToolError("values must be a non-empty array of entity values.")
    if len(values) > PROFILE_MAX:
        raise ToolError(f"profile_entities takes at most {PROFILE_MAX} values per call — you sent "
                        f"{len(values)}. Send the rest in a second call (both calls in one reply run "
                        "at the same time).")
    samples = _int(args, "samples", 3, 0, 5)
    shared = {k: args.get(k) for k in ("sources", "sev", "from", "to", "scope") if args.get(k) is not None}
    out: list[dict[str, Any]] = []
    for v in values:
        ctx.check("profile_entities")
        try:
            out.append(_entity_row(v, shared, samples))
        except ToolError as exc:
            out.append({"value": v, "error": str(exc)})
        except Exception as exc:  # noqa: BLE001
            out.append({"value": v, "error": f"{type(exc).__name__}: {exc}"})
    present = [r for r in out if (r.get("extractedEvents") or 0) or (r.get("mentions") or 0)]
    return {"profiled": len(out), "present": len(present), "entities": out,
            "note": "an entity with extractedEvents 0 AND mentions 0 does not appear in this workspace "
                    "at all. One with mentions > extractedEvents appears in a source that is still raw "
                    "— cite it from the free-text query, not the entity: one."}


@tool("find_related_events",
      "WHAT ELSE WAS HAPPENING — the pivot, in one call. Give it the event ids you already care about "
      "and it takes the entities those events carry (addresses, accounts, hosts, processes, hashes), "
      "widens the time window around them, and reports what else in the WHOLE pool shares those "
      "entities: which logs, which hosts, which users, which other entities co-occur, how the activity "
      "is distributed in time, and sample ids to read. This is the call that turns one alert into an "
      "investigation, and it replaces the get_event / read its entities / search each one sequence.",
      {"eventIds": {"type": "array", "items": {"type": "string"},
                    "description": "the events to pivot FROM, 1-40 of them"},
       "windowMinutes": {"type": "integer",
                         "description": "how far either side of those events to look, 1-10080 (default 30)"},
       "entities": {"type": "array", "items": {"type": "string"},
                    "description": "pivot on THESE values instead of everything the events carry — "
                                   "use it when the events name a busy entity you do not care about"},
       "limit": {"type": "integer", "description": "sample events to return, 0-25 (default 8)"},
       "scope": {"type": "string", "enum": ["all", "case"]}},
      ["eventIds"])
def _find_related_events(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    from ..store import _iso_to_epoch
    from math import isfinite
    store = _store()
    ids = _ids(args, "eventIds", cap=40)
    if not ids:
        raise ToolError("eventIds is required — give the events you want to pivot from.")
    seeds = [store.event(i) for i in ids]
    missing = [i for i, e in zip(ids, seeds) if e is None]
    seeds = [e for e in seeds if e is not None]
    if not seeds:
        raise ToolError("none of those event ids exist in this workspace: " + ", ".join(ids[:10]) +
                        ". Search for the real ids first — never pass ids you have not seen returned.")

    want = [_s(v, 200).strip() for v in (args.get("entities") or []) if _s(v, 200).strip()]
    if want:
        pivots = want[:PIVOT_ENTITIES]
    else:
        # Rank the seeds' entities by how many of the SEEDS carry them: the value that ties the seed
        # events together is the one worth pivoting on, not whichever happened to be extracted first.
        tally: dict[str, int] = {}
        for e in seeds:
            for v in e.entities:
                tally[v] = tally.get(v, 0) + 1
        pivots = [v for v, _n in sorted(tally.items(), key=lambda kv: (-kv[1], kv[0]))][:PIVOT_ENTITIES]
    if not pivots:
        return {"seeds": len(seeds), "pivots": [], "missing": missing,
                "note": "these events carry NO extracted entities — they are from a source that is "
                        "still in phase 1 (raw). There is nothing to pivot on structurally. Read the "
                        "lines with get_events(include='raw'), pick the values out of the text "
                        "yourself, and search for them as free text (or enrich the source first)."}

    span = [_iso_to_epoch(e.ts) for e in seeds]
    span = [t for t in span if isfinite(t)]
    minutes = _int(args, "windowMinutes", 30, 1, 10080)
    frm = to = None
    if span:
        pad = minutes * 60
        frm = datetime.fromtimestamp(min(span) - pad, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        to = datetime.fromtimestamp(max(span) + pad, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    query = " OR ".join(_entity_query(v) for v in pivots)
    call: dict[str, Any] = {"query": query, "scope": _scope(args)}
    if frm:
        call["from"], call["to"] = frm, to
    res = _matching(call, positions=True)
    rows = res["rows"]
    seed_ids = {e.id for e in seeds}
    own = [i for i, e in enumerate(rows) if e.id in seed_ids]
    others, epochs = rows, _epochs_of(res, rows)
    if own:
        import numpy as np
        others = list(rows)
        for i in reversed(own):
            del others[i]
        epochs = None if epochs is None else np.delete(epochs, own)

    def top(field: str, n: int = 6) -> list[dict[str, Any]]:
        return [{"value": v, "count": n_} for v, n_ in _count_by(others, field, n)[0]]

    pivot_set = set(pivots)
    co, n_co = _count_by(others, "entity", 12 + len(pivot_set))
    limit = _int(args, "limit", 8, 0, 25)
    step = max(1, len(others) // limit) if limit and len(others) > limit else 1
    picked = others[::step][:limit] if limit else []
    out = {
        "seeds": len(seeds), "pivots": pivots,
        "window": {"from": frm, "to": to, "paddedByMinutes": minutes} if frm else
                  {"note": "the seed events have no parsed timestamp, so the whole pool was searched"},
        "query": query,
        "relatedEvents": len(others),
        "bySource": top("source"), "byHost": top("host"), "byUser": top("user"),
        "bySeverity": dict(_count_by(others, "sev", 10)[0]),
        "byDetection": top("detection", 5),
        "coOccurringEntities": [{"value": v, "count": n} for v, n in co if v not in pivot_set][:12],
        "distinctCoOccurring": max(0, n_co - len(pivot_set)),
        "timeline": _histogram(others, "auto", 24, epochs) if others else None,
        "sampleEventIds": [e.id for e in picked],
        **_cost(res),
    }
    if missing:
        out["missingEventIds"] = missing
    if len(_all_ids(args, "eventIds")) > len(ids):
        out["ignoredEventIds"] = len(_all_ids(args, "eventIds")) - len(ids)
    if picked:
        raw_cap, field_cap = _detail_caps(len(picked))
        out["rows"] = [_row(r, {"raw"}, raw_cap, field_cap) for r in store.stamp_membership(picked)]
    return _fit_rows(out)


# ================================================================== FOLLOWING THE THREAD
#
# `find_related_events` answers ONE hop: here are the seeds, here is what shares their entities. An
# investigation is not one hop. The address names an account, the account touches a host, the host
# runs a process, the process writes a file — and every one of those steps used to cost a whole model
# turn: read the result, pick a value out of it, write another call. Measured on the analyst's own
# gateway, a model turn is ~30 s and a tool call is ~0.5 s, so a four-hop thread spent two minutes of
# a ten-minute run deciding what to type, and a smaller model frequently lost the thread halfway and
# went back to the seed.
#
# `trace_thread` does the walk in the backend. It is a bounded breadth-first expansion over the
# co-occurrence of entities, and the whole value is in WHICH neighbours it keeps, because the naive
# answer — the ones that co-occur most — returns the proxy, the resolver and the domain controller
# every single time. See `_thread_score`.
#
# Three rules it shares with the rest of this module:
#   • it never BUILDS a derived structure (the entity graph is used when it is already there, and
#     its absence is declared, never quietly worked around);
#   • nothing is omitted silently — the hubs it refuses to expand come back in `infrastructure`
#     with their numbers, because "I did not follow this" and "this leads nowhere" are different
#     facts about the evidence;
#   • every connection cites REAL event ids from the events that actually carry BOTH ends, so a
#     claim about a link opens on the evidence for that link and not for one of its endpoints. That
#     is the same rule `graph_rules._cite_edge` exists for.

TRACE_HOPS_MAX = 3
TRACE_BRANCH_MAX = 6
TRACE_ROW_CAP = 2500      # events sampled per expansion
TRACE_NODES_MAX = 60      # nodes one trace may report
TRACE_EDGE_IDS = 6        # citations kept per connection
TRACE_HUB_DEGREE = 24     # distinct co-occurring entities past which a node is treated as infrastructure
TRACE_LEAD_CAP = 12       # unexpanded nodes offered back as leads (ai/ledger.py absorbs these)
TRACE_MAX_EXPANSIONS = 80  # searches one walk may make, whatever the hops and branch allow
# Seconds of the call's own budget kept in reserve. A walk is many searches and each one can be
# slow on a pool whose index is cold (measured elsewhere in this project: 3-7 s on the scan path),
# so a wide trace can genuinely run out. Stopping EARLY and returning what it has is much better
# than `ctx.check()` refusing the call at the deadline, which throws away every hop it already
# walked - the same reasoning as `delegate_investigation`'s longer rope, from the other end.
TRACE_RESERVE_SEC = 8.0

_HEX = re.compile(r"^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$", re.I)
_DOMAINISH = re.compile(r"^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$", re.I)


def _guess_kind(value: str) -> str:
    """The TYPE of an entity value, from the value alone.

    The entity graph knows this properly, but it is often not built and this tool may not build it
    (see `entity_profile`'s rule). A guess is enough for what it is used for here — weighting a lead
    and labelling a node — and it is never presented as the graph's own typing.
    """
    from ..graph import plausible_ip
    v = (value or "").strip()
    if not v:
        return "entity"
    if plausible_ip(v):
        return "ip"
    if "@" in v and "." in v.split("@")[-1]:
        return "email"
    if _HEX.match(v):
        return "hash"
    if "/" in v or "\\" in v:
        return "file"
    if _DOMAINISH.match(v):
        return "domain"
    return "entity"


#: How much a neighbour's TYPE is worth following. An address, an account and a hash are what an
#: investigation pivots on; a port or a bare number almost never is.
_TRACE_KIND_WEIGHT = {"ip": 1.15, "email": 1.1, "hash": 1.2, "domain": 1.05, "file": 0.85,
                      "entity": 1.0}


def _thread_score(shared: int, sampled: int, sev_hits: int, det_hits: int, hubbiness: int,
                  kind: str) -> float:
    """How worth following a neighbour is. The ranking IS this tool.

    Ranking by raw co-occurrence returns the busiest thing in the workspace, which is the proxy, the
    resolver or the domain controller — true, useless, and the same answer for every seed. What makes
    a connection interesting is not how big it is but how SPECIFIC:

      • FOCUS — the share of the node's own activity that involves this neighbour. A neighbour on
        90 % of an account's events is that account's story; one on 2 % is background.
      • SEVERITY and DETECTIONS on the events that carry BOTH ends. Somebody else's judgement that
        the shared events matter is the cheapest good signal available here.
      • HUBBINESS — how many of the nodes already expanded also touch it. Infrastructure touches
        everything, and it is the one property that separates it from a pivot without needing a
        global count of anything. Past `TRACE_HUB_DEGREE` a node is not expanded at all and is
        reported as infrastructure instead.
      • a small floor on RARE neighbours, because a value seen three times next to a compromised
        account is a better lead than one seen three thousand times.
    """
    if shared <= 0 or sampled <= 0:
        return 0.0
    focus = min(1.0, shared / float(sampled))
    sev = (sev_hits / float(shared)) if shared else 0.0
    det = (det_hits / float(shared)) if shared else 0.0
    rare = 1.15 if shared <= 4 else (0.85 if shared > 0.8 * sampled else 1.0)
    hub = 1.0 / (1.0 + 0.45 * max(0, hubbiness - 1))
    return round(focus * (1.0 + 0.7 * sev + 0.8 * det) * rare * hub
                 * _TRACE_KIND_WEIGHT.get(kind, 1.0), 4)


def _fit_trace(out: dict[str, Any], budget: int = ROW_BUDGET) -> dict[str, Any]:
    """Fit a thread trace into ONE tool result, shedding in a stated order.

    Measured on the SAMPLE CASE (2,548 events, the smallest pool this repo has) a three-hop trace
    came out at 15.4 kB against a 6,000-character clip — and `investigator._clip` cuts from the END,
    so the model would have been handed a JSON document truncated mid-object. That is worse than a
    smaller answer in every way: it is unreadable, and nothing says so.

    The shedding order is the answer's own priority. The CHAINS go last because a path from a seed
    to something three hops away IS the finding; the per-connection citations go late because a
    connection nobody can open is an assertion; what goes first is breadth (weak connections, distant
    nodes) and decoration (the log names, the timestamps), which is detail the model can re-ask for
    with a narrower trace. Everything shed is counted and stated, never silently dropped — a trace
    that quietly returned half its connections would read as "these are the connections".
    """
    def trim(key: str, n: int) -> Callable[[], None]:
        def go() -> None:
            rows = out.get(key)
            if isinstance(rows, list) and len(rows) > n:
                out[key + "Dropped"] = out.get(key + "Dropped", 0) + len(rows) - n
                del rows[n:]
        return go

    def trim_connections(n: int) -> Callable[[], None]:
        """Trim the connection list, but NEVER a link a returned CHAIN walks.

        Found by `test_a_chain_is_returned_as_a_chain` going red: the plain trim above dropped a
        connection that a path depended on, so the answer claimed `a -> b -> c` and carried no
        evidence for `a -> b`. A chain whose steps cannot be opened is exactly the assertion this
        tool exists not to make — and the chain is the FINDING, so the rest of the list gives way to
        it rather than the other way round.
        """
        def go() -> None:
            rows = out.get("connections")
            if not isinstance(rows, list) or len(rows) <= n:
                return
            need = set()
            for p in out.get("paths") or []:
                chain = p.get("chain") or []
                for a, b in zip(chain, chain[1:]):
                    need.add((a, b))
                    need.add((b, a))
            keep = [c for c in rows if (c.get("from"), c.get("to")) in need]
            rest = [c for c in rows if (c.get("from"), c.get("to")) not in need]
            kept = keep + rest[:max(0, n - len(keep))]
            out["connectionsDropped"] = out.get("connectionsDropped", 0) + len(rows) - len(kept)
            # back into the answer's own order (strongest first), so the list still reads as a ranking
            order = {id(c): i for i, c in enumerate(rows)}
            rows[:] = sorted(kept, key=lambda c: order[id(c)])
        return go

    def thin(key: str, field: str, n: int) -> Callable[[], None]:
        def go() -> None:
            for r in out.get(key) or []:
                v = r.get(field)
                if isinstance(v, list) and len(v) > n:
                    del v[n:]
        return go

    def drop(key: str, field: str) -> Callable[[], None]:
        def go() -> None:
            for r in out.get(key) or []:
                r.pop(field, None)
        return go

    # The CHAINS are trimmed before the second and third pass over the connections, and that
    # ordering is load-bearing rather than aesthetic: `trim_connections` keeps every link a
    # surviving chain walks, so while six chains are held nothing below them can free much. Cutting
    # the chain list first releases the links it was protecting. Chains are never taken below one —
    # a trace with no chain in it has lost the thing it was called for.
    return _shed(out, budget, [
        ("weaker connections", trim_connections(24)),
        ("the log names on each connection", drop("connections", "logs")),
        ("distant nodes", trim("nodes", 30)),
        ("each node's first and last timestamp", drop("nodes", "first")),
        ("...and its last", drop("nodes", "last")),
        ("the source list on each node", drop("nodes", "sources")),
        ("some chains", trim("paths", 3)),
        ("more connections", trim_connections(14)),
        ("fewer citations per connection", thin("connections", "eventIds", 3)),
        ("the explanation of each connection", drop("connections", "why")),
        ("more nodes", trim("nodes", 16)),
        ("how many neighbours each node had", drop("nodes", "distinctNeighbours")),
        ("all but the strongest chain", trim("paths", 1)),
        ("connections that no chain walks", trim_connections(8)),
        ("one citation per connection", thin("connections", "eventIds", 1)),
        ("all but the nearest nodes", trim("nodes", 8)),
    ], "to fit one tool result. For the full detail of one part of this, trace again from a node in "
       "it with fewer hops, a smaller branch or a narrower windowMinutes.")


@tool("trace_thread",
      "FOLLOW THE THREAD, SEVERAL HOPS AT ONCE — the call that turns a lead into an investigation. "
      "Give it the events or the entities you are standing on and it walks the connections for you: "
      "what shares events with them, what shares events with THAT, and so on for up to three hops, "
      "returning the nodes it reached, the connections between them with real event ids for each "
      "connection, and the chains that lead from your seed to whatever it found. It is "
      "find_related_events repeated automatically, and it is the difference between spending four "
      "model turns walking ip -> account -> host -> process and spending one. "
      "IT RANKS BY SPECIFICITY, NOT BY VOLUME: a neighbour is followed because a large share of the "
      "node's own activity involves it, or because the shared events carry detections or high "
      "severity — not because it is busy. Anything that touches everything (a proxy, a resolver, a "
      "domain controller) is reported in `infrastructure` and deliberately NOT expanded, so read "
      "that list before concluding something is absent. Use it right after a detection, an "
      "indicator or an entity_profile that found something; use find_related_events instead when "
      "one hop is genuinely all you want.",
      {"seedEventIds": {"type": "array", "items": {"type": "string"},
                        "description": "events to start from, 1-40 — their entities become the seeds"},
       "seedEntities": {"type": "array", "items": {"type": "string"},
                        "description": "start from these values instead of (or as well as) events: "
                                       "IPs, accounts, hosts, hashes, domains. 1-10"},
       "hops": {"type": "integer", "description": "how many steps to follow, 1-3 (default 2)"},
       "branch": {"type": "integer",
                  "description": "neighbours kept per node per hop, 1-6 (default 4). Raise it for a "
                                 "wide sweep, lower it to follow one line"},
       "windowMinutes": {"type": "integer",
                         "description": "bound the whole trace to this many minutes either side of the "
                                        "seed events, 0-10080. Default 120 when the seeds have "
                                        "timestamps; 0 means the whole pool, which on a busy entity "
                                        "traces its entire life rather than this incident"},
       "scope": {"type": "string", "enum": ["all", "case"]}},
      [], budget_factor=2.0)
def _trace_thread(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    from ..store import _iso_to_epoch
    from math import isfinite
    store = _store()
    scope = _scope(args)
    hops = _int(args, "hops", 2, 1, TRACE_HOPS_MAX)
    branch = _int(args, "branch", 4, 1, TRACE_BRANCH_MAX)

    ids = _ids(args, "seedEventIds", cap=40)
    seeds: list[str] = []
    missing: list[str] = []
    seed_events: list[Any] = []
    for i in ids:
        e = store.event(i)
        if e is None:
            missing.append(i)
        else:
            seed_events.append(e)
    for e in seed_events:
        for v in e.entities:
            if v not in seeds:
                seeds.append(v)
    for v in (args.get("seedEntities") or [])[:10]:
        v = _s(v, 200).strip()
        if v and v not in seeds:
            seeds.append(v)
    if not seeds:
        if ids and not seed_events:
            raise ToolError("none of those event ids exist in this workspace: " + ", ".join(ids[:10]) +
                            ". Search for the real ids first — never pass ids you have not seen returned.")
        if seed_events:
            return {"seeds": [], "missingEventIds": missing,
                    "note": "those events carry NO extracted entities — they are from a source still in "
                            "phase 1 (raw), so there is nothing to walk structurally. Read the lines "
                            "with get_events(include='raw'), pick the values out of the text yourself, "
                            "and pass them as seedEntities."}
        raise ToolError("trace_thread needs somewhere to start: pass seedEventIds (the events you are "
                        "standing on) or seedEntities (the values you want to follow), or both.")
    seeds = seeds[:10]

    # The time bound. A trace over the WHOLE pool of a busy address returns that address's entire
    # life; an incident is a window, and bounding it is what makes the connections mean "at the same
    # time" rather than "ever".
    minutes = _int(args, "windowMinutes", 120, 0, 10080)
    span = [t for t in (_iso_to_epoch(e.ts) for e in seed_events) if isfinite(t)]
    frm = to = None
    if minutes and span:
        pad = minutes * 60
        frm = datetime.fromtimestamp(min(span) - pad, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        to = datetime.fromtimestamp(max(span) + pad, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    nodes: dict[str, dict[str, Any]] = {}
    edges: dict[tuple[str, str], dict[str, Any]] = {}
    parent: dict[str, str] = {}
    hubbiness: dict[str, int] = {}
    infra: dict[str, dict[str, Any]] = {}
    engine = ""
    took = 0
    expansions = 0

    def note_node(value: str, hop: int) -> dict[str, Any]:
        n = nodes.get(value)
        if n is None:
            n = {"value": value, "kind": _guess_kind(value), "hop": hop, "events": None,
                 "sources": [], "first": "", "last": "", "detections": 0, "expanded": False}
            nodes[value] = n
        else:
            n["hop"] = min(n["hop"], hop)
        return n

    for v in seeds:
        note_node(v, 0)

    stopped = ""
    frontier = list(seeds)
    visited: set[str] = set(seeds)
    for hop in range(1, hops + 1):
        next_frontier: list[str] = []
        for value in frontier:
            if len(nodes) >= TRACE_NODES_MAX:
                stopped = stopped or f"the walk reached its {TRACE_NODES_MAX}-node ceiling"
                break
            if expansions >= TRACE_MAX_EXPANSIONS:
                stopped = stopped or f"the walk reached its {TRACE_MAX_EXPANSIONS}-search ceiling"
                break
            if ctx.remaining() <= TRACE_RESERVE_SEC:
                stopped = stopped or "the call ran low on time"
                break
            ctx.check(f"tracing the thread from {value}")
            call: dict[str, Any] = {"query": _entity_query(value), "scope": scope}
            if frm:
                call["from"], call["to"] = frm, to
            # up to 80 of these per call, so a total past the engine's look-ahead stays a floor and says so
            res = _matching(call, cap=TRACE_ROW_CAP, count=False)
            expansions += 1
            engine = engine or str(res.get("engine") or "")
            took += int(res.get("tookMs") or 0)
            rows = res["rows"]
            total = int(res.get("total") or len(rows))
            node = note_node(value, hop - 1)
            node["events"] = total
            if not res.get("totalExact", True):
                node["eventsAtLeast"] = True
            node["expanded"] = True
            node["sampled"] = len(rows) < total
            if rows:
                node["first"] = min(r.ts for r in rows if r.ts) if any(r.ts for r in rows) else ""
                node["last"] = max(r.ts for r in rows if r.ts) if any(r.ts for r in rows) else ""
                # `_count_by`, not `_aggregate`: this reads the value and nothing else, and
                # `_aggregate` maintains a first/last timestamp per group per event in Python -
                # 306 ms against 25 ms at 150,000 rows when `source_profile` measured it. A walk
                # does this once per expansion, up to TRACE_MAX_EXPANSIONS times.
                node["sources"] = [v for v, _n in _count_by(rows, "file", 4)[0]]
                node["detections"] = sum(1 for r in rows if r.detections)
            if not rows:
                continue

            # Co-occurrence over the node's own events, with the evidence for each pair kept as we go:
            # `shared` counts the events carrying BOTH ends, and `ids` are those events, which is what
            # makes a connection openable on its own evidence rather than on one endpoint's.
            pair: dict[str, dict[str, Any]] = {}
            for r in rows:
                sev_hit = 1 if r.sev in ("critical", "high") else 0
                det_hit = 1 if r.detections else 0
                for other in r.entities:
                    if other == value or not other:
                        continue
                    p = pair.get(other)
                    if p is None:
                        p = pair[other] = {"n": 0, "sev": 0, "det": 0, "ids": [], "files": set()}
                    p["n"] += 1
                    p["sev"] += sev_hit
                    p["det"] += det_hit
                    if len(p["ids"]) < TRACE_EDGE_IDS:
                        p["ids"].append(r.id)
                    if len(p["files"]) < 4:
                        p["files"].add(r.file)
            node["distinctNeighbours"] = len(pair)

            scored: list[tuple[float, str, dict[str, Any]]] = []
            for other, p in pair.items():
                hubbiness[other] = hubbiness.get(other, 0) + 1
                kind = _guess_kind(other)
                s = _thread_score(p["n"], len(rows), p["sev"], p["det"], hubbiness[other], kind)
                scored.append((s, other, p))
            scored.sort(key=lambda t: (-t[0], -t[2]["n"], t[1]))

            kept = 0
            for s, other, p in scored:
                if kept >= branch:
                    break
                if hubbiness.get(other, 0) > TRACE_HUB_DEGREE:
                    row = infra.setdefault(other, {"value": other, "kind": _guess_kind(other),
                                                   "touches": 0, "sharedWith": []})
                    row["touches"] = hubbiness[other]
                    if len(row["sharedWith"]) < 6:
                        row["sharedWith"].append(value)
                    continue
                key = (value, other) if value <= other else (other, value)
                edge = edges.get(key)
                if edge is None:
                    edges[key] = {"from": value, "to": other, "sharedEvents": p["n"],
                                  "score": s, "logs": sorted(p["files"]),
                                  "withDetections": p["det"], "highSeverity": p["sev"],
                                  "eventIds": list(p["ids"]),
                                  "why": _why_connected(value, other, p, len(rows))}
                elif p["n"] > edge["sharedEvents"]:
                    edge.update(sharedEvents=p["n"], score=max(s, edge["score"]),
                                eventIds=list(p["ids"]))
                kept += 1
                if other in visited or len(nodes) >= TRACE_NODES_MAX:
                    continue
                visited.add(other)
                parent.setdefault(other, value)
                note_node(other, hop)
                next_frontier.append(other)
        frontier = next_frontier
        if stopped or not frontier:
            break

    # The chains. A path from a seed to something several hops away IS the finding — "this address
    # reached that file, through this account and that host" — and it is what a single node's
    # neighbour list cannot say.
    paths: list[dict[str, Any]] = []
    far = sorted((n for n in nodes.values() if n["hop"] >= 2),
                 key=lambda n: (-n["hop"], -(n.get("detections") or 0)))
    for n in far[:6]:
        chain = [n["value"]]
        cur = n["value"]
        while cur in parent and len(chain) < TRACE_HOPS_MAX + 2:
            cur = parent[cur]
            chain.append(cur)
        chain.reverse()
        if len(chain) >= 3:
            paths.append({"chain": chain, "hops": len(chain) - 1,
                          "why": " -> ".join(chain)})

    ordered_nodes = sorted(nodes.values(), key=lambda n: (n["hop"], -(n.get("events") or 0), n["value"]))
    ordered_edges = sorted(edges.values(), key=lambda e: (-e["score"], -e["sharedEvents"]))
    leads = [{"kind": n["kind"], "value": n["value"], "weight": 1.0 + 0.2 * (n.get("detections") or 0 > 0),
              "why": f"reached at hop {n['hop']} of this trace and not yet read"}
             for n in ordered_nodes if n["hop"] >= 1 and not n["expanded"]][:TRACE_LEAD_CAP]

    out: dict[str, Any] = {
        "seeds": seeds,
        "hops": hops,
        "branch": branch,
        "window": ({"from": frm, "to": to, "paddedByMinutes": minutes} if frm else
                   {"note": "no time bound — the whole pool was walked" if not minutes else
                            "the seed events have no parsed timestamp, so the whole pool was walked"}),
        "expansions": expansions,
        "nodes": ordered_nodes,
        "connections": ordered_edges,
        "paths": paths,
        "leads": leads,
        "engine": engine, "tookMs": took,
    }
    if missing:
        out["missingEventIds"] = missing
    if len(_all_ids(args, "seedEventIds")) > len(ids):
        out["ignoredEventIds"] = len(_all_ids(args, "seedEventIds")) - len(ids)
    if stopped:
        # Never a silent short walk. "I stopped here" and "there was nothing further" are different
        # facts about the evidence, and only one of them means the thread is exhausted.
        out["stoppedEarly"] = stopped
        out["stoppedNote"] = (
            f"This trace is INCOMPLETE: {stopped}, so hops beyond what is listed were not walked. "
            f"Everything below is real. To go further, trace again from one of the nodes at the "
            f"outer hop with a smaller branch, or narrow windowMinutes.")
    if infra:
        out["infrastructure"] = sorted(infra.values(), key=lambda r: -r["touches"])[:12]
        out["infrastructureNote"] = (
            "These values touch most of what this trace walked, which is what a proxy, a resolver, a "
            "domain controller or a load balancer looks like. They were NOT expanded — that is a "
            "decision, not an absence of evidence. If one of them IS the subject, call trace_thread "
            "again with it as an explicit seedEntity.")
    if not ordered_edges:
        out["note"] = ("nothing co-occurs with these seeds inside the window. Widen windowMinutes, or "
                       "check whether the sources involved are still RAW — a raw source has no "
                       "extracted entities at all, so it cannot contribute a connection. Free-text "
                       "search still reaches it.")
    sampled = [n["value"] for n in ordered_nodes if n.get("sampled")]
    if sampled:
        out["samplingNote"] = (
            f"{len(sampled)} node(s) have more events than the {TRACE_ROW_CAP} this walk read "
            f"({', '.join(sampled[:5])}): the connections were scored on the earliest {TRACE_ROW_CAP} events "
            f"in the window. Event counts are exact unless a node says eventsAtLeast. Narrow windowMinutes "
            f"for an unsampled view of a specific period.")
    # What the walk FOUND, before anything is shed to fit one tool result. The two figures are the
    # honest ones and they are stated first: a trace that quietly returned half its connections
    # would read as "these are the connections".
    out["nodesFound"] = len(ordered_nodes)
    out["connectionsFound"] = len(ordered_edges)
    return _fit_trace(out)



def _why_connected(a: str, b: str, p: dict[str, Any], sampled: int) -> str:
    """One sentence saying what the connection IS, in numbers a reader can check."""
    n = p["n"]
    share = int(round(100.0 * n / max(1, sampled)))
    bits = [f"{n} event(s) carry both {a} and {b}"]
    if share >= 10:
        bits.append(f"{share}% of the events read for {a}")
    if p["det"]:
        bits.append(f"{p['det']} of them fired a detection rule")
    if p["sev"]:
        bits.append(f"{p['sev']} are high or critical")
    if p["files"]:
        bits.append("in " + ", ".join(sorted(p["files"])[:3]))
    return "; ".join(bits)


@tool("source_profile",
      "WHAT IS ACTUALLY IN THIS LOG FILE — one call per source instead of four. Returns the source's "
      "parser, state, exact event count and time range, which parsed fields its events carry and the "
      "commonest values of each, the severity mix, the detection rules that fired inside it, an "
      "activity histogram and a few sample lines to read. Use it before querying a file you have not "
      "read: guessing field names costs more steps than asking. Every COUNT is exact, except the value "
      "counts of a field marked `valuesAtLeast`, and of all fields when `fieldsSampled` is true.",
      {"sourceId": {"type": "string", "description": "the source id from list_sources / workspace_overview"},
       "fields": {"type": "integer", "description": "fields to return, 1-40 (default 18)"},
       "samples": {"type": "integer", "description": "sample log lines to return, 0-10 (default 4)"}},
      ["sourceId"])
def _source_profile(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    from ..routers.events import list_fields
    store = _store()
    sid = _s(args.get("sourceId"), 120).strip()
    src = store.sources.get(sid)
    if src is None:
        known = ", ".join(list(store.sources)[:20])
        raise ToolError(f"no source with id {sid!r}. Call workspace_overview or list_sources for the "
                        f"real ids. Known ids include: {known}")
    facets = call_route(list_fields, q="", sources=sid, limit=_int(args, "fields", 18, 1, 40), values=6)
    res = _matching({"query": "", "sources": sid}, positions=True)
    rows = res["rows"]
    sevs, _d = _count_by(rows, "sev", 10)
    dets, ndet = _count_by(rows, "detection", 8)
    hosts, nhost = _count_by(rows, "host", 8)
    users, nuser = _count_by(rows, "user", 8)
    n = _int(args, "samples", 4, 0, 10)
    picked: list[Any] = []
    if n and rows:
        step = max(1, len(rows) // n)
        picked = rows[::step][:n]
    raw_cap, field_cap = _detail_caps(len(picked) or 1)
    enrich = str(getattr(src, "enrich", "") or "enriched")
    out: dict[str, Any] = {
        "source": {"id": src.id, "file": src.file, "parser": src.parser, "state": src.state,
                   "enrich": enrich, "events": int(src.events or 0),
                   "range": list(src.range) if src.range else None,
                   **({"error": _s(getattr(src, "error", ""), 300)} if getattr(src, "error", "") else {})},
        "matched": res["total"],
        "fields": [{"name": f["name"], "count": f["count"], "topValues": f["topValues"][:6],
                    **({} if f["exact"] else {"valuesAtLeast": True})} for f in facets["fields"]],
        "fieldsSampled": facets["sampled"],
        "severity": {v: n for v, n in sevs},
        "hosts": [{"value": v, "count": n} for v, n in hosts], "distinctHosts": nhost,
        "users": [{"value": v, "count": n} for v, n in users], "distinctUsers": nuser,
        "detections": [{"ruleId": v, "count": n} for v, n in dets],
        "detectionRules": ndet,
        "timeline": _histogram(rows, "auto", 24, _epochs_of(res, rows)) if rows else None,
        **_cost(res),
    }
    if enrich != "enriched":
        out["coverage"] = ("this source is RAW (phase 1): its lines are searchable by FREE TEXT only. "
                           "It has no parsed fields and no extracted entities, which is why `fields` "
                           "is empty or thin — that is not a parser failure. Query it with free text, "
                           "or enrich it before using field:/entity: terms against it.")
    if picked:
        out["rows"] = [_row(r, {"raw", "fields"}, raw_cap, field_cap)
                       for r in store.stamp_membership(picked)]
    return _fit_rows(out)


# ==================================================================== DELEGATION
def _task_objective(t: Any) -> str:
    """The question one delegated task carries, whatever key the model put it under."""
    if isinstance(t, str):
        return t.strip()
    if not isinstance(t, dict):
        return ""
    for k in TASK_KEYS:
        v = t.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return ""


@tool("delegate_investigation",
      "RUN SEVERAL ANALYST AGENTS AT THE SAME TIME, each on its own question, and get their findings "
      "back. You are the lead: you decide the questions, you keep the case and you do all the writing. "
      "Each agent has the READ tools and a real tool loop of its own, so it can search, aggregate, "
      "profile and read lines on its own initiative — it is not a single query. Delegate whenever the "
      "objective breaks into parts that do not depend on each other: one agent per source, per suspect, "
      "per question, or one to chase a lead while you take another. TWO IS THE MINIMUM — one agent is "
      "just a slower way of making the call yourself. Give each a question it can answer alone, in its "
      "own words, and put anything it needs to know in `focus`: an agent cannot see this conversation. "
      "What comes back is a model's PROSE, not a tool result — the event ids in it are verified against "
      "the pool for you, the reasoning is not, so re-read anything decisive with get_events before you "
      "write a finding on it.",
      {"tasks": {"type": "array",
                 "description": f"{MIN_AGENTS}-{MAX_AGENT_TASKS} independent questions. Each: "
                                "{name, objective, focus?} — `name` is a short label you will see in "
                                "the result ('firewall', 'svc_deploy', 'timeline'), `objective` is the "
                                "whole question in plain English, `focus` is context the agent cannot "
                                "otherwise know (what you already established, which ids, which window).",
                 "items": {"type": "object", "properties": {
                     "name": {"type": "string"},
                     "objective": {"type": "string"},
                     "focus": {"type": "string"}}}}},
      ["tasks"],
      budget_factor=DELEGATE_BUDGET_FACTOR, solo=True)
def _delegate_investigation(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    from ..config import get_settings
    from .client import LLMClient
    from . import subagents
    from .investigator import agents_enabled, build_context, parallel_limit

    # The run is not offered this tool when agents are off, but a model can still NAME it (from an
    # earlier turn, or from memory). Off is off: refuse rather than run agents the analyst disabled.
    if not agents_enabled(get_settings().ai):
        raise ToolError("worker agents are switched off in Settings (single-agent mode), so "
                        "delegate_investigation is unavailable. Do the work yourself — several "
                        "independent read calls in one reply still run together.")
    raw = args.get("tasks")
    if not isinstance(raw, list):
        raise ToolError("tasks must be an array of {name, objective, focus?} objects.")
    tasks = []
    for i, t in enumerate(raw, 1):
        objective = _s(_task_objective(t), 4000).strip()
        if not objective:
            continue
        src = t if isinstance(t, dict) else {}
        tasks.append({"name": _s(src.get("name"), 60).strip() or f"agent{i}",
                      "objective": objective,
                      "focus": _s(src.get("focus"), 400).strip()})
    # the roster, the run's record and the reports all tell agents apart by name
    taken: set[str] = set()
    for t in tasks:
        base, n = t["name"], 2
        while t["name"].lower() in taken:
            t["name"], n = f"{base} {n}", n + 1
        taken.add(t["name"].lower())
    if raw and not tasks:
        # NAME THE KEY. Everything below reports "you sent 0 tasks", which a model reads as "this
        # tool is unavailable" rather than "you spelled the key wrong" - so it stops delegating and
        # does the work itself, and the analyst never sees an agent run. Say what arrived instead.
        seen = sorted({str(k) for t in raw if isinstance(t, dict) for k in t})[:8]
        raise ToolError(
            "every task you sent is missing the question to investigate. Each task is an object "
            + '{"name": "short-label", "objective": "the question, in full", "focus": "context '
            + 'this agent needs"} and the OBJECTIVE is what the agent works on. '
            + (f"The keys you sent were: {', '.join(seen)}. " if seen else
               "You sent entries that were not objects. ")
            + "Send the same tasks again with `objective` on each.")
    if len(tasks) < MIN_AGENTS:
        # THE FLOOR IS THE FEATURE. One worker costs a whole provider round trip, returns second-hand
        # prose you then have to verify, and saves nothing — the lead could have made the calls itself
        # in the same time. Refusing is more useful than running it badly.
        raise ToolError(
            f"delegate_investigation needs at least {MIN_AGENTS} tasks and you sent "
            f"{len(tasks)}. Delegation is for work that can happen AT THE SAME TIME: one agent is "
            "slower than doing it yourself, because you would still have to verify what it says. "
            "Either split this into two or more questions that do not depend on each other (per "
            "source, per suspect, per time window, per question) and call again, or just make the "
            "tool calls yourself — several independent reads in one reply already run in parallel.")
    if len(tasks) > MAX_AGENT_TASKS:
        raise ToolError(f"delegate_investigation takes at most {MAX_AGENT_TASKS} tasks per call — you "
                        f"sent {len(tasks)}. Delegate the most valuable {MAX_AGENT_TASKS} now and the "
                        "rest once you have read what comes back; their answers will usually change "
                        "what the next questions should be.")
    settings = get_settings()
    client = ctx.client or LLMClient.from_settings(settings.ai)
    if not getattr(client, "configured", False):
        raise ToolError("no AI provider is configured, so there is nothing to delegate to. Do the work "
                        "yourself with the read tools.")
    width = subagents.max_agents(parallel_limit(settings.ai))
    # WHAT THE PROVIDER SAYS IT CAN RUN (ai/capacity.py). A gateway that lists its models with their
    # slots is scheduled from that list - fresh, because `free` moves with every request - and the
    # timing probe is not needed at all. Each agent is placed on a real model, strongest free slot
    # first; the width is what is actually free, never more than the analyst's setting.
    from . import capacity
    try:
        pool = asyncio.run(capacity.discover(client, fresh=True))
    except Exception:  # noqa: BLE001 — an unreadable provider falls back to the probe below
        pool = None
    models = capacity.worker_models(pool, getattr(client, "pool_model", None) or client.model, width,
                                    list(getattr(settings.ai, "workerModels", None) or []))
    if models is not None:
        if len(models) < MIN_AGENTS:
            raise ToolError(
                f"your AI provider has {len(models)} free inference slot(s) for worker agents right now "
                "(it reports its models and their slots), so agents would take turns rather than work "
                "together. Do this work yourself — several independent read calls in ONE reply still "
                "run at the same time, because tools do not need a model slot.")
        width = len(models)
        parallel: Optional[bool] = True
    else:
        # A ONE-SLOT PROVIDER RUNS AGENTS IN TURN, which is slower than not delegating (see
        # subagents.probe_parallel). Remembered when known, asked when not; unknown carries on as before.
        parallel = subagents.known_parallel(client)
    if parallel is None:
        try:
            parallel = asyncio.run(subagents.probe_parallel(client))
        except Exception:  # noqa: BLE001 — an inconclusive probe must not cost the delegation
            parallel = None
    if parallel is False:
        raise ToolError(subagents.SERIAL_PROVIDER_NOTE + " Do this work yourself — several independent "
                        "read calls in ONE reply still run at the same time, because tools do not need "
                        "a model slot.")
    store = _store()
    context_block = build_context(store)
    started = time.perf_counter()
    # NOT drained here. The progress this records is what `investigator` turns into live status events
    # WHILE it waits for this call, so clearing it on the way out would throw away exactly the thing
    # the analyst asked to be able to see. It is bounded (subagents.note caps the list) and the run
    # clears its own entry when it finishes, which also covers a caller that never drains at all (MCP).
    # WORKERS DO NOT REASON AT LENGTH on a llama.cpp backend. A worker answers one narrow question
    # with tools; measured live, the 14B model's reasoning ran away on worker turns (120 s cuts, MBs
    # of `reasoning_content`, an agent returning nothing). `IRIS_AI_WORKER_THINKING=1` restores it.
    worker_client = (client if os.environ.get("IRIS_AI_WORKER_THINKING", "") == "1"
                     else capacity.without_thinking(client, pool))
    results = subagents.run_blocking(tasks, client=worker_client, ctx=ctx, context_block=context_block,
                                     run_id=ctx.run_id, width=width, models=models)
    took = int((time.perf_counter() - started) * 1000)
    early = [r["agent"] for r in results if r.get("endedEarly") or r.get("error")]
    out = {
        "agents": len(results), "ranInParallel": min(width, len(results)), "tookMs": took,
        "toolCallsTotal": sum(int(r.get("toolCalls") or 0) for r in results),
        "results": results,
        "note": "each `report` is one agent's OWN WORDS after doing its own research — read it as a "
                "colleague's note, not as a tool result. Every event id in a report has been checked "
                "against this workspace (invented ones are listed in `droppedCitations` and must not "
                "be cited). Re-read anything decisive with get_events before you write it to the case, "
                "and say in your report what you delegated and what each agent found.",
    }
    # DID THE PROVIDER ACTUALLY RUN THEM AT THE SAME TIME? Iris dispatches the agents together, but a
    # local gateway with ONE inference slot (llama.cpp without `-np`, a single-GPU server) queues
    # the requests and serves them one after another - the panel shows three agents "working" and
    # the wall clock is the SUM of them, which is slower than not delegating at all. That is not
    # visible from inside any one request, so it is measured: the agents' own durations against the
    # delegation's wall clock. ~1.0 means serialised, ~N means N really overlapped.
    # ...by whether tokens ever arrived for two agents at the same moment (`subagents.stream_overlap`
    # says why the agents' durations cannot answer this). The spans are measurement, not findings:
    # they are taken OFF the results here so they never reach the lead's context.
    share, streamed = subagents.stream_overlap([r.pop("spans", None) or [] for r in results])
    if models is not None:
        # The provider TOLD us its slots, and the agents were placed on them. Timing across different
        # models is not evidence about any one of them, so it is reported and never remembered.
        out["models"] = sorted({capacity.short_name(m) for m in models})
        if share is not None:
            out["agentOverlap"] = round(share, 2)
    elif share is not None:
        out["agentOverlap"] = round(share, 2)
        # the real measurement is the better evidence: it overwrites what the probe said
        subagents.note_parallel(client, share >= subagents.SERIAL_SHARE)
        if share < subagents.SERIAL_SHARE:
            out["providerSerialised"] = True
            out["concurrencyNote"] = (
                f"the {len(results)} agents were dispatched together but the provider served them "
                f"ONE AT A TIME: over {streamed:.0f}s of replies, two agents were receiving tokens "
                f"at the same moment only {share:.0%} of the time. Delegation still keeps their "
                "evidence out of your context, but it bought no wall-clock time on this provider.")
    if early:
        out["incomplete"] = early
        out["incompleteNote"] = ("these agents did not finish their question (see `endedEarly` / "
                                 "`error`). Their findings are real but partial: delegate the "
                                 "remainder again, more narrowly, or finish it yourself.")
    return out


# ================================================================= WRITE tools
def _retag_run(ctx: RunContext, case_id: str, case_name: str) -> None:
    """A run that creates or switches to a case records into THAT case, and is filed under it, from then on."""
    ctx.case_id = case_id
    try:
        from .history import HISTORY
        if getattr(ctx, "run_id", ""):
            HISTORY.set_case(ctx.run_id, case_id, case_name)
    except Exception:  # noqa: BLE001 — a history tag must never fail a write
        pass


def _ai_author(ctx: RunContext) -> str:
    return f"AI assistant ({ctx.model})" if ctx.model else "AI assistant"


@tool("create_case",
      "Create a NEW, EMPTY case and make it active. Call it when the analyst asks for a new case, or when "
      "this objective is its own investigation and the active case (get_case_state) was opened for a "
      "different one — a new conversation does not inherit whatever case happened to be open. It never "
      "touches an existing case: NEVER repurpose one with update_case (rename / re-summarise) to fit a "
      "new objective. One per run.",
      {"name": {"type": "string", "description": "short descriptive case name"},
       "summary": {"type": "string", "description": "one-paragraph summary of what is being investigated"}},
      ["name"], writes=True)
def _create_case(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    from .. import cases
    _budget(ctx)
    store = _store()
    name = _s(args.get("name"), 200).strip()
    if not name:
        raise ToolError("a case needs a name")
    # It used to REFUSE whenever any case was active and point the model at update_case "to rename
    # it" — so a fresh chat opened over an unrelated case, asked to "create a new case", renamed and
    # re-summarised the analyst's existing case with a different investigation. One case per RUN is
    # the only refusal left: a run that already made one has nowhere else to file its findings.
    for a in ctx.actions:
        if a.get("tool") == "create_case" and not a.get("undone"):
            made = (a.get("undo") or {}).get("caseId") or ""
            raise ToolError(f"this run already created case {made} and it is active — record into it. "
                            "A second case belongs to a second investigation, which is a new conversation.")
    previous = "" if store.pending else store.case_id
    summary = cases.create_case(name, None)
    if args.get("summary"):
        store.summary = _prose(args.get("summary"), 4000)
        store.save_meta()
    action = ctx.record("create_case", f"created case {summary.id} '{name}'",
                        {"kind": "case", "caseId": summary.id, "before": previous})
    _retag_run(ctx, summary.id, summary.name)
    out = {"ok": True, "caseId": summary.id, "name": summary.name, "action": action}
    if previous:
        out["note"] = (f"{summary.id} is now the active case and every write lands in it; the previous "
                       f"active case {previous} was left untouched.")
    return out


@tool("update_case",
      "Set the active case's name and/or summary. The summary is the case's own description, shown with "
      "the case and included in the report. This EDITS the case the analyst already has — never use it "
      "to turn an existing case into a different investigation; that is create_case.",
      {"name": {"type": "string"}, "summary": {"type": "string"}},
      [], writes=True)
def _update_case(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    _budget(ctx)
    _require_case("the case name/summary", ctx)
    store = _store()
    before = {"name": store.name, "summary": getattr(store, "summary", "")}
    changed = []
    if args.get("name"):
        store.name = _s(args.get("name"), 200).strip()
        changed.append("name")
    if args.get("summary") is not None:
        store.summary = _prose(args.get("summary"), 4000)
        changed.append("summary")
    if not changed:
        raise ToolError("nothing to change — pass name and/or summary")
    store.save_meta()
    action = ctx.record("update_case", f"set case {'/'.join(changed)}",
                        {"kind": "case_meta", "before": before,
                         "after": {"name": store.name, "summary": getattr(store, "summary", "")}})
    return {"ok": True, "name": store.name, "summary": getattr(store, "summary", ""), "action": action}


@tool("add_events_to_case",
      "Add events to the CASE SET — the curated evidence that defines the case. Every id must be a real "
      "event id you have seen in a tool result; unknown ids abort the whole call. Label them so the "
      "analyst can see why each one is there.",
      {"eventIds": {"type": "array", "items": {"type": "string"}, "description": "event ids, max 50 per call"},
       "labels": {"type": "array", "items": {"type": "string"}, "description": "short labels, e.g. ['initial access']"},
       "note": {"type": "string", "description": "why these events are evidence"}},
      ["eventIds"], writes=True)
def _add_events_to_case(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    _budget(ctx)
    _require_case("case-set membership", ctx)
    ids = _ids_or_refuse(args, "eventIds")
    _check_citations(ids, "these events into the case set")
    store = _store()
    labels = [_s(l, 60) for l in (args.get("labels") or []) if str(l).strip()][:8] or ["ai"]
    if "ai" not in labels:
        labels = labels + ["ai"]     # provenance: the label survives in case.json
    note = _prose(args.get("note"), 600)
    # An event already on the timeline keeps its labels and its note: somebody wrote them. This call
    # adds to them, and annotate_case_events is the one that replaces.
    with store.lock:
        curated = {i: store.case_set[i].model_dump() for i in ids if i in store.case_set}
    added = [x.eventId for x in store.add_many_to_case([i for i in ids if i not in curated], labels, note or None)]
    touched = []
    for i, was in curated.items():
        more = [l for l in labels if l not in was["labels"] and l != "ai"]
        if more or (note and not was["note"]):
            now = store.add_to_case(i, was["labels"] + more, was["note"] or note)
            if now is not None:
                touched.append({"eventId": i, "before": _entry_words(was), "after": _entry_state(now)})
    if not added and not touched:
        return {"ok": True, "added": 0, "alreadyThere": list(curated), "unchanged": True}
    action = ctx.record("add_events_to_case", f"added {len(added)} event(s) to the case set",
                        {"kind": "case_set", "eventIds": added, "entries": touched,
                         "after": {i: _entry_state(store.case_set[i]) for i in added if i in store.case_set}})
    out = {"ok": True, "added": len(added), "eventIds": added, "labels": labels, "action": action}
    if curated:
        out["alreadyThere"] = list(curated)
        out["note"] = ("events that were already in the case set kept their labels and note, with your new labels "
                       "added. Use annotate_case_events to change what an entry says.")
    return out


def _entry_words(entry: dict[str, Any]) -> dict[str, Any]:
    """The part of a case-set entry a person or the assistant writes."""
    return {"labels": list(entry.get("labels") or []), "note": str(entry.get("note") or "")}


def _entry_state(entry: Any) -> dict[str, Any]:
    """What a write left behind, with the line it is anchored to: event ids move when a case is reloaded."""
    return {**_entry_words(entry.model_dump()), "file": entry.file, "rawHash": entry.rawHash}


def _case_entry(store: Any, eid: str, after: Any) -> Any:
    """The case-set entry a run wrote as `eid`, wherever its id has moved to since, or None."""
    line = (after.get("file"), after.get("rawHash")) if isinstance(after, dict) and after.get("rawHash") else None
    with store.lock:
        cur = store.case_set.get(eid)
        if cur is not None and (line is None or (cur.file, cur.rawHash) == line):
            return cur
        return next((x for x in store.case_set.values() if (x.file, x.rawHash) == line), None) if line else None


@tool("remove_events_from_case",
      "Take events back out of the case set (an undo for an add you now believe is noise).",
      {"eventIds": {"type": "array", "items": {"type": "string"}}},
      ["eventIds"], writes=True)
def _remove_events_from_case(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    _budget(ctx)
    _require_case("case-set membership", ctx)
    ids = _ids_or_refuse(args, "eventIds")
    store = _store()
    with store.lock:
        was = [store.case_set[i].model_dump() for i in ids if i in store.case_set]
    present = [w["eventId"] for w in was]
    if not present:
        raise ToolError("none of those events is in the case set: " + ", ".join(ids[:10]))
    removed = store.remove_many_from_case(present)
    action = ctx.record("remove_events_from_case", f"removed {removed} event(s) from the case set",
                        {"kind": "case_set_removed", "eventIds": present, "entries": was})
    out = {"ok": True, "removed": removed, "action": action}
    if len(present) < len(ids):
        out["notInCase"] = [i for i in ids if i not in present]
    return out


def _ioc_kind(kind: Any, value: str) -> str:
    """The kind to file an indicator under: an address is the version it is, whatever it was called."""
    said = _s(kind, 60).strip().lower() or "other"
    try:
        version = ipaddress.ip_address(value.strip()).version
    except ValueError:
        return said
    return f"ipv{version}" if said in ("ip", "ipv4", "ipv6", "address", "ip-address", "other") else said


@tool("add_ioc",
      "Record an indicator of compromise on the case. Cite the event ids it came from: they become the "
      "indicator's timeline, which is how the analyst answers 'when did we first see this'. Unknown "
      "event ids abort the call.",
      {"kind": {"type": "string", "description": "ipv4, ipv6, domain, url, file-path, file-hash, email, user-agent, aws-access-key, dst-endpoint, other. Use ipv6 for a colon-form address - filing one as ipv4 makes the exported STIX pattern name a type the value cannot be."},
       "value": {"type": "string", "description": "the indicator itself, verbatim"},
       "note": {"type": "string", "description": "WHY it is an indicator — one specific sentence: what it was "
                "seen doing, to what, when, in which log (e.g. 'Destination of 41 denied direct-IP requests "
                "from 10.0.0.100 on 16 Aug 2026, Sophos Web Proxy.csv'). Shown on the indicator row; required"},
       "citedEventIds": {"type": "array", "items": {"type": "string"}, "description": "the events this indicator was observed in"}},
      # `note` is enforced in the HANDLER, after the citation check, not by the schema: the schema
      # check runs first, and a fabricated event id must stay the refusal the model hears first.
      ["kind", "value", "citedEventIds"], writes=True)
def _add_ioc(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    from ..routers.iocs import _apply_citations, _ioc_id, _locate
    _budget(ctx)
    _require_case("an indicator", ctx)
    value = _s(args.get("value"), 500).strip()
    if not value:
        raise ToolError("value is required")
    kind = _ioc_kind(args.get("kind"), value)
    # WHY is required. An indicator with no note is a bare value on the case — reported as "not much
    # reference as to why those iocs were added" — and the analyst cannot act on, or stand behind, a
    # value nobody explained. Refused rather than accepted empty, so the model supplies it now.
    # The note is where a model that forgets the parameter usually writes the ids ("seen in `l6e2…`").
    cited = _cited(args, _s(args.get("note"), 600), f"the indicator {value!r}",
                   "an indicator is only actionable if the analyst can open the log line it came from")
    # Checked AFTER the citations: a fabricated event id is the graver refusal and must stay the one
    # the model hears first.
    if not _s(args.get("note"), 600).strip():
        raise ToolError(f"note is required for the indicator {value!r}: one specific sentence saying what "
                        "it was seen doing, to what, when, and in which log. It is shown on the indicator "
                        "row — an indicator with no reason is a value the analyst cannot act on.")
    iid = _ioc_id(kind, value)
    store = _store()
    with store.lock:
        if any(_ioc_id(str(m.get("kind") or "other"), str(m.get("value") or "")) == iid for m in store.manual_iocs):
            raise ToolError(f"{value} is already tracked on this case")
        store.manual_iocs.append({"kind": kind, "value": value, "note": _prose(args.get("note"), 600),
                                  "addedAt": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                  "addedBy": "ai", "runId": ctx.run_id,
                                  "citedEventIds": cited})
    store.save_meta()
    # ONE indicator is reported on, so only it is located: rebuilding the whole indicator list
    # re-extracted every IOC in the pool and walked all of it per manual indicator — 3.6 s for this
    # call on a 1.7 M-event workspace. `_locate` finds it through the search index (see `_candidates`).
    ioc = _locate(value, store.events)
    _apply_citations(ioc, cited)
    action = ctx.record("add_ioc", f"recorded indicator {kind}:{value}", {"kind": "ioc", "iocId": iid})
    return {"ok": True, "ioc": {"id": iid, "kind": kind, "value": value,
                                "count": ioc.count if ioc else 0,
                                "firstSeen": ioc.firstSeen if ioc else None,
                                "lastSeen": ioc.lastSeen if ioc else None},
            "citedEventIds": cited, "action": action}


@tool("add_note",
      "Write a note into the case file. kind='finding' (the default) is ONE finding, written THE MOMENT "
      "you establish it — what you found, the evidence (event ids), why it matters — so the case fills in "
      "as the investigation goes; kind='summary' is the single end-of-run narrative that ties the "
      "findings together. Cite the event ids behind it — they are attached to the note as clickable "
      "references and are verified before the note is saved. It is stored under your name, not the "
      "analyst's.",
      {"text": {"type": "string", "description":
                "the note body, rendered as Markdown in the case file — headings, short paragraphs, "
                "`- ` bullets (nested with two spaces), **bold**, backticks around every id / IP / "
                "host / path, `> ` quoted log lines, ``` fenced queries, `- [ ]` action checklists, "
                "and | pipe | tables with a |---|--:|---| separator row whenever several things are "
                "being compared across the same columns. Real newlines, never backslash-n"},
       "citedEventIds": {"type": "array", "items": {"type": "string"}, "description": "events this note is based on"},
       "kind": {"type": "string", "enum": ["finding", "summary"],
                "description": "'finding' (default): one finding, recorded as soon as it is established; "
                               "'summary': the end-of-run narrative, once per investigation"},
       "title": {"type": "string", "description": "optional short title; becomes the note's heading"},
       "searchRefs": {"type": "array", "items": {"type": "string"}, "description": "optional saved queries to attach"}},
      ["text", "citedEventIds"], writes=True)
def _add_note(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    from .. import cases
    from ..models import NoteRef
    _budget(ctx)
    _require_case("a note", ctx)
    text = _prose(args.get("text"), 12000).strip()
    if not text:
        raise ToolError("text is required")
    kind = str(args.get("kind") or "finding").strip().lower()
    if kind not in ("finding", "summary"):
        raise ToolError("kind must be 'finding' or 'summary'")
    title = _s(args.get("title") or "", 120).strip()
    if title and not text.lstrip().startswith("#"):
        text = f"## {title}\n\n{text}"
    elif kind == "summary" and not text.lstrip().startswith("#"):
        text = "## Summary\n\n" + text
    cited = _cited(args, text, "a note",
                   "one id per claim is enough, and they become the note's clickable references")
    refs = [NoteRef(kind="event", value=i, label=i) for i in cited]
    for q in (args.get("searchRefs") or [])[:5]:
        if str(q).strip():
            refs.append(NoteRef(kind="search", value=_s(q, 300), label=_s(q, 60)))
    store = _store()
    note = cases.add_note(store.case_id, text, refs, author=_ai_author(ctx))
    what = "the case summary note" if kind == "summary" else ("a finding note" + (f": {title}" if title else ""))
    action = ctx.record("add_note", f"wrote {what} ({len(cited)} citation(s))",
                        {"kind": "note", "noteId": note.id, "caseId": store.case_id, "noteKind": kind,
                         "createdAt": note.createdAt})
    return {"ok": True, "noteId": note.id, "kind": kind, "author": note.author, "citedEventIds": cited,
            "action": action}


# The node id the agent writes: "<type>:<value>". An authored node is not evidence — it is a
# CONCLUSION about evidence — so it is stored on the case, drawn distinctly, and carries the ids it was
# drawn from. It exists because a raw-first workspace extracts NOTHING: `add_graph_link` could refuse
# every endpoint it was ever given ("not a node in the graph"), so the investigation graph the analyst
# asked for could not be drawn at all.
def _node_spec(raw: str, what: str) -> tuple[str, str, str]:
    """('ip:10.0.0.5', 'ip', '10.0.0.5') — or a ToolError naming the shape and the types."""
    from ..graph import NODE_TYPES

    text = _s(raw, 300).strip()
    kind, _, value = text.partition(":")
    kind, value = kind.strip().lower(), value.strip()
    if not value:
        raise ToolError(
            f"{what} must be a node id of the form <type>:<value>, e.g. ip:45.83.140.22 or "
            f"user:svc_deploy. Types: {', '.join(sorted(NODE_TYPES))}. (Got {text!r}.)")
    if kind not in NODE_TYPES:
        raise ToolError(f"{kind!r} is not an entity type. Use one of: {', '.join(sorted(NODE_TYPES))}.")
    return f"{kind}:{value}", kind, value


def _ensure_node(store: Any, gb: Any, nid: str, kind: str, value: str, ctx: RunContext,
                 why: str, cited: list[str]) -> bool:
    """Put an AUTHORED node on the case graph if nothing already provides it. True when it was created."""
    if gb is not None and nid in gb.nodes:
        return False                      # extraction found it; the real node wins, with its real counts
    if any(str(n.get("id")) == nid for n in store.graph_nodes):
        return False
    store.graph_nodes.append({"id": nid, "type": kind, "value": value, "label": value,
                              "why": _prose(why, 300), "ai": True, "runId": ctx.run_id,
                              "citedEventIds": list(cited)[:MAX_CITED],
                              "createdAt": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")})
    return True


def _write_link(args: dict[str, Any], ctx: RunContext, gb: Any) -> dict[str, Any]:
    """One link, plus any node it needs. Shared by add_graph_link and build_case_graph."""
    from ..graph import RELATIONS

    store = _store()
    s_id, s_kind, s_val = _node_spec(args.get("source"), "source")
    t_id, t_kind, t_val = _node_spec(args.get("target"), "target")
    rel = _s(args.get("relation"), 60).strip() or "co_occurred"
    if s_id == t_id:
        raise ToolError("a link needs two different nodes")
    if rel not in RELATIONS:
        raise ToolError(f"relation must be one of: {', '.join(RELATIONS)}")
    why = _prose(args.get("why"), 600)
    cited = _ids(args, "citedEventIds")
    if cited:
        _check_citations(cited, "this graph link")
    elif not why.strip():
        raise ToolError("say why this link exists (`why`), and cite the events it came from "
                        "(`citedEventIds`) — a connection nobody can check is not a finding")
    if gb is not None and ((s_id, t_id, rel) in gb.edges or (t_id, s_id, rel) in gb.edges):
        raise ToolError(f"the extractor already drew {s_id} -{rel}-> {t_id} — draw one it MISSED")
    lid = f"{s_id}|{rel}|{t_id}"
    try:
        conf = max(0.0, min(1.0, float(args.get("confidence", 0.6))))
    except (TypeError, ValueError):
        conf = 0.6
    created: list[str] = []
    with store.lock:
        if any(l.get("id") == lid for l in store.graph_links):
            raise ToolError(f"that link already exists: {lid}")
        for nid, kind, val in ((s_id, s_kind, s_val), (t_id, t_kind, t_val)):
            if _ensure_node(store, gb, nid, kind, val, ctx, why, cited):
                created.append(nid)
        store.graph_links.append({"id": lid, "source": s_id, "target": t_id, "relation": rel,
                                  "why": why, "confidence": conf, "ai": True,
                                  "runId": ctx.run_id, "citedEventIds": cited,
                                  "createdAt": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")})
    store.save_meta()
    return {"linkId": lid, "source": s_id, "target": t_id, "relation": rel, "confidence": conf,
            "createdNodes": created, "citedEventIds": cited}


@tool("add_graph_link",
      "Draw ONE connection on the case's entity graph that the extractor could not see — a pivot implied "
      "by timing, an alias, a chain across log sources. Node ids are `<type>:<value>` (ip:45.83.140.22, "
      "user:svc_deploy, host:web-1, domain:…, file:…, hash:…, process:…); an end that is not already in "
      "the extracted graph is CREATED on the case, which is how a graph gets drawn on a workspace whose "
      "sources are still raw. Building several links at once? Use build_case_graph instead. "
      "The link is saved as AI-authored, shown dashed to the analyst, and is reversible.",
      {"source": {"type": "string", "description": "node id"},
       "target": {"type": "string", "description": "node id"},
       "relation": {"type": "string", "description": "auth_from, connected_to, ran, spawned, wrote, read, deleted, resolved, requested, used_key, on_host, session, co_occurred"},
       "why": {"type": "string", "description": "the evidence for this link, citing timestamps/event ids"},
       "confidence": {"type": "number", "description": "0-1"},
       "citedEventIds": {"type": "array", "items": {"type": "string"}, "description": "events supporting the link"}},
      ["source", "target", "relation", "why"], writes=True)
def _add_graph_link(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    _budget(ctx)
    _require_case("a graph link", ctx)
    out = _write_link(args, ctx, _graph_or_none(ctx))
    action = ctx.record("add_graph_link",
                        f"linked {out['source']} -{out['relation']}-> {out['target']}",
                        {"kind": "graph_link", "linkId": out["linkId"],
                         "createdNodes": out["createdNodes"]})
    return {"ok": True, **out, "action": action}


def _graph_or_none(ctx: RunContext) -> Any:
    """The extracted graph if it is ALREADY built, else None — never a build.

    A write must not park the run behind a 55-190 s extraction, and on a raw workspace there is nothing
    to extract anyway. Without it the check "did the extractor already draw this?" is skipped, which
    can only mean an authored duplicate of a relation the graph already had — visible, dashed and
    removable, and a far better outcome than an investigation that cannot draw its own conclusions.
    """
    try:
        return _store().graph_v2_ready("all")
    except Exception:  # noqa: BLE001
        return None


def _as_link(item: Any) -> Optional[dict[str, Any]]:
    """One link, from an object OR from a pipe-separated line.

    The object form is the schema. The STRING form exists because a nested array-of-objects is the
    hardest thing for a small local model to emit, and getting it wrong is not a graceful failure: the
    analyst's gateway answered HTTP 500 "Failed to parse tool call arguments as JSON … column 315" and
    took the whole turn with it. Accepting

        ip:10.0.0.101 | connected_to | ip:66.218.84.137 | 40 proxy records | l6e2c94f9,l6e2c94fa

    costs nothing, is impossible to get syntactically wrong, and produces exactly the same link. Both
    forms go through the same validation, citation check and refusal path — this only widens what the
    model may TYPE, never what it may assert.
    """
    if isinstance(item, dict):
        return item
    if not isinstance(item, str) or not item.strip():
        return None
    parts = [p.strip() for p in item.split("|")]
    if len(parts) < 3:
        parts = [p.strip() for p in item.split("->")]      # a second shape people write by hand
        if len(parts) < 3:
            return None
    out: dict[str, Any] = {"source": parts[0], "relation": parts[1], "target": parts[2]}
    if len(parts) > 3:
        out["why"] = parts[3]
    if len(parts) > 4:
        out["citedEventIds"] = [x.strip() for x in parts[4].replace(";", ",").split(",") if x.strip()]
    return out


# ------------------------------------------------------------------ authored EVENT links (replay)
# "The model should be able to make links for events that are clearly related to each other so that
# linkage shows in the replay, spanning across multiple logs." A graph link ties two ENTITIES; this ties
# two EVENTS of the case timeline — the proxy row that fetched the file and the Sysmon row that ran it,
# from two different logs — with a verb and a sentence. The replay draws it dashed (authored = what
# someone concluded, the graph's own convention) and lets it outrank the inferred link for that pair.
# Both ends must be real events (refused by id, like a citation); an end not yet in the case set is
# added to it and the result says so. Deduped on (source, target). Reversible per run.
_EVENT_LINK_KEYS = {"sourceEventId": ("sourceEventId", "source", "from", "a"),
                    "targetEventId": ("targetEventId", "target", "to", "b")}


def _event_link_spec(item: Any) -> Optional[dict[str, Any]]:
    """One link from an object, or from `e12 -> e15 | spawned | why` (the pipe form small models can type)."""
    if isinstance(item, str) and item.strip():
        head, *rest = [p.strip() for p in item.split("|")]
        ends = [p.strip() for p in re.split(r"->|→", head)]
        if len(ends) != 2:
            return None
        out: dict[str, Any] = {"sourceEventId": ends[0], "targetEventId": ends[1]}
        if rest:
            out["verb"] = rest[0]
        if len(rest) > 1:
            out["why"] = " | ".join(rest[1:])
        return out
    if not isinstance(item, dict):
        return None
    out = dict(item)
    for want, keys in _EVENT_LINK_KEYS.items():
        for k in keys:
            if item.get(k):
                out[want] = str(item[k]).strip()
                break
    return out


@tool("link_events",
      "LINK TWO TIMELINE EVENTS that you have established are related — especially ACROSS LOGS (the proxy "
      "row that fetched a file and the Sysmon row that ran it; the RDP connection on one host and the 4624 "
      "on the other; a DNS answer and the connection to it). The replay draws the link with your verb and "
      "why, ahead of anything Iris inferred. One or many in one call: `links: [{sourceEventId, "
      "targetEventId, verb, kind, why}]` — kind 'causal' (source CAUSED target) or 'related'. Both ids "
      "must be real events; an end not yet in the case set is added to it (the result says which). "
      "Reversible.",
      {"links": {"type": "array", "items": {"type": "object"},
                 "description": "[{sourceEventId, targetEventId, verb?: 'spawned'|'downloaded'|'logged on from'|'exfiltrated to'|…, "
                                "kind?: 'causal'|'related', why: one sentence}] — or 'e12 -> e15 | verb | why' strings"},
       "sourceEventId": {"type": "string", "description": "single-link form: the earlier / causing event"},
       "targetEventId": {"type": "string", "description": "single-link form: the later / caused event"},
       "verb": {"type": "string", "description": "single-link form"},
       "kind": {"type": "string", "description": "single-link form: causal | related"},
       "why": {"type": "string", "description": "single-link form: the evidence, in one sentence"}},
      [], writes=True)
def _link_events(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    _budget(ctx)
    _require_case("an event link", ctx)
    store = _store()
    raw = args.get("links")
    items = raw if isinstance(raw, list) else []
    if not items and (args.get("sourceEventId") or args.get("source")):
        items = [args]
    specs = [s for s in (_event_link_spec(x) for x in items) if s]
    if not specs:
        raise ToolError("link_events needs `links: [{sourceEventId, targetEventId, why, verb?, kind?}]` (or one link "
                        "as top-level sourceEventId / targetEventId / why) — nothing usable arrived")
    if len(specs) > 60:
        raise ToolError("at most 60 links per call")
    ok: list[dict[str, Any]] = []
    refused: list[dict[str, str]] = []
    auto_added: list[str] = []
    existing = 0
    for sp in specs:
        why = _prose(sp.get("why"), 600).strip()
        s, t = str(sp.get("sourceEventId") or ""), str(sp.get("targetEventId") or "")
        if not why:
            refused.append({"source": s, "target": t, "reason": "no `why` — say in one sentence what ties them"})
            continue
        kind = str(sp.get("kind") or "related").strip().lower()
        if kind not in ("causal", "related"):
            kind = "causal" if sp.get("verb") else "related"
        try:
            link, info = store.add_event_link(s, t, why, _s(sp.get("verb"), 60).strip(), kind, ai=True, run_id=ctx.run_id)
        except ValueError as ex:
            refused.append({"source": s, "target": t, "reason": str(ex)})
            continue
        if info["existing"]:
            existing += 1
            continue
        auto_added += info["autoAdded"]
        ok.append(link)
    if not ok and refused:
        raise ToolError("no link was written: " + "; ".join(f"{r['source']} -> {r['target']}: {r['reason']}" for r in refused[:6]))
    action = None
    if ok:
        action = ctx.record("link_events", f"linked {len(ok)} pair(s) of timeline events" +
                            (f", adding {len(auto_added)} event(s) to the case set for it" if auto_added else ""),
                            {"kind": "event_link", "linkIds": [l["id"] for l in ok], "autoAdded": auto_added})
    return {"ok": True, "links": ok, "linked": len(ok), "alreadyThere": existing, "autoAddedToCaseSet": auto_added,
            "refused": refused, "action": action,
            "note": ("Shown on the case timeline's Replay as dashed, authored links with your verb." +
                     (" Refused links are listed with the reason — an unknown event id is never linked." if refused else ""))}


@tool("delete_event_link",
      "Remove an authored event link (yours or the analyst's — give the reason in `why`). Reversible.",
      {"linkId": {"type": "string"}, "why": {"type": "string"}}, ["linkId"], writes=True)
def _delete_event_link(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    _budget(ctx)
    _require_case("an event link", ctx)
    lid = _s(args.get("linkId"), 80).strip()
    before = _store().delete_event_link(lid)
    if before is None:
        raise ToolError(f"no event link {lid!r} — list them with get_case_set (eventLinks)")
    action = ctx.record("delete_event_link", f"removed event link {lid} ({before.get('verb') or before.get('kind')})"
                        + (f": {_prose(args.get('why'), 200)}" if args.get("why") else ""),
                        {"kind": "event_link_deleted", "before": before})
    return {"ok": True, "linkId": lid, "action": action}


@tool("build_case_graph",
      "BUILD THE INVESTIGATION GRAPH — the picture of how the things you found connect, drawn in ONE "
      "call. Pass every link you want: each is {source, target, relation, why, citedEventIds, "
      "confidence} with node ids `<type>:<value>` (ip:45.83.140.22, user:svc_deploy, host:web-1, "
      "domain:cdn.example.com, file:/tmp/x, hash:…, process:…, port:443). Ends that extraction never "
      "found are CREATED on the case — so this works on a workspace whose sources are still raw, where "
      "there is no extracted graph at all. This is the tool for 'connect what you found', 'build me a "
      "graph of this'. Everything it draws is attributed to you, dashed on screen, and reversible; "
      "build_graph (read) is the extractor's own graph, which this one adds to rather than replaces.",
      {"links": {"type": "array",
                 "description": "the links to draw. Each item may instead be a single string, "
                                "'<type>:<value> | relation | <type>:<value> | why | eventIds' — use "
                                "that if nested objects are awkward for you; it is validated identically",
                 "items": {"type": "object", "properties": {
                     "source": {"type": "string", "description": "node id, <type>:<value>"},
                     "target": {"type": "string", "description": "node id, <type>:<value>"},
                     "relation": {"type": "string", "description": "auth_from, connected_to, ran, spawned, wrote, read, deleted, resolved, requested, used_key, on_host, session, co_occurred"},
                     "why": {"type": "string", "description": "the evidence for this link"},
                     "confidence": {"type": "number"},
                     "citedEventIds": {"type": "array", "items": {"type": "string"}}}}}},
      ["links"], writes=True)
def _build_case_graph(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    """Many links, ONE call, one save — and one action, so the whole picture reverts together.

    Per-item, not all-or-nothing: a run that drew nine good links and one with a bad citation should
    keep the nine and be told exactly what was wrong with the tenth. Each refusal names its link, so the
    model can fix that one instead of re-sending the set (which would then collide with itself).
    """
    _budget(ctx)
    _require_case("a graph", ctx)
    raw = args.get("links")
    if isinstance(raw, str):
        raw = [line for line in raw.splitlines() if line.strip()]
    if not isinstance(raw, list) or not raw:
        raise ToolError("links must be a non-empty array of {source, target, relation, why, "
                        "citedEventIds} objects — or, if that is awkward, one string per link: "
                        "'ip:10.0.0.5 | connected_to | ip:45.83.140.22 | why | e12,e13'")
    if len(raw) > MAX_GRAPH_LINKS:
        raise ToolError(f"at most {MAX_GRAPH_LINKS} links in one call; you sent {len(raw)}")
    gb = _graph_or_none(ctx)
    drawn: list[dict[str, Any]] = []
    created: list[str] = []
    refused: list[dict[str, str]] = []
    for i, item in enumerate(raw):
        parsed = _as_link(item)
        if parsed is None:
            refused.append({"link": f"#{i + 1}",
                            "why": "each link must be an object, or a line "
                                   "'<type>:<value> | relation | <type>:<value> | why | ids'"})
            continue
        try:
            out = _write_link(parsed, ctx, gb)
        except ToolError as exc:
            refused.append({"link": f"{parsed.get('source')} -> {parsed.get('target')}", "why": str(exc)})
            continue
        drawn.append(out)
        created.extend(out["createdNodes"])
    if not drawn:
        raise ToolError("no link could be drawn: " + "; ".join(f"{r['link']}: {r['why']}" for r in refused[:6]))
    action = ctx.record("build_case_graph",
                        f"drew {len(drawn)} link(s) and {len(created)} new node(s) on the case graph",
                        {"kind": "graph_batch", "linkIds": [d["linkId"] for d in drawn],
                         "createdNodes": created})
    res: dict[str, Any] = {"ok": True, "drawn": len(drawn), "links": drawn,
                           "createdNodes": created, "action": action,
                           "note": "the analyst sees these dashed on the Graph screen with scope=case; "
                                   "they are attributed to you and revert together"}
    if refused:
        res["refused"] = refused
        res["refusedNote"] = ("these links were NOT drawn — fix and re-send only these, the rest are "
                              "already saved")
    return res


# ============================================================ DETECTION RULES
# The agent may now tune the detection catalogue, because "this rule is too noisy / we are missing this
# pattern" is a normal outcome of an investigation. It does so through the SAME validated path the rules
# screen uses — routers.rules → RULES_STORE — so every existing guarantee still holds: detect.parse_param
# validation, the save-time ReDoS screen, the RULES_STORE.rev bump the anomaly cache keys on, and
# STORE.reapply_rule so the detections on the pool match the catalogue. There is deliberately NO tool for
# `POST /api/rules/clear` or restore-defaults: wiping the built-in catalogue is not an investigative act.
def _rule_input(args: dict[str, Any], base: Optional[Any] = None, created_by: str = "ai") -> Any:
    """Build the SAME RuleInput the rules screen posts. `base` supplies the values the caller omitted."""
    from ..models import RuleFlags, RuleInput, RuleThreshold
    b = base
    conds = args.get("conditions")
    # A rule matches by a regex OR by conditions, and conditions win: a new pattern replaces them, or
    # the rule would go on matching what it matched before and report the change as made.
    to_regex = conds is None and bool(_s(args.get("pattern")).strip())
    if conds is None and b is not None and not to_regex:
        conds = [c.model_dump() for c in (b.conditions or [])] or None
    th = args.get("threshold")
    if th is None and b is not None and b.threshold is not None and not to_regex:
        th = b.threshold.model_dump()
    sev = _s(args.get("sev"), 20).strip().lower() or (b.sev if b else "medium")
    if sev not in ("critical", "high", "medium", "low", "info"):
        raise ToolError("sev must be one of critical, high, medium, low, info")
    flags = args.get("flags")
    if flags is None:
        flags = (b.flags.model_dump() if (b is not None and b.flags) else {"ignoreCase": True, "multiline": False})
    try:
        return RuleInput(
            name=_s(args.get("name"), 120).strip() or (b.name if b else ""),
            description=_s(args.get("description"), 1000) if args.get("description") is not None
            else (b.description if b else ""),
            sev=sev,  # type: ignore[arg-type]
            enabled=bool(args.get("enabled", b.enabled if b else True)),
            kind="conditions" if conds else "regex",
            # never cut: a shortened pattern usually still compiles, and matches something else
            pattern=(str(args.get("pattern")) if args.get("pattern") is not None
                     else (b.pattern if b else "")),
            field=_s(args.get("field"), 60).strip() or (b.field if b else "any") or "any",
            flags=RuleFlags(**flags) if isinstance(flags, dict) else None,
            sourceFilter=_s(args.get("sourceFilter"), 200) if args.get("sourceFilter") is not None
            else ((b.sourceFilter if b else "") or ""),
            conditions=conds,
            combinator=_s(args.get("combinator"), 8).strip().lower() or (b.combinator if b else "and"),  # type: ignore[arg-type]
            threshold=RuleThreshold(**th) if isinstance(th, dict) else None,
            tags=[_s(t, 40) for t in (args.get("tags") or (list(b.tags) if b else []))][:8],
            # provenance, exactly like IOC.addedBy='ai' and note author "AI assistant (<model>)"
            createdBy=created_by)  # type: ignore[arg-type]
    except ToolError:
        raise
    except Exception as exc:  # noqa: BLE001 — a pydantic complaint must reach the model as a tool error
        raise ToolError(f"that rule definition is not valid: {exc}")


def _rule_snapshot(r: Any) -> dict[str, Any]:
    """The fields needed to re-create/restore this rule through the validated path."""
    return {"name": r.name, "description": r.description, "sev": r.sev, "enabled": r.enabled,
            "pattern": r.pattern or "", "field": r.field or "any",
            "flags": r.flags.model_dump() if r.flags else None,
            "sourceFilter": r.sourceFilter or "",
            "conditions": [c.model_dump() for c in (r.conditions or [])] or None,
            "combinator": r.combinator,
            "threshold": r.threshold.model_dump() if r.threshold else None,
            "tags": list(r.tags), "createdBy": r.createdBy,
            "params": {p.key: p.value for p in (r.params or []) if p.value != p.default}}


def _rule_row(r: Any) -> dict[str, Any]:
    return {"id": r.id, "name": r.name, "sev": r.sev, "enabled": r.enabled, "builtin": r.builtin,
            "kind": r.kind, "hits": r.hits, "trigger": _s(r.logic, 400), "mechanism": r.mechanism,
            "description": _s(r.description, 400), "error": r.error, "createdBy": r.createdBy,
            "params": [{"key": p.key, "label": p.label, "kind": p.kind, "value": p.value,
                        "default": p.default} for p in (r.params or [])]}


def _save_rule(rejected: str, fn: Callable[..., Any], **kw: Any) -> tuple[Any, dict[str, Any]]:
    """Call one rules route and SAY WHAT IT COST: (its answer, {hits, reapplyMs, poolEvents}).

    The route saves the rule AND re-runs it over the pool — about ten seconds at 1.2 M events, and a
    built-in change re-runs the whole built-in pass because the windowed rules depend on each other.
    Running it again here would double that. The run pays for it in wall clock, so the cost goes back
    to the model and into the transcript.
    """
    from fastapi import HTTPException
    t0 = time.perf_counter()
    try:
        r = call_route(fn, **kw)
    except HTTPException as exc:
        raise ToolError(f"{rejected}: {exc.detail}")
    out = {"hits": int(getattr(r, "hits", 0) or 0), "reapplyMs": int((time.perf_counter() - t0) * 1000),
           "poolEvents": len(_store().events)}
    if getattr(r, "mechanism", "") == "graph":
        out["hits"] = None
        out["hitsNote"] = "this rule reads the entity graph and tags no event: list_graph_findings shows what it finds"
    return r, out


def _get_rule(rule_id: str) -> Any:
    from ..rules import RULES_STORE
    r = RULES_STORE.get(rule_id)
    if r is None:
        raise ToolError(f"no rule with id {rule_id!r}. Call list_detection_rules to get exact ids.")
    return r


@tool("list_detection_rules",
      "The detection catalogue: built-in Sigma-like rules and any custom rules, with what each one "
      "actually triggers on, its editable parameters and how many events it has hit. Read this before "
      "proposing a change — a rule that already exists should be tuned, not duplicated.",
      {"query": {"type": "string", "description": "substring of the id, name or description"},
       "builtin": {"type": "string", "enum": ["all", "builtin", "custom"], "description": "default all"},
       "limit": {"type": "integer", "description": "1-60 (default 30)"}})
def _list_detection_rules(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    from ..routers.rules import list_rules
    rules = call_route(list_rules, includeRemoved=False)
    which = _s(args.get("builtin"), 20).strip().lower() or "all"
    needle = _s(args.get("query"), 200).lower()
    out = []
    for r in rules:
        if which == "builtin" and not r.builtin:
            continue
        if which == "custom" and r.builtin:
            continue
        if needle and needle not in r.id.lower() and needle not in r.name.lower() \
                and needle not in (r.description or "").lower():
            continue
        out.append(_rule_row(r))
    limit = _int(args, "limit", 30, 1, 60)
    return {"total": len(out), "rules": out[:limit]}


@tool("create_detection_rule",
      "Create a CUSTOM detection rule so future ingests flag this pattern automatically. Either a regex "
      "(`pattern`, with `field` = any|msg|raw|host|user|source|file) or a list of typed `conditions` "
      "[{field, op, value}] with an optional `threshold` {count, window, groupBy} for burst detection. "
      "The regex is screened for catastrophic backtracking and rejected if it is unsafe. Saving re-runs "
      "the rule over the whole pool, which costs roughly a second per 100k events — the result reports it.",
      {"name": {"type": "string"}, "description": {"type": "string", "description": "what a hit MEANS (prose; it matches nothing)"},
       "sev": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]},
       "pattern": {"type": "string", "description": "regular expression (regex rules)"},
       "field": {"type": "string", "description": "any|msg|raw|host|user|source|file (default any)"},
       "sourceFilter": {"type": "string", "description": "only events whose source/file contains this"},
       "conditions": {"type": "array", "description": "typed conditions [{field, op, value}]",
                      "items": {"type": "object", "properties": {"field": {"type": "string"},
                                                                 "op": {"type": "string"},
                                                                 "value": {"type": "string"}}}},
       "combinator": {"type": "string", "enum": ["and", "or"]},
       "threshold": {"type": "object", "description": "{count, window (seconds), groupBy}",
                     "properties": {"count": {"type": "integer"}, "window": {"type": "integer"},
                                    "groupBy": {"type": "string"}}},
       "tags": {"type": "array", "items": {"type": "string"}},
       "enabled": {"type": "boolean"}},
      ["name"], writes=True)
def _create_detection_rule(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    from ..routers.rules import create_rule
    _budget(ctx)
    if not _s(args.get("name"), 120).strip():
        raise ToolError("a rule needs a name")
    if not _s(args.get("pattern"), 2000).strip() and not (args.get("conditions") or []):
        raise ToolError("a custom rule needs either a `pattern` (regex) or at least one entry in `conditions`")
    r, cost = _save_rule("the rule was rejected", create_rule, body=_rule_input(args))
    action = ctx.record("create_detection_rule",
                        f"created detection rule {r.id} '{r.name}' ({cost['hits']} hit(s), {cost['reapplyMs']} ms)",
                        {"kind": "rule_created", "ruleId": r.id, "after": _rule_snapshot(r)})
    return {"ok": True, "rule": _rule_row(r), **cost, "action": action}


# ============================================================ EXCLUSIONS
# "This rule keeps reporting the same benign thing" is a normal outcome of an investigation, and the fix
# is a suppression rather than a disabled rule — switching a rule off loses everything it would have
# caught, while an exclusion loses only the thing that was judged. The agent gets the same three verbs
# the screen has, through the same validated router, and every write is undoable with the run.
@tool("list_exclusions",
      "The exclusions in force: what each one suppresses, which rules it is scoped to, and how many "
      "detections it actually removed on the last pass. Call this before concluding that a rule did not "
      "fire — a suppression is the other reason a detection is missing, and the ready-made suggestions "
      "Iris offers (public resolvers, machine accounts, health checks) are listed too.",
      {})
def _list_exclusions(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    from ..routers.exclusions import list_exclusions
    res = call_route(list_exclusions)
    rows = [{"id": x.id, "name": x.name, "enabled": x.enabled,
             "conditions": [f"{c.field} {c.op} {c.value}".strip() for c in x.conditions],
             "combinator": x.combinator,
             "scope": x.ruleIds or "every rule", "suppressed": x.suppressed,
             "appliesToGraph": x.appliesToGraph, "why": x.note}
            for x in res.exclusions]
    return {"total": len(rows), "suppressedTotal": res.suppressed, "exclusions": rows,
            "suggested": [{"name": s.name, "why": s.why,
                           "conditions": [f"{c.field} {c.op} {c.value}".strip() for c in s.conditions]}
                          for s in res.suggestions]}


@tool("add_exclusion",
      "Suppress a rule on evidence that has already been judged benign — a public resolver, a monitoring "
      "probe, a machine account. It stops the DETECTION, never the event: the line stays in the pool, in "
      "search and on the timeline. Scope it with `ruleIds` unless the thing really is uninteresting to "
      "every rule; 'this address is never interesting' and 'not interesting for THIS rule' are different "
      "claims and the second is usually what is meant. Say WHY in `note` — an unexplained suppression is "
      "indistinguishable from missing evidence to whoever reads the case next.",
      {"name": {"type": "string"},
       "conditions": {"type": "array", "description": "typed conditions [{field, op, value}] — same "
                                                      "vocabulary as create_detection_rule",
                      "items": {"type": "object", "properties": {"field": {"type": "string"},
                                                                 "op": {"type": "string"},
                                                                 "value": {"type": "string"}}}},
       "combinator": {"type": "string", "enum": ["and", "or"]},
       "ruleIds": {"type": "array", "items": {"type": "string"},
                   "description": "rule ids this applies to; omit for every rule"},
       "note": {"type": "string", "description": "why this is benign"}},
      ["name", "conditions"], writes=True)
def _add_exclusion(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    from ..exclusions import EXCLUSIONS, ExclusionError
    from ..models import ExclusionInput, RuleCondition
    _budget(ctx)
    rows = args.get("conditions") or []
    if not isinstance(rows, list) or not rows:
        raise ToolError("an exclusion needs at least one condition — one that matches everything would "
                        "switch the whole catalogue off")
    try:
        conds = [RuleCondition(field=_s(c.get("field"), 120), op=_s(c.get("op"), 30) or "contains",
                               value=str(c.get("value") or "")) for c in rows if isinstance(c, dict)]
    except Exception as exc:  # noqa: BLE001
        raise ToolError(f"those conditions are not valid: {exc}")
    body = ExclusionInput(name=_s(args.get("name"), 120), conditions=conds,
                          combinator="or" if _s(args.get("combinator"), 8).lower() == "or" else "and",
                          ruleIds=[_s(r, 60) for r in (args.get("ruleIds") or []) if _s(r, 60)],
                          note=_s(args.get("note"), 2000), enabled=True)
    try:
        ex = EXCLUSIONS.create(body, created_by="ai")      # what the route does, with the author named
    except ExclusionError as exc:
        raise ToolError(f"the exclusion was rejected: {exc}")
    _store().reapply_all_rules()
    action = ctx.record("add_exclusion",
                        f"added exclusion {ex.id} '{ex.name}' ({'every rule' if not ex.ruleIds else str(len(ex.ruleIds)) + ' rule(s)'})",
                        {"kind": "exclusion_added", "exclusionId": ex.id})
    return {"ok": True, "id": ex.id, "name": ex.name, "trigger": ex.logic,
            "appliesToGraph": ex.appliesToGraph,
            "note": ("detections have been re-evaluated across the whole pool; anything this suppresses "
                     "no longer appears in the anomaly list, and the events themselves are untouched"),
            "action": action}


@tool("delete_exclusion",
      "Remove an exclusion. This only ever REVEALS detections — whatever it was suppressing comes back "
      "on the next pass. Use it when a suppression turns out to have been hiding something that matters.",
      {"exclusionId": {"type": "string"}, "why": {"type": "string"}},
      ["exclusionId"], writes=True)
def _delete_exclusion(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    from ..exclusions import EXCLUSIONS
    from ..routers.exclusions import delete_exclusion
    _budget(ctx)
    eid = _s(args.get("exclusionId"), 60).strip()
    cur = EXCLUSIONS.get(eid)
    if cur is None:
        raise ToolError(f"no exclusion with id {eid!r}. Call list_exclusions for the exact ids.")
    before = cur.model_dump()
    call_route(delete_exclusion, exclusion_id=eid)
    action = ctx.record("delete_exclusion", f"removed exclusion {eid} '{cur.name}'",
                        {"kind": "exclusion_deleted", "exclusionId": eid, "before": before})
    return {"ok": True, "removed": eid, "action": action}


@tool("preview_detection_rule",
      "DRY-RUN a rule definition against the whole pool WITHOUT saving it: how many events it would "
      "flag, up to 20 of them, and the trigger sentence describing what the engine would actually "
      "evaluate. Same arguments as create_detection_rule. Call this BEFORE creating a rule — saving one "
      "re-runs the catalogue over the pool and stamps detections on the analyst's evidence, so a rule "
      "that turns out to match a million lines (or none) is expensive to install and expensive to undo. "
      "A pattern that is unsafe or too slow comes back as `error` rather than being run.",
      {"name": {"type": "string", "description": "only used to label the preview"},
       "pattern": {"type": "string", "description": "regular expression (regex rules)"},
       "field": {"type": "string", "description": "any|msg|raw|host|user|source|file (default any)"},
       "sourceFilter": {"type": "string", "description": "only events whose source/file contains this"},
       "conditions": {"type": "array", "description": "typed conditions [{field, op, value}]",
                      "items": {"type": "object", "properties": {"field": {"type": "string"},
                                                                 "op": {"type": "string"},
                                                                 "value": {"type": "string"}}}},
       "combinator": {"type": "string", "enum": ["and", "or"]},
       "threshold": {"type": "object", "description": "{count, window (seconds), groupBy}",
                     "properties": {"count": {"type": "integer"}, "window": {"type": "integer"},
                                    "groupBy": {"type": "string"}}},
       "sev": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]}},
      [])
def _preview_detection_rule(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    from fastapi import HTTPException
    from ..routers.rules import preview_rule_endpoint
    if not _s(args.get("pattern"), 2000).strip() and not (args.get("conditions") or []):
        raise ToolError("a preview needs either a `pattern` (regex) or at least one entry in `conditions`")
    body = _rule_input({**args, "name": _s(args.get("name"), 120).strip() or "preview"})
    try:
        res = call_route(preview_rule_endpoint, body=body)
    except HTTPException as exc:
        raise ToolError(f"that rule definition is not valid: {exc.detail}")
    # `sample` is a list of EventOut; _row takes the API row shape, which is what model_dump gives it.
    rows = [_row(e.model_dump(), {"raw"}, 200, 0) for e in res.sample[:10]]
    out: dict[str, Any] = {"hits": res.hits, "tookMs": res.tookMs, "trigger": res.trigger,
                           "mechanism": res.mechanism, "sample": rows, "saved": False}
    if res.error:
        out["error"] = res.error
    # A rule that matches nothing and a rule that matches everything are both wrong, and neither is
    # obvious from a number alone once the pool is large. Say which one this is.
    total = len(_store().events)
    if total:
        out["poolEvents"] = total
        out["sharePercent"] = round(res.hits * 100.0 / total, 3)
        if res.hits == 0:
            out["note"] = ("this rule matches NOTHING in the pool as it stands. That may be correct for a "
                           "rule meant to catch something that has not happened yet — say so if it is.")
        elif res.hits * 20 >= total:
            out["note"] = ("this matches more than 5% of every event in the workspace. A rule that fires "
                           "on that share of the evidence is a label, not a detection.")
    return out


@tool("list_graph_findings",
      "Detections that read the ENTITY GRAPH instead of one line at a time: one address authenticating "
      "as many accounts, one account used from many addresses, a hash present on many hosts, a name "
      "resolving to many addresses, a relationship that is almost all failures, an entity that spans "
      "many log files. Each finding names the ENTITY and cites real event ids. These findings never "
      "appear in list_detections — that tool reads Event.detections, and a fan-out is a property of a "
      "node, not of any one of its events.",
      {"scope": {"type": "string", "enum": ["all", "case"], "description": "whole pool (default) or the case set"},
       "sev": {"type": "string", "description": "comma-separated severities to keep"},
       "limit": {"type": "integer", "description": "findings to return, 1-100 (default 20)"}})
def _list_graph_findings(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    from .. import graph_findings
    scope = "case" if _s(args.get("scope"), 8).strip().lower() == "case" else "all"
    limit = _int(args, "limit", 20, 1, 100)
    want = {x.strip().lower() for x in _s(args.get("sev"), 80).split(",") if x.strip()}
    # The graph is the expensive part and it may still be building. _await_derived is the same bounded
    # wait every other graph tool takes: it ends, and it refuses with what is still building rather than
    # answering [] — an empty list here would be read as "the graph is clean", which nothing checked.
    store = _store()
    _await_derived(ctx, "graph", lambda: store.graph_v2_ready(scope),
                   lambda: store.graph_status(scope), "list_graph_findings")
    rows = graph_findings.get(scope)
    if want:
        rows = [f for f in rows if f.sev in want]
    # Compact rows. `as_dict` carries every neighbour id behind a fan-out and every cited event id —
    # measured ~730 chars a finding, 21.8 kB for the default 30, most of it lists nobody reads in the
    # overview. The first few of each come back with their TOTALS, and graph_node / the entity:"…"
    # query is where the full set lives; nothing is dropped without saying how much.
    def slim(f: Any) -> dict[str, Any]:
        d = f.as_dict()
        rel, cited = list(d.pop("related", None) or []), list(d.pop("citedEventIds", None) or [])
        # `entity` + `nodeType` say what `nodeId` says (it is "<type>:<value>"), once
        d["entity"] = d.pop("nodeValue", None)
        d.pop("nodeId", None)
        if not d.get("peerId"):
            d.pop("peerId", None)
        if rel:
            d["related"] = rel[:5]
        if len(rel) > 5:
            d["relatedTotal"] = len(rel)
        d["citedEventIds"] = cited[:4]
        if len(cited) > 4:
            d["citedTotal"] = len(cited)
        return d
    return {"total": len(rows), "scope": scope,
            "findings": [slim(f) for f in rows[:limit]],
            "note": "related / citedEventIds show the first few with their totals; graph_node on the "
                    "entity (or search entity:\"<value>\") returns the rest."}


@tool("update_detection_rule",
      "Change a CUSTOM rule you or the analyst created: its name, description, severity, pattern, "
      "conditions or threshold. Fields you leave out keep their current value. Built-in rules are not "
      "edited this way — use set_builtin_rule_params for those.",
      {"ruleId": {"type": "string"}, "name": {"type": "string"}, "description": {"type": "string"},
       "sev": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]},
       "pattern": {"type": "string"}, "field": {"type": "string"}, "sourceFilter": {"type": "string"},
       "conditions": {"type": "array", "items": {"type": "object"}},
       "combinator": {"type": "string", "enum": ["and", "or"]},
       "threshold": {"type": "object"}, "tags": {"type": "array", "items": {"type": "string"}},
       "enabled": {"type": "boolean"}},
      ["ruleId"], writes=True)
def _update_detection_rule(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    from ..routers.rules import update_rule
    _budget(ctx)
    rid = _s(args.get("ruleId"), 60).strip()
    cur = _get_rule(rid)
    if cur.builtin:
        raise ToolError(f"{rid} is a built-in rule: its matching shape is code. Change what it compares "
                        "against with set_builtin_rule_params, or switch it off with set_detection_rule_enabled.")
    before = _rule_snapshot(cur)
    r, cost = _save_rule("the change was rejected", update_rule, rule_id=rid,
                         body=_rule_input(args, cur, cur.createdBy or "user"))
    action = ctx.record("update_detection_rule",
                        f"updated rule {rid} '{r.name}' ({cost['hits']} hit(s), {cost['reapplyMs']} ms)",
                        {"kind": "rule_updated", "ruleId": rid, "before": before, "after": _rule_snapshot(r)})
    return {"ok": True, "rule": _rule_row(r), **cost, "action": action}


@tool("set_detection_rule_enabled",
      "Switch a rule on or off. Works for custom rules and for built-ins (a built-in that is switched off "
      "stays in the catalogue and can be switched back on). Use this for a rule that is too noisy — never "
      "delete a built-in.",
      {"ruleId": {"type": "string"}, "enabled": {"type": "boolean"}},
      ["ruleId", "enabled"], writes=True)
def _set_rule_enabled(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    from ..routers.rules import toggle_rule
    _budget(ctx)
    rid = _s(args.get("ruleId"), 60).strip()
    cur = _get_rule(rid)
    want = bool(args.get("enabled"))
    if cur.enabled == want:
        return {"ok": True, "unchanged": True, "rule": _rule_row(cur)}
    r, cost = _save_rule("the rule could not be switched", toggle_rule, rule_id=rid)
    action = ctx.record("set_detection_rule_enabled",
                        f"{'enabled' if want else 'disabled'} rule {rid} '{r.name}'",
                        {"kind": "rule_enabled", "ruleId": rid, "before": cur.enabled})
    return {"ok": True, "rule": _rule_row(r), **cost, "action": action}


@tool("set_builtin_rule_params",
      "Retune a BUILT-IN rule by changing the constants its condition compares against — the threshold, "
      "the window in seconds, the event ids, the status codes, the regex. Call list_detection_rules first "
      "to see the exact parameter keys and their current values. Every value is validated: a bad one is "
      "refused here, and a rule never silently stops matching. Pass an empty params object to put the "
      "rule back to its shipped values.",
      {"ruleId": {"type": "string", "description": "e.g. SIGMA-AUTH-0111"},
       "params": {"type": "object", "description": "{param key: value} — keys come from list_detection_rules"},
       "sev": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]},
       "description": {"type": "string", "description": "analyst-facing prose only; it changes nothing about what fires"}},
      ["ruleId", "params"], writes=True)
def _set_builtin_rule_params(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    from ..models import RuleInput
    from ..routers.rules import update_rule
    _budget(ctx)
    rid = _s(args.get("ruleId"), 60).strip()
    cur = _get_rule(rid)
    if not cur.builtin:
        raise ToolError(f"{rid} is a custom rule — edit it with update_detection_rule.")
    params = args.get("params")
    if not isinstance(params, dict):
        raise ToolError("params must be an object of {parameter key: value}")
    known = {p.key for p in (cur.params or [])}
    unknown = [k for k in params if k not in known]
    if unknown:
        raise ToolError(f"{rid} has no parameter(s) {', '.join(sorted(unknown))}. Its parameters are: "
                        f"{', '.join(sorted(known)) or '(none)'}.")
    before = _rule_snapshot(cur)
    # Saving replaces every override of the rule, so what is already tuned goes back in beside the
    # change: naming one parameter must not put the others back to their shipped values.
    tuned = {k: ",".join(str(x) for x in v) if isinstance(v, (list, tuple)) else str(v) for k, v in params.items()}
    if tuned:
        tuned = {**before["params"], **tuned}
    sev = _s(args.get("sev"), 20).strip().lower() or cur.sev
    body = RuleInput(name=cur.name, description=(_s(args.get("description"), 1000)
                                                 if args.get("description") is not None else cur.description),
                     sev=sev,  # type: ignore[arg-type]
                     enabled=cur.enabled, kind="builtin", tags=list(cur.tags), createdBy="ai",
                     params=tuned)
    # when detect.parse_param says no, the model gets the reason and the rule keeps running as it was
    r, cost = _save_rule("that parameter value was rejected and NOTHING changed", update_rule,
                         rule_id=rid, body=body)
    changed = ", ".join(f"{k}={v}" for k, v in params.items()) or "shipped defaults"
    hits = "" if cost["hits"] is None else f" — {cost['hits']} hit(s)"
    action = ctx.record("set_builtin_rule_params", f"retuned {rid} ({changed}){hits}",
                        {"kind": "rule_builtin_params", "ruleId": rid, "before": before,
                         "after": _rule_snapshot(r)})
    return {"ok": True, "rule": _rule_row(r), **cost, "action": action}


@tool("delete_detection_rule",
      "Delete a CUSTOM rule for good. Built-in rules can never be deleted here — switch one off with "
      "set_detection_rule_enabled instead.",
      {"ruleId": {"type": "string"}}, ["ruleId"], writes=True)
def _delete_detection_rule(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    from ..routers.rules import delete_rule
    _budget(ctx)
    rid = _s(args.get("ruleId"), 60).strip()
    cur = _get_rule(rid)
    if cur.builtin:
        raise ToolError(f"{rid} is a built-in rule and must not be deleted. Use "
                        "set_detection_rule_enabled(enabled=false) if it is too noisy.")
    before = _rule_snapshot(cur)
    _r, cost = _save_rule("the rule could not be deleted", delete_rule, rule_id=rid)
    action = ctx.record("delete_detection_rule", f"deleted custom rule {rid} '{cur.name}'",
                        {"kind": "rule_deleted", "before": before})
    return {"ok": True, "ruleId": rid, **cost, "action": action}


# ================================================================= curation: read
# The tools below close the loop the analyst asked for: everything that can be CREATED here can also be
# listed, edited and taken back off the case. A model that can only add is a model whose mistakes the
# analyst has to clean up by hand.


@tool("list_anomalies",
      "The detection ROLL-UP: every rule that fired, with its hit count, first/last seen and the sources "
      "it fired in — the Anomalies screen, as data. Use this instead of paging list_detections when the "
      "question is 'what fired at all' or 'which rule is noisy'.",
      {"sev": {"type": "string", "description": "comma-separated severities to keep (critical,high,medium,low,info)"},
       "limit": {"type": "integer", "description": "1-50 (default 25)"}})
def _list_anomalies(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    # A BOUNDED wait, not the blocking accessor and not an empty list: see the note in list_detections.
    rows = _anomalies(ctx)
    wanted = {x.strip().lower() for x in _s(args.get("sev"), 100).split(",") if x.strip()}
    if wanted:
        rows = [a for a in rows if a.sev in wanted]
    limit = _int(args, "limit", 25, 1, MAX_ROWS)
    out = rows[:limit]
    return {"total": len(rows), "shown": len(out),
            "totalHits": sum(a.hits for a in rows),
            "anomalies": [{"ruleId": a.ruleId, "name": a.name, "sev": a.sev, "kind": a.kind, "hits": a.hits,
                           "firstSeen": a.firstSeen, "lastSeen": a.lastSeen, "sources": a.sources[:8],
                           "sampleEventIds": [e.id for e in a.sample[:5]]} for a in out]}


@tool("list_cases",
      "Every case on this server, newest first, with which one is ACTIVE. Case-scoped writes always go "
      "to the active case — call activate_case first if the analyst meant a different one.",
      {})
def _list_cases(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    from .. import cases
    rows = cases.list_cases()
    store = _store()
    return {"total": len(rows), "activeCaseId": "" if store.pending else store.case_id,
            "cases": [{"id": c.id, "name": c.name, "analyst": c.analyst, "createdAt": c.createdAt,
                       "updatedAt": c.updatedAt, "sources": c.sources, "events": c.events,
                       "caseSet": c.caseSet, "active": c.active} for c in rows[:MAX_ROWS]]}


@tool("get_case_set",
      "The curated case set — the events the analyst (or an earlier run) put in the case, with their "
      "labels and per-event notes, oldest first. This IS the case timeline: annotate_case_event edits "
      "an entry, remove_events_from_case takes one out.",
      {"limit": {"type": "integer", "description": "1-50 (default 30)"},
       "label": {"type": "string", "description": "only entries carrying this label"}})
def _get_case_set(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    store = _store()
    if store.pending:
        # A read must never look like a failure: with no case there simply is no curated set yet.
        return {"total": 0, "shown": 0, "labels": [], "entries": [], "hasCase": False,
                "note": "there is no active case, so nothing is curated yet"}
    with store.lock:
        entries = list(store.case_set.values())
    want = _s(args.get("label"), 80).strip().lower()
    if want:
        entries = [e for e in entries if any(l.lower() == want for l in e.labels)]
    entries.sort(key=lambda e: (e.addedAt, e.eventId))
    rows = []
    for e in entries[: _int(args, "limit", 30, 1, MAX_ROWS)]:
        ev = store.event(e.eventId)
        rows.append({"eventId": e.eventId, "labels": e.labels, "note": _s(e.note, 400), "addedAt": e.addedAt,
                     "ts": ev.ts if ev else None, "sev": ev.sev if ev else None,
                     "source": ev.source if ev else "", "msg": _s(ev.msg, 200) if ev else ""})
    with store.lock:
        ev_links = [dict(l) for l in getattr(store, "event_links", [])]
    return {"total": len(entries), "shown": len(rows), "labels": store.case_labels(), "entries": rows,
            # the authored links between these events (link_events / delete_event_link)
            "eventLinks": ev_links[:60], "eventLinkCount": len(ev_links)}


@tool("list_graph_links",
      "Links drawn on top of the extracted entity graph — by the analyst, by graph review, or by an "
      "earlier run. These are the only edges that can be edited or deleted; extracted edges come from "
      "the events themselves and are not editable.",
      {})
def _list_graph_links(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    store = _store()
    with store.lock:
        links = [dict(l) for l in store.graph_links]
    return {"total": len(links),
            "links": [{"id": str(l.get("id") or ""), "source": str(l.get("source") or ""),
                       "target": str(l.get("target") or ""), "relation": str(l.get("relation") or ""),
                       "why": _s(l.get("why"), 300), "confidence": l.get("confidence"),
                       "ai": bool(l.get("ai")), "runId": str(l.get("runId") or ""),
                       "citedEventIds": list(l.get("citedEventIds") or [])[:10]}
                      for l in links[:MAX_ROWS]]}


# ================================================================= charts

CHART_HELP = (
    "Iris computes the numbers - you name the QUESTION. Every point comes from the same search the "
    "result list uses, so the chart, a count_events of the same query and the Search screen can "
    "never disagree. Never hand over numbers you worked out yourself: a chart is read as a fact "
    "about the evidence."
)


@tool("create_chart",
      "Draw a CHART on the case from the evidence - a line graph over time (the usual one: activity per "
      "hour, one line per query, so 'this host' and 'everyone else' sit on the same axis), an area chart, "
      "or a bar chart of a breakdown. mode='time' takes 1-6 queries and buckets them on ONE shared time "
      "grid; mode='category' takes one query plus groupBy and draws a bar per value. " + CHART_HELP
      + " Use it when the SHAPE is the finding - when the answer is 'it started at 02:11 and stopped at "
      "02:14', a chart says that better than a sentence. The chart is saved on the case with the queries "
      "it came from, appears on the case screen, and is reversible.",
      {"title": {"type": "string", "description": "what the chart shows, as a sentence"},
       "kind": {"type": "string", "enum": ["line", "area", "bar"], "description": "default line"},
       "mode": {"type": "string", "enum": ["time", "category"], "description": "default time"},
       "queries": {"type": "array", "items": {"type": "string"},
                   "description": "one DSL query per line/series (mode=time); '' means every event"},
       "labels": {"type": "array", "items": {"type": "string"},
                  "description": "a short name per series; defaults to the query"},
       "groupBy": {"type": "string", "description": "mode=category only: the field to count by"},
       "bucket": {"type": "string", "enum": ["auto", "minute", "hour", "day", "week"],
                  "description": "time bucket; auto picks a round unit that fits"},
       "points": {"type": "integer", "description": "buckets (or bars) to draw, 8-240 (default 60)"},
       "note": {"type": "string", "description": "one line on what it shows - the reading, not the data"},
       "sources": {"type": "string"}, "sev": {"type": "string"},
       "from": {"type": "string"}, "to": {"type": "string"},
       "scope": {"type": "string", "enum": ["all", "case"]}},
      ["title"], writes=True)
def _create_chart(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    _budget(ctx)
    _require_case("a chart", ctx)
    from .. import charts as chart_build
    store = _store()
    # `_query` RAISES the correction and returns the cleaned query — a malformed query must
    # never reach the chart, because the DSL is forgiving and a broken one parses to "matches
    # nothing", which as a line graph is a flat line an analyst reads as a fact about the evidence.
    qs = [_query({"query": q}) for q in (args.get("queries") or [])]
    frm, to = _window(args)
    try:
        chart = chart_build.build(
            store, title=_s(args.get("title"), 200), kind=_s(args.get("kind"), 20) or "line",
            mode=_s(args.get("mode"), 20) or "time", queries=qs,
            labels=[_s(x, 60) for x in (args.get("labels") or [])],
            group_by=_s(args.get("groupBy"), 80), bucket=_s(args.get("bucket"), 20) or "auto",
            points=_int(args, "points", 60, 8, 240), sources=_sources(args),
            sev=_s(args.get("sev"), 80), frm=frm, to=to, scope=_scope(args), note=_prose(args.get("note"), 600),
            created_by=f"AI assistant ({ctx.model})" if getattr(ctx, "model", "") else "AI assistant",
            run_id=ctx.run_id)
    except ValueError as exc:
        raise ToolError(str(exc)) from None
    row = chart.model_dump()
    with store.lock:
        store.charts.append(row)
    store.save_meta()
    action = ctx.record("create_chart", f"drew a chart: {chart.title}",
                        {"kind": "chart", "chartId": chart.id})
    # The numbers come BACK, so the model can read its own chart and describe what it shows rather
    # than asserting a shape it never saw. Peaks first: that is what a reader takes from a line graph.
    peaks = []
    for s in chart.series:
        if not s.points:
            continue
        i = max(range(len(s.points)), key=lambda k: s.points[k])
        peaks.append({"series": s.label, "total": s.total, "peak": s.points[i],
                      "at": chart.x[i] if i < len(chart.x) else ""})
    counted = f"{chart.counted:,}"
    return {"chartId": chart.id, "title": chart.title, "kind": chart.kind, "mode": chart.mode,
            "points": len(chart.x), "bucket": chart.xLabel, "series": len(chart.series),
            "peaks": peaks, "total": chart.total, "withoutTimestamp": chart.withoutTimestamp,
            "exact": chart.exact, "action": action,
            "note": ("every point was computed by Iris from the queries above" if chart.exact else
                     "the read was bounded, so the shape is from the first " + counted
                     + " matches - say so if you describe totals")}


@tool("list_charts",
      "The charts already on this case, with the queries each one was built from.",
      {})
def _list_charts(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    store = _store()
    with store.lock:
        rows = [dict(c) for c in store.charts]
    return {"total": len(rows),
            "charts": [{"chartId": str(c.get("id") or ""), "title": _s(c.get("title"), 200),
                        "kind": str(c.get("kind") or ""), "mode": str(c.get("mode") or ""),
                        "points": len(c.get("x") or []),
                        "series": [{"label": _s(s.get("label"), 60), "query": _s(s.get("query"), 300),
                                    "total": s.get("total")}
                                   for s in (c.get("series") or [])],
                        "createdBy": _s(c.get("createdBy"), 80), "note": _s(c.get("note"), 300)}
                       for c in rows[:MAX_ROWS]]}


@tool("delete_chart",
      "Remove a chart from the case - for one that is wrong or has been replaced. Charts are computed, "
      "so a chart that is merely out of date is better REDRAWN than deleted.",
      {"chartId": {"type": "string"},
       "why": {"type": "string", "description": "why it is being removed"}},
      ["chartId"], writes=True)
def _delete_chart(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    _budget(ctx)
    _require_case("a chart", ctx)
    store = _store()
    cid = _s(args.get("chartId"), 40).strip()
    with store.lock:
        before = next((dict(c) for c in store.charts if str(c.get("id") or "") == cid), None)
        if before is None:
            raise ToolError(f"no chart {cid!r} on this case - list_charts gives the ids")
        store.charts = [c for c in store.charts if str(c.get("id") or "") != cid]
    store.save_meta()
    action = ctx.record("delete_chart", f"removed the chart: {_s(before.get('title'), 120)}",
                        {"kind": "chart_deleted", "before": before})
    return {"ok": True, "chartId": cid, "why": _prose(args.get("why"), 300), "action": action}


# ================================================================= curation: edit and remove


@tool("activate_case",
      "Switch which case is ACTIVE. Every case-scoped write (case set, notes, indicators, graph links) "
      "goes to the active case, so switch before curating a different investigation. The event pool is "
      "not affected — searching and the graph span everything either way.",
      {"caseId": {"type": "string", "description": "id from list_cases, e.g. CASE-0003"}},
      ["caseId"], writes=True)
def _activate_case(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    from .. import cases
    _budget(ctx)
    store = _store()
    cid = _s(args.get("caseId"), 40).strip()
    known = [c.id for c in cases.list_cases()]
    if cid not in known:
        raise ToolError(f"no such case: {cid}. Existing cases: {', '.join(known) or 'none'}")
    previous = "" if store.pending else store.case_id
    if cid == previous:
        ctx.case_id = cid
        return {"ok": True, "caseId": cid, "name": store.name, "unchanged": True}
    cases.activate(cid)
    store = _store()
    action = ctx.record("activate_case", f"made {cid} the active case",
                        {"kind": "case_active", "before": previous})
    _retag_run(ctx, store.case_id, store.name)
    return {"ok": True, "caseId": store.case_id, "name": store.name,
            "caseSetSize": len(store.case_set), "notes": len(store.notes), "action": action}


@tool("update_ioc",
      "Edit an indicator already on the case: correct its value, re-classify its kind, or rewrite the "
      "note explaining why it matters. Only MANUALLY recorded indicators can be edited — extracted ones "
      "are derived from events and change when the evidence does.",
      {"iocId": {"type": "string", "description": "id from list_iocs, e.g. 'ipv4:10.0.0.100'"},
       "value": {"type": "string", "description": "new value (omit to keep)"},
       "kind": {"type": "string", "description": "new kind (omit to keep)"},
       "note": {"type": "string", "description": "new explanation (omit to keep)"}},
      ["iocId"], writes=True)
def _update_ioc(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    from ..routers.iocs import _all_iocs, _ioc_id
    _budget(ctx)
    _require_case("an indicator", ctx)
    store = _store()
    iid = _s(args.get("iocId"), 300).strip()
    with store.lock:
        target = next((m for m in store.manual_iocs
                       if _ioc_id(str(m.get("kind") or "other"), str(m.get("value") or "")) == iid), None)
        if target is not None:
            before = {"kind": target.get("kind"), "value": target.get("value"), "note": target.get("note", "")}
            after = dict(before)
            if args.get("value") is not None:
                after["value"] = _s(args.get("value"), 500).strip()
                if not after["value"]:
                    raise ToolError("value cannot be blanked — delete_ioc removes an indicator")
            after["kind"] = _ioc_kind(args.get("kind") or before["kind"], str(after["value"] or ""))
            if args.get("note") is not None:
                after["note"] = _prose(args.get("note"), 600)
            new_id = _ioc_id(str(after["kind"] or "other"), str(after["value"] or ""))
            if any(m is not target and _ioc_id(str(m.get("kind") or "other"), str(m.get("value") or "")) == new_id
                   for m in store.manual_iocs):
                raise ToolError(f"{new_id} is already tracked on this case — delete_ioc this one if it is a duplicate")
            target.update(after, editedBy="ai", editedAt=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                          runId=ctx.run_id)
    if target is None:
        # outside the lock: building the extracted list reads the pool, and every request waits on that lock
        extracted = any(i.id == iid for i in _all_iocs("all"))
        raise ToolError(
            f"{iid} is an EXTRACTED indicator — it comes from the events and cannot be edited; "
            f"correct the rule or add a manual indicator instead" if extracted else
            f"no manual indicator with id {iid}. Call list_iocs and use the `id` field.")
    store.save_meta()
    action = ctx.record("update_ioc", f"edited indicator {iid} -> {new_id}",
                        {"kind": "ioc_updated", "iocId": new_id, "before": before, "after": after})
    return {"ok": True, "iocId": new_id, "previousId": iid,
            "kind": target["kind"], "value": target["value"], "note": target.get("note", ""),
            "action": action}


@tool("delete_ioc",
      "Remove an indicator from the case — a false positive, a duplicate, or one you recorded in error. "
      "Only MANUAL indicators can be removed; an extracted one would come straight back, because it is "
      "derived from the events. The removal is undoable.",
      {"iocId": {"type": "string", "description": "id from list_iocs"},
       "why": {"type": "string", "description": "one sentence — why it should not be tracked"}},
      ["iocId"], writes=True)
def _delete_ioc(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    from ..routers.iocs import _all_iocs, _ioc_id
    _budget(ctx)
    _require_case("an indicator", ctx)
    store = _store()
    iid = _s(args.get("iocId"), 300).strip()
    with store.lock:
        target = next((m for m in store.manual_iocs
                       if _ioc_id(str(m.get("kind") or "other"), str(m.get("value") or "")) == iid), None)
        if target is not None:
            snapshot = dict(target)
            store.manual_iocs = [m for m in store.manual_iocs if m is not target]
    if target is None:
        extracted = any(i.id == iid for i in _all_iocs("all"))      # reads the pool: not under the lock
        raise ToolError(
            f"{iid} is an EXTRACTED indicator: it is derived from the events and cannot be deleted. "
            f"Disable or tune the detection rule that produces it instead." if extracted else
            f"no manual indicator with id {iid}. Call list_iocs and use the `id` field.")
    store.save_meta()
    action = ctx.record("delete_ioc", f"removed indicator {iid}"
                        + (f" ({_s(args.get('why'), 120)})" if args.get("why") else ""),
                        {"kind": "ioc_deleted", "before": snapshot})
    return {"ok": True, "iocId": iid, "action": action}


@tool("update_note",
      "Rewrite a case note — correct it, extend it, or attach different events. Cited event ids are "
      "verified exactly as they are on add_note, and the note keeps its author and gains an edited "
      "timestamp so the analyst can see it changed.",
      {"noteId": {"type": "string", "description": "id from list_notes, e.g. n3"},
       "text": {"type": "string", "description": "the new note text (omit to keep the current text)"},
       "citedEventIds": {"type": "array", "items": {"type": "string"},
                         "description": "replacement citations (omit to keep the current ones)"}},
      ["noteId"], writes=True)
def _update_note(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    from .. import cases
    from ..models import NoteRef
    _budget(ctx)
    _require_case("a note", ctx)
    store = _store()
    nid = _s(args.get("noteId"), 60).strip()
    with store.lock:
        current = next((n for n in store.notes if n.id == nid), None)
    if current is None:
        raise ToolError(f"no note with id {nid}. Call list_notes for the ids.")
    before = {"text": current.text, "refs": [r.model_dump() for r in current.refs]}
    text = None
    if args.get("text") is not None:
        text = _prose(args.get("text"), 12000).strip()
        if not text:
            raise ToolError("text cannot be blanked — delete_note removes a note")
    refs = None
    if args.get("citedEventIds") is not None:
        cited = _ids(args, "citedEventIds")
        if not cited:
            raise ToolError("citedEventIds cannot be emptied: a finding in the case file needs its evidence")
        _check_citations(cited, f"note {nid}")
        refs = [NoteRef(kind="event", value=i, label=i) for i in cited]
    if text is None and refs is None:
        raise ToolError("nothing to change: pass text, citedEventIds, or both")
    try:
        note = cases.update_note(store.case_id, nid, text, refs)
    except KeyError:
        raise ToolError(f"no note with id {nid} on case {store.case_id}")
    action = ctx.record("update_note", f"edited case note {nid}",
                        {"kind": "note_updated", "noteId": nid, "caseId": store.case_id, "before": before,
                         "createdAt": note.createdAt,
                         "after": {"text": note.text, "refs": [r.model_dump() for r in note.refs]}})
    return {"ok": True, "noteId": note.id, "author": note.author, "updatedAt": note.updatedAt,
            "text": _s(note.text, 600), "action": action}


@tool("delete_note",
      "Remove a note from the case file — one written in error, superseded, or duplicated. The full note "
      "is kept in this run's action log, so the removal is undoable.",
      {"noteId": {"type": "string", "description": "id from list_notes"},
       "why": {"type": "string", "description": "one sentence — why it should go"}},
      ["noteId"], writes=True)
def _delete_note(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    from .. import cases
    _budget(ctx)
    _require_case("a note", ctx)
    store = _store()
    nid = _s(args.get("noteId"), 60).strip()
    with store.lock:
        current = next((n for n in store.notes if n.id == nid), None)
    if current is None:
        raise ToolError(f"no note with id {nid}. Call list_notes for the ids.")
    snapshot = current.model_dump()
    try:
        cases.delete_note(store.case_id, nid)
    except KeyError:
        raise ToolError(f"no note with id {nid} on case {store.case_id}")
    action = ctx.record("delete_note", f"deleted case note {nid}"
                        + (f" ({_s(args.get('why'), 120)})" if args.get("why") else ""),
                        {"kind": "note_deleted", "caseId": store.case_id, "before": snapshot})
    return {"ok": True, "noteId": nid, "deletedText": _s(snapshot.get("text"), 300), "action": action}


def _annotate_one(store: Any, eid: str, labels_arg: Any, note_arg: Any) -> dict[str, Any]:
    """Apply one annotation. ONE implementation, shared by annotate_case_event and
    annotate_case_events — a per-event write and a batch write of the same thing must not diverge.

    Returns {eventId, before, labels, note, unchanged}. Raises ToolError for anything the caller got
    wrong, so the batch can report it per entry instead of failing the whole timeline.
    """
    with store.lock:
        current = store.case_set.get(eid)
    if current is None:
        raise ToolError(f"{eid} is not in the case set. Add it with add_events_to_case first "
                        f"(annotating an event that is not in the case would be a note about nothing).")
    before = {"labels": list(current.labels), "note": current.note}
    labels = before["labels"]
    if labels_arg is not None:
        if not isinstance(labels_arg, list):
            raise ToolError("labels must be a list of strings")
        labels = [_s(l, 60).strip() for l in labels_arg[:12] if _s(l, 60).strip()]
    note = before["note"] if note_arg is None else _prose(note_arg, 1200)   # a full sentence or two, not a label
    if labels == before["labels"] and note == before["note"]:
        return {"eventId": eid, "before": before, "labels": labels, "note": note, "unchanged": True}
    entry = store.add_to_case(eid, labels, note)     # add_to_case is an upsert — same path the UI uses
    if entry is None:
        raise ToolError(f"{eid} is not an event in this workspace")
    return {"eventId": eid, "before": before, "after": _entry_state(entry),
            "labels": list(entry.labels), "note": _s(entry.note, 400), "unchanged": False}


@tool("annotate_case_event",
      "Label or annotate ONE event already in the case set. To write a whole timeline, call "
      "annotate_case_events once with every entry instead — one call per event spends the step budget "
      "on bookkeeping. Labels replace the entry's existing labels; pass the full list you want it to carry.",
      {"eventId": {"type": "string", "description": "an event already in the case set"},
       "labels": {"type": "array", "items": {"type": "string"},
                  "description": "the complete label list for this entry (replaces what is there)"},
       "note": {"type": "string", "description": "a full, specific sentence: who (IP/account/host/process) did "
                "what to what, at what UTC time, with what outcome, observed in which log file - and why it "
                "matters here. Never a restated label such as 'IP was seen'."}},
      ["eventId"], writes=True)
def _annotate_case_event(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    _budget(ctx)
    _require_case("the case set", ctx)
    store = _store()
    eid = _s(args.get("eventId"), 60).strip()
    r = _annotate_one(store, eid, args.get("labels"), args.get("note"))
    if r["unchanged"]:
        return {"ok": True, "eventId": eid, "unchanged": True, "labels": r["labels"], "note": r["note"]}
    action = ctx.record("annotate_case_event", f"annotated {eid} ({', '.join(r['labels']) or 'no labels'})",
                        {"kind": "case_set_annotated", "eventId": eid, "before": r["before"],
                         "after": r["after"]})
    return {"ok": True, "eventId": eid, "labels": r["labels"], "note": r["note"], "action": action}


@tool("annotate_case_events",
      "Write a WHOLE case timeline in one call: label and annotate many case-set events at once. Each "
      "entry is {eventId, labels, note}, so every step of the sequence gets its own label and its own "
      "note. The note is what the analyst reads down the timeline, so it must be a full, specific "
      "sentence or two: who (the IP, account, host or process) did what to what, at what UTC time, with "
      "what outcome, observed in which log file, and why it matters at this point - e.g. 'The IP "
      "10.0.0.1 authenticated as svc_deploy over SSH at 2026-08-21 10:14:02 UTC after 41 failed attempts, "
      "observed in auth.log'. Never 'IP was seen'. Annotating twenty events one at a time spends twenty steps of the budget and "
      "is never the right way to build a timeline. Every event must already be in the case set (add them "
      "with add_events_to_case first). Entries that fail are reported individually — the rest still "
      "apply — and the whole batch is undone as one action.",
      {"entries": {"type": "array",
                   "description": "one object per event: {eventId, labels (full replacement list), note}",
                   "items": {"type": "object",
                             "properties": {"eventId": {"type": "string"},
                                            "labels": {"type": "array", "items": {"type": "string"}},
                                            "note": {"type": "string",
                                                     "description": "actor, action, target, UTC time, "
                                                     "outcome, log file, why it matters - a full sentence"}},
                             "required": ["eventId"]}}},
      ["entries"], writes=True)
def _annotate_case_events(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    _budget(ctx)
    _require_case("the case set", ctx)
    store = _store()
    entries = args.get("entries")
    if not isinstance(entries, list) or not entries:
        raise ToolError("entries must be a non-empty list of {eventId, labels, note} objects, one per "
                        "event you want to annotate.")
    if len(entries) > MAX_CITED:
        raise ToolError(f"{len(entries)} entries is more than one call applies (maximum {MAX_CITED}). "
                        "Split it into batches.")
    applied: list[dict[str, Any]] = []
    befores: list[dict[str, Any]] = []
    failed: list[dict[str, str]] = []
    unchanged: list[str] = []
    for raw in entries:
        if not isinstance(raw, dict):
            failed.append({"eventId": _s(raw, 60), "error": "each entry must be an object with an eventId"})
            continue
        eid = _s(raw.get("eventId"), 60).strip()
        if not eid:
            failed.append({"eventId": "", "error": "entry has no eventId"})
            continue
        try:
            r = _annotate_one(store, eid, raw.get("labels"), raw.get("note"))
        except ToolError as exc:
            failed.append({"eventId": eid, "error": str(exc)})
            continue
        if r["unchanged"]:
            unchanged.append(eid)
            continue
        befores.append({"eventId": eid, "before": r["before"], "after": r["after"]})
        applied.append({"eventId": eid, "labels": r["labels"], "note": r["note"]})
    out: dict[str, Any] = {"ok": True, "annotated": len(applied), "unchanged": unchanged,
                           "entries": applied}
    if failed:
        out["failed"] = failed
        out["note"] = (f"{len(failed)} entr(ies) were not applied — see `failed`. The rest were. An event "
                       "must be in the case set before it can be annotated.")
    if befores:
        out["action"] = ctx.record(
            "annotate_case_events", f"annotated {len(applied)} case timeline event(s)",
            {"kind": "case_set_annotated_many", "entries": befores})
    return out


@tool("delete_graph_link",
      "Remove a link from the entity graph — one drawn on a wrong assumption, a duplicate, or a pivot "
      "the evidence did not support. Only added links can be removed; extracted edges come from the "
      "events. Undoable.",
      {"linkId": {"type": "string", "description": "id from list_graph_links ('<source>|<relation>|<target>')"},
       "why": {"type": "string", "description": "one sentence — why the link does not hold"}},
      ["linkId"], writes=True)
def _delete_graph_link(args: dict[str, Any], ctx: RunContext) -> dict[str, Any]:
    _budget(ctx)
    _require_case("a graph link", ctx)
    store = _store()
    lid = _s(args.get("linkId"), 400).strip()
    with store.lock:
        target = next((l for l in store.graph_links if str(l.get("id") or "") == lid), None)
        if target is None:
            known = [str(l.get("id") or "") for l in store.graph_links][:10]
            raise ToolError(f"no added link with id {lid}. Added links are: {', '.join(known) or 'none'}. "
                            f"An EXTRACTED edge cannot be deleted — it is what the events say.")
        snapshot = dict(target)
        store.graph_links = [l for l in store.graph_links if l is not target]
    store.save_meta()
    action = ctx.record("delete_graph_link", f"removed graph link {lid}"
                        + (f" ({_s(args.get('why'), 120)})" if args.get("why") else ""),
                        {"kind": "graph_link_deleted", "before": snapshot})
    return {"ok": True, "linkId": lid, "action": action}


# ------------------------------------------------------------------ undo
def _restore_rule(before: dict[str, Any], rule_id: str = "") -> bool:
    """Put a custom rule back the way it was (or re-create it), through the validated path."""
    from fastapi import HTTPException
    from ..routers.rules import create_rule, update_rule
    from ..rules import RULES_STORE
    args = dict(before)
    args.pop("params", None)
    if args.get("conditions"):
        args.pop("pattern", None)
    try:
        body = _rule_input(args, None, str(args.pop("createdBy", "") or "ai"))
        if rule_id and RULES_STORE.get(rule_id) is not None:
            call_route(update_rule, rule_id=rule_id, body=body)
        else:
            call_route(create_rule, body=body)
    except (HTTPException, ToolError):
        return False
    return True


def _put_back(current: dict[str, Any], undo: dict[str, Any]) -> dict[str, Any]:
    """`current` with every field the run changed put back, except the ones changed again since.

    A revert takes back what the assistant did. An edit the analyst made afterwards is theirs, so a
    field that no longer holds what the run wrote is left alone. Records from before `after` was kept
    cannot tell the two apart and are put back whole, as they always were.
    """
    before, after = dict(undo.get("before") or {}), undo.get("after")
    if not isinstance(after, dict):
        return {**current, **{k: v for k, v in before.items() if k in current}}
    return {k: before[k] if k in before and v == after.get(k) else v for k, v in current.items()}


def _rule_untouched(rid: str, undo: dict[str, Any]) -> bool:
    """False when a rule was edited again after the run wrote it: reverting would lose that edit."""
    from ..rules import RULES_STORE
    cur, after = RULES_STORE.get(rid), undo.get("after")
    return cur is None or not isinstance(after, dict) or _rule_snapshot(cur) == after


def undo_action(action: dict[str, Any]) -> bool:
    """Reverse one recorded write. Returns True if anything changed.

    Writes are applied immediately rather than queued behind a confirm dialog (see docs/API_CONTRACT.md
    → "AI investigator"), so this is the safety net that makes that choice defensible: every artefact an
    agent created can be taken back off the case in one call.
    """
    from .. import cases
    store = _store()
    undo = action.get("undo") or {}
    kind = str(undo.get("kind") or "")
    if kind in _CASE_UNDO and undo.get("caseId") and (store.pending or undo["caseId"] != store.case_id):
        return False        # it was written to another case, and reversing it here would edit this one
    if kind == "case":
        # Reverting a create_case: the case goes to the TRASH only while it is still empty — the
        # analyst may have kept working in it — and the case that was active before comes back.
        made, before = str(undo.get("caseId") or ""), str(undo.get("before") or "")
        changed = False
        try:
            if made and made in [c.id for c in cases.list_cases()]:
                own_files = any(o == "case" for o in getattr(store, "source_origin", {}).values())
                was_active = made == store.case_id
                if was_active and not (store.case_set or store.notes or store.manual_iocs or store.graph_links
                                       or store.graph_nodes or store.event_links or store.charts or own_files):
                    cases.delete_case(made)
                    changed = True
                # only from the case this run opened: an analyst who has moved on stays where they are
                if was_active and before and before in [c.id for c in cases.list_cases()] and store.case_id != before:
                    cases.activate(before)
                    changed = True
        except Exception:  # noqa: BLE001 — an undo that cannot complete reports False, never raises
            return changed
        return changed
    if kind == "case_set":
        ids, after = list(undo.get("eventIds") or []), undo.get("after")
        if isinstance(after, dict):       # an entry somebody has worked on since stays
            now = [(x, after.get(i) or {}) for i in ids if (x := _case_entry(store, i, after.get(i))) is not None]
            ids = [x.eventId for x, was in now if (x.labels, x.note) == (was.get("labels"), was.get("note"))]
        changed = store.remove_many_from_case(ids) > 0
        return _restore_entries(store, undo.get("entries")) or changed
    if kind == "case_set_removed":
        from ..models import CaseSetEntry
        rows = undo.get("entries")
        if not isinstance(rows, list):
            return bool(store.add_many_to_case(list(undo.get("eventIds") or []), ["ai"], None))
        with store.lock:
            back = [CaseSetEntry(**r) for r in rows
                    if r.get("eventId") not in store.case_set and _case_entry(store, r.get("eventId"), r) is None]
            for x in back:
                store.case_set[x.eventId] = x
            store.case_set_rev += 1
        store._reanchor_case_set()        # the case may have been reloaded since, which moves its ids
        store.save_meta()
        return bool(back)
    if kind == "ioc":
        iid = str(undo.get("iocId") or "")
        from ..routers.iocs import _ioc_id
        with store.lock:
            before = len(store.manual_iocs)
            store.manual_iocs = [m for m in store.manual_iocs
                                 if _ioc_id(str(m.get("kind") or "other"), str(m.get("value") or "")) != iid]
            removed = before - len(store.manual_iocs)
        store.save_meta()
        return removed > 0
    if kind == "note":
        try:
            if _same_note(undo) is None:
                return False
            cases.delete_note(str(undo.get("caseId") or store.case_id), str(undo.get("noteId") or ""))
            return True
        except KeyError:
            return False
    if kind in ("graph_link", "graph_batch"):
        ids = {str(undo.get("linkId") or "")} | {str(x) for x in (undo.get("linkIds") or [])}
        ids.discard("")
        # The nodes this write CREATED go back too, or reverting a graph leaves its vertices behind as
        # a scatter of unconnected dots the analyst never drew.
        made = {str(x) for x in (undo.get("createdNodes") or [])}
        with store.lock:
            before = len(store.graph_links)
            store.graph_links = [l for l in store.graph_links if str(l.get("id")) not in ids]
            removed = before - len(store.graph_links)
            if made:
                still_used = {str(l.get("source")) for l in store.graph_links} | \
                             {str(l.get("target")) for l in store.graph_links}
                store.graph_nodes = [n for n in store.graph_nodes
                                     if str(n.get("id")) not in made or str(n.get("id")) in still_used]
        store.save_meta()
        return removed > 0
    if kind == "rule_created":
        from ..routers.rules import delete_rule
        from ..rules import RULES_STORE
        rid = str(undo.get("ruleId") or "")
        if RULES_STORE.get(rid) is None or RULES_STORE.is_builtin(rid) or not _rule_untouched(rid, undo):
            return False
        call_route(delete_rule, rule_id=rid)
        return True
    if kind in ("rule_updated", "rule_deleted"):
        rid = str(undo.get("ruleId") or "")
        return _rule_untouched(rid, undo) and _restore_rule(dict(undo.get("before") or {}), rid)
    if kind == "exclusion_added":
        from ..exclusions import EXCLUSIONS
        if not EXCLUSIONS.delete(str(undo.get("exclusionId") or "")):
            return False
        store.reapply_all_rules()
        return True
    if kind == "exclusion_deleted":
        from ..exclusions import EXCLUSIONS, ExclusionError
        from ..models import ExclusionInput
        before = dict(undo.get("before") or {})
        try:
            EXCLUSIONS.create(ExclusionInput(**{k: before[k] for k in ExclusionInput.model_fields if k in before}),
                              created_by=str(before.get("createdBy") or "user"))
        except (ExclusionError, ValueError):
            return False
        store.reapply_all_rules()
        return True
    if kind == "rule_enabled":
        from ..routers.rules import toggle_rule
        from ..rules import RULES_STORE
        rid = str(undo.get("ruleId") or "")
        cur = RULES_STORE.get(rid)
        if cur is None or cur.enabled == bool(undo.get("before")):
            return False
        call_route(toggle_rule, rule_id=rid)
        return True
    if kind == "rule_builtin_params":
        from ..models import RuleInput
        from ..routers.rules import update_rule
        from ..rules import RULES_STORE
        rid = str(undo.get("ruleId") or "")
        before = dict(undo.get("before") or {})
        if not RULES_STORE.is_builtin(rid) or not _rule_untouched(rid, undo):
            return False
        call_route(update_rule, rule_id=rid,
                   body=RuleInput(name=str(before.get("name") or ""), description=str(before.get("description") or ""),
                                  sev=before.get("sev") or "medium", enabled=bool(before.get("enabled", True)),
                                  kind="builtin", tags=list(before.get("tags") or []), createdBy="ai",
                                  params={k: str(v) for k, v in (before.get("params") or {}).items()}))
        return True
    if kind == "ioc_updated":
        from ..routers.iocs import _ioc_id
        iid = str(undo.get("iocId") or "")
        with store.lock:
            target = next((m for m in store.manual_iocs
                           if _ioc_id(str(m.get("kind") or "other"), str(m.get("value") or "")) == iid), None)
            if target is None:
                return False
            target.update(_put_back({k: target.get(k) or "" for k in ("kind", "value", "note")}, undo))
        store.save_meta()
        return True
    if kind == "ioc_deleted":
        from ..routers.iocs import _ioc_id
        before = dict(undo.get("before") or {})
        if not before.get("value"):
            return False
        iid = _ioc_id(str(before.get("kind") or "other"), str(before.get("value") or ""))
        with store.lock:
            if any(_ioc_id(str(m.get("kind") or "other"), str(m.get("value") or "")) == iid
                   for m in store.manual_iocs):
                return False
            store.manual_iocs.append(before)
        store.save_meta()
        return True
    if kind == "note_updated":
        from ..models import NoteRef
        try:
            now = _same_note(undo)
            if now is None:
                return False
            to = _put_back({"text": now.text, "refs": [r.model_dump() for r in now.refs]}, undo)
            cases.update_note(str(undo.get("caseId") or store.case_id), str(undo.get("noteId") or ""),
                              to["text"], [NoteRef(**r) for r in to["refs"]])
            return True
        except (KeyError, TypeError, ValueError):
            return False
    if kind == "note_deleted":
        from ..models import CaseNote
        before = dict(undo.get("before") or {})
        if not before:
            return False
        try:
            cases.restore_note(str(undo.get("caseId") or store.case_id), CaseNote(**before))
            return True
        except (KeyError, TypeError, ValueError):
            return False
    if kind == "case_set_annotated":
        return _restore_entries(store, [undo])
    if kind == "case_set_annotated_many":
        # One batch write is one undo: every entry goes back to the labels and note it carried before.
        return _restore_entries(store, undo.get("entries"))
    if kind == "event_link":
        # The links go, and so do the case-set entries the write added for them — while they are still
        # the bare entries it made (no labels, no note): an entry the analyst has since annotated stays.
        ids = {str(x) for x in (undo.get("linkIds") or [])}
        removed = 0
        for lid in ids:
            if store.delete_event_link(lid) is not None:
                removed += 1
        auto = [str(x) for x in (undo.get("autoAdded") or [])]
        if auto:
            with store.lock:
                bare = [x for x in auto if x in store.case_set and not store.case_set[x].labels and not store.case_set[x].note]
            if bare:
                store.remove_many_from_case(bare)
        return removed > 0
    if kind == "event_link_deleted":
        return store.restore_event_link(dict(undo.get("before") or {}))
    if kind == "graph_link_deleted":
        before = dict(undo.get("before") or {})
        lid = str(before.get("id") or "")
        if not lid:
            return False
        with store.lock:
            if any(str(l.get("id") or "") == lid for l in store.graph_links):
                return False
            store.graph_links.append(before)
        store.save_meta()
        return True
    if kind == "chart":
        cid = str(undo.get("chartId") or "")
        with store.lock:
            before = len(store.charts)
            store.charts = [c for c in store.charts if str(c.get("id") or "") != cid]
            removed = before - len(store.charts)
        store.save_meta()
        return removed > 0
    if kind == "chart_deleted":
        row = dict(undo.get("before") or {})
        cid = str(row.get("id") or "")
        if not cid:
            return False
        with store.lock:
            if any(str(c.get("id") or "") == cid for c in store.charts):
                return False
            store.charts.append(row)
        store.save_meta()
        return True
    if kind == "case_active":
        prev = str(undo.get("before") or "")
        if not prev or prev == store.case_id:
            return False
        try:
            cases.activate(prev)
            return True
        except (KeyError, ValueError):
            return False
    if kind == "case_meta":
        to = _put_back({"name": store.name, "summary": getattr(store, "summary", "")}, undo)
        store.name, store.summary = str(to["name"] or store.name), str(to["summary"] or "")
        store.save_meta()
        return True
    return False


def _restore_entries(store: Any, entries: Any) -> bool:
    """Case-set entries back to the words they carried before the run. One removed since stays removed."""
    changed = False
    for ent in entries or []:
        cur = _case_entry(store, str((ent or {}).get("eventId") or ""), (ent or {}).get("after"))
        if cur is None:
            continue
        now = _entry_words(cur.model_dump())
        to = _put_back(now, ent)
        if to != now and store.add_to_case(cur.eventId, to["labels"], to["note"]) is not None:
            changed = True
    return changed


def _same_note(undo: dict[str, Any]) -> Any:
    """The note a run wrote, or None. Note ids are reused, so the id alone can name somebody else's note."""
    from .. import cases
    store = _store()
    note = next((n for n in cases.list_notes(str(undo.get("caseId") or store.case_id))
                 if n.id == str(undo.get("noteId") or "")), None)
    if note is None or (undo.get("createdAt") and note.createdAt != undo["createdAt"]):
        return None
    if undo.get("kind") == "note" and not note.author.startswith("AI assistant"):
        return None
    return note


def undo_blocked_by(actions: list[dict[str, Any]], run_case: str = "") -> str:
    """The case that has to be active before these writes can be taken back, or "" when none is missing.

    Walked newest first, the way they are reversed: undoing a create_case or an activate_case changes
    which case is active for the ones before it.
    """
    from .. import cases
    store = _store()
    active = start = "" if store.pending else store.case_id
    existing = {c.id for c in cases.list_cases()}
    for a in reversed(actions):
        undo = a.get("undo") or {}
        kind, cid = str(undo.get("kind") or ""), str(undo.get("caseId") or "")
        if a.get("undone") or kind not in _CASE_UNDO | {"case"}:
            continue
        if kind in _CASE_UNDO:
            if cid and cid != active and cid in existing:
                return cid
            if not cid and run_case and run_case != start and run_case in existing:
                return run_case
        if kind in ("case", "case_active") and cid == active and undo.get("before") in existing:
            active = str(undo["before"])
    return ""


# ------------------------------------------------------------------ citations in prose
def unverified_citations(text: str) -> list[str]:
    """Ids the model wrote in its answer that are not real events. Reported, not silently dropped.

    Anything in backticks that looks like an id was meant as one. A bare word is only taken for an id
    when it carries a digit, or "bed" and "fade" in a sentence would be reported as made-up evidence.
    """
    text = text or ""
    seen = [m.group(1) for m in eventids.BACKTICKED.finditer(text)]
    seen += [m.group(1) for m in eventids.BARE.finditer(text) if any(c.isdigit() for c in m.group(1))]
    return verify_event_ids(list(dict.fromkeys(seen)))[:20]
