"""The tool-using investigative agent: one free-form analyst objective, many bounded steps, streamed.

This replaces the fixed pipeline of canned parallel agents for the "do an investigation" case. The
analyst types what they want ("trace everything to do with 45.83.140.22 and build me a case"); the
model then drives the app itself — think, call a tool, read the result, call another — until it has an
answer, and every step is streamed to the panel so the analyst watches the investigation rather than a
spinner.

BOUNDS (all four, because each fails differently):
  • steps      — IRIS_AI_MAX_STEPS, default 40, hard cap 120. A loop that keeps re-searching forever.
                 It used to default to 14, which stopped real investigations rather than loops.
  • wall clock — IRIS_AI_MAX_SECONDS, default 600, hard cap 900. A single slow provider call chain.
  • context    — IRIS_AI_MAX_CONTEXT_TOKENS, default 60 000 (estimated at 4 chars/token). NO LONGER a
                 terminal bound: hitting it COMPACTS the transcript (ai/compaction.py) and the run
                 carries on, bounded by IRIS_AI_MAX_COMPACTIONS (default 6) and by a floor below which
                 compaction refuses instead of looping.
  • writes     — 200 per run, enforced in tools.RunContext.
  • ONE CALL   — IRIS_AI_TOOL_SECONDS, default 90, hard cap 600. The other four are per RUN, and a
                 single unbounded tool call could spend all of them with nothing able to interrupt it.
                 See STOPPING below and `_watch`.
When steps, wall clock or an uncompactable context trips, the run does ONE final turn with the tools
switched off (`tool_choice:'none'`) so the analyst gets the report the work already earned. That final
turn is also where a model that still wants to act writes the call out as prose — see
client.parse_text_tool_calls; raw tool-call markup is stripped and reported, never printed at the
analyst.

STOPPING: `runs.request_stop(run_id)` sets a flag that is checked before every step, inside the token
loop and after every tool call. Those three checkpoints all fire BETWEEN operations, so on their own
they cannot interrupt a tool that is already executing — measured live, a run parked inside
`entity_profile` at step 1 on an 11.4 M-event pool accepted a Stop in 100 ms and was still `running,
steps: 0` twenty seconds later. Two things close that hole, neither of which kills a thread (a
half-built derived structure or a partially swapped source is worse than a slow stop):
  • the flag is handed to the tool layer as `RunContext.stopper`, so a handler that waits on anything
    (`tools._await_derived`) checks it every 250 ms and refuses with a ToolError;
  • `_watch` runs every handler off the loop and watches it: a READ tool that has not cooperated is
    abandoned (left to finish, result discarded) once the analyst stops or once its deadline plus a
    grace period passes. A WRITE gets 3x the budget and is never abandoned for a stop alone — see
    `_watch` for why, and for why it is still finite.
So a stop lands in ~0.25 s for a cooperating handler and within `IRIS_AI_TOOL_SECONDS` + 5 s for one
that never looks up. Closing the SSE stream also ends the run — the generator stops being pulled.

That per-CALL deadline is what makes the four per-RUN bounds above mean anything: all four are checked
BETWEEN operations, so one tool call that never returns defeats every one of them at once. Measured:
a run parked in `entity_profile` sat at `steps: 0` for ~30 minutes, long past its own `maxSeconds: 600`,
with a stop requested 28 minutes earlier, and the wrap-up turn that owes the analyst a report never ran.

CONVERSATIONS: a follow-up question is a NEW run that carries `continue_from` — same thread, fresh
budgets, its own undo list — and starts from a deterministic brief of what the earlier turns
established (ai/continuation.py). Before that, every prompt was a cold start, so "now build me the
timeline" re-ran the whole investigation it had just reported on and spent its budget rediscovering
facts the analyst had already been told.

THREE NUDGES the loop injects, all as ordinary user turns, all bounded, none able to force the
model's hand — the model can decline any of them and carry on:
  • CHECK_IN, only after CHECK_IN_STREAK consecutive tool calls that returned NOTHING NEW (a repeat,
    a refusal, an empty result). It used to fire on the call count alone, every 8 calls, and was
    reported as pushing the model to "stop investigating too early when it probably should
    continue... a lot of log files that might need to be sifted through". Call count cannot tell a
    run working through thirty sources from one asking the same question in a loop; a barren streak
    can. It asks for a different ANGLE first and the report second.
  • BUDGET_NOTICE, once, at BUDGET_NOTICE_AT of the step or wall-clock budget. About the REPORT, not
    about stopping: the failure it prevents is a run spending its last steps on one more search.
  • DOCUMENT_CHECK, once, when a run that did real work is about to finish having written NOTHING to
    the case. A finding that lives only in the chat is lost when the panel closes.
And one that is NOT a nudge, because it is not optional and it is not about scope: LOOP_RECOVERY, the
plan handed to a model that is repeating itself, bounded at MAX_LOOP_RECOVERIES. It exists because
the alternative was ending the run — see the LOOP GUARD note below and ai/loopguard.py.

The generator NEVER raises: every failure becomes a terminal {"type":"error"} event, like graph_review.
"""
from __future__ import annotations

import asyncio
import os
import re
import time
from typing import Any, AsyncIterator, Callable, Optional

import orjson

from ..config import get_settings
from . import autodelegate, capacity, compaction, continuation, eventids, readcache, runs, subagents
from .ledger import FINDING_WEIGHT_FLOOR, Ledger
from .argrepair import repair_arguments
from .client import (AIError, BadToolArguments, ContextTooLong, LLMClient, ProviderUnavailable, ReplyCut, guarded,
                     absorb_text_calls, has_tool_call_syntax, parse_text_tool_calls)
from .history import HISTORY
from .loopguard import (LoopGuard, MAX_RECOVERIES as MAX_LOOP_RECOVERIES, call_key as _cache_key,
                        returned_something as _returned_something)
from .system_prompts import PROMPTS
from .prompts import (CONTINUE_OUTPUT, RESET_NOTE, ARG_TOO_BIG, BUDGET_NOTICE, CHECK_IN, COMPACTED_CONTINUE, CONTINUE_WORK,
                      DOCUMENT_CHECK, LEADS_OPEN, LOOP_RECOVERY, LOOP_STOP, NO_CASE_LINE, run_budget,
                      RECORD_NUDGE, RECORD_NUDGE_COUNT, RECORD_BEFORE_FINISH, UNRECORDED_TAIL, REPORT_NOW,
                      NARRATE_NUDGE, PARALLEL_NUDGE, PARALLEL_NUDGE_SOLO, SUMMARY_CHECK, WRAP_UP, delegation_block,
                      investigator_user_prompt)
from .tools import (REGISTRY, ROW_TOOLS, RunContext, ToolError, _s, fit_result, refit_rows, set_result_room,
                    tool_budget_seconds, tool_schemas, unverified_citations)

DISABLED_MESSAGE = ("AI assistant is disabled — choose a provider and add an API key in Settings → AI "
                    "assistant. The investigator needs a model that supports tool calling.")

MAX_STEPS_CAP = 120
MAX_SECONDS_CAP = 900
MAX_COMPACTIONS_CAP = 20
TOOL_RESULT_CHARS = 6000     # one tool result handed back to the model
MAX_WRITES = 200
# "no limit" as a number, so the loop's comparisons need no special case. Large enough that no run
# reaches it, small enough to stay an ordinary int in JSON and in the UI.
NO_LIMIT = 1_000_000_000
# How often the loop looks up from a running tool call to check the stop flag and the deadline. The
# handler runs on a worker thread; this is the event loop watching it, not polling inside it.
TOOL_POLL = 0.25
# Grace on top of the tool's own budget before the loop stops waiting for a handler that is not
# cooperating. A handler that checks `ctx.check()` refuses first, with a far better message; this is
# the backstop for one that never looks up (a cold-index search over 11 M events, say).
TOOL_GRACE = 5.0
# A write gets this multiple of the budget before the loop gives up on it — see `_watch`. It is a much
# longer rope on purpose, and it is still finite: the run must be able to end.
WRITE_DEADLINE_FACTOR = 3.0
# Below this fraction of the ceiling a compaction counts as having worked. If the brief plus the kept
# tail cannot get under it, compacting again would not help either — see ai/compaction.py.
COMPACT_FLOOR = 0.8
# ---- the check-in, and why it is no longer a metronome.
# It used to fire every 8 tool calls, up to 3 times, on the CALL COUNT alone: "you have made N tool
# calls — can you answer now?". The analyst's report on that: "often this influences the model to stop
# investigating too early when it probably should continue. This gets in the way for a lot of log files
# that might need to be sifted through." Both halves were wrong. A run working through thirty sources
# is not a runaway loop, and 8 calls out of a 40-step budget is barely a start — so the nudge arrived
# while the work was still productive and biased it toward stopping. It also asked a question the model
# cannot answer usefully at that point, which costs a turn every time.
#
# What actually distinguishes a runaway loop from an investigation is not how MANY calls have been made
# but whether they are still returning anything. So the check-in fires on EVIDENCE of spinning: a run
# of consecutive calls that each came back cached (a repeat of one already made), refused, or empty.
# Productive work resets the streak and is never interrupted.
CHECK_IN_MIN_CALLS = 12       # never before this - the opening of a real investigation looks like this too
CHECK_IN_STREAK = 5           # consecutive calls that returned nothing new
CHECK_IN_COOLDOWN = 8         # calls between nudges, so declining one is not re-asked immediately
MAX_CHECK_INS = 2
# The other moment a nudge is worth its turn, and it is about the REPORT, not about stopping early: the
# run is close enough to a hard budget stop that it needs to leave room to write one. Sent at most once.
BUDGET_NOTICE_AT = 0.75       # fraction of the step OR wall-clock budget spent
# Below this many tool calls a run was a question, not an investigation, and asking it to write the
# case up would be noise. At or above it, finishing with an empty case is the failure the analyst
# reported: "didn't interact with the case at all when it should, that include everything in the
# case from the timeline to iocs".
DOCUMENT_MIN_CALLS = 3
# DOCUMENT_CHECK and SUMMARY_CHECK are each asked ONCE — and re-armed when a fold or a reset swallowed
# the message before the model saw it (`re_arm`). Re-arming has to be bounded too, or a run whose
# every fold re-asks for a write-up the model keeps declining is a loop made of nudges: with the
# limits off nothing else would end it. Past these, the request simply stays unanswered.
MAX_DOCUMENT_CHECKS = 3
MAX_SUMMARY_CHECKS = 3
# ---- OPEN LEADS (ai/ledger.py). The system prompt has always said an investigation is finished
# when every lead has been followed to its end or ruled out; nothing could CHECK that, because a
# lead only ever existed inside a tool result the model had to notice and remember. The ledger
# keeps the list, so a run about to finish with leads outstanding is asked once (twice at most).
# It is a prompt, not a requirement: 'that one does not matter, because…' is a legitimate answer
# and the copy says so. Weak leads are never raised at all — a value seen once beside something
# busy is noise, and a nudge listing noise teaches the model to skim the next one.
MAX_LEAD_CHECKS = 2
WRAP_UP_NO_CALLS = (
    "Your tools are CLOSED and nothing you write as a call will run. Write the final report now, in "
    "plain prose: what you established for each part of the objective, with the numbers and the event "
    "ids you actually saw, and what is still open. No tool calls, no markup - the report only.")


def _agent_reports(messages: list[dict[str, Any]]) -> str:
    """The worker agents' own reports from this run's delegations, labelled - the last resort when the
    lead writes no report at all. Their event ids were verified when the delegation returned."""
    parts: list[str] = []
    for m in messages:
        if m.get("role") != "tool" or m.get("name") != "delegate_investigation":
            continue
        try:
            body = orjson.loads(str(m.get("content") or ""))
        except Exception:  # noqa: BLE001 — a clipped result is simply not usable here
            continue
        for r in (body.get("results") or []) if isinstance(body, dict) else []:
            rep = str((r or {}).get("report") or "").strip()
            if rep:
                head = f"**Agent {r.get('agent') or 'agent'}** — {r.get('objective') or ''}"
                parts.append(head + "\n\n" + rep)
    return "\n\n".join(parts)


LEAD_WEIGHT_FLOOR = 0.95   # below this a lead is not worth a turn of the analyst's budget
LEAD_SHOW = 8              # leads named in one nudge; more than this is a list nobody reads
# ---- THE LOOP GUARD (ai/loopguard.py) is what ends a run that has stopped moving, and it is NOT a
# budget: it applies with the limits off. An identical call is refused on its third attempt, an
# identical successful write on its second, paging past 8 pages, and more than 24 calls in one turn;
# 6 consecutive repeats or 24 consecutive calls returning nothing new end the run with reason `loop`,
# which takes the wrap-up turn so the analyst still gets the report and can press Continue.
# ...but ENDING the run is the last resort, not the first answer. Before that the model is handed a
# RECOVERY PLAN (LOOP_RECOVERY + `LoopGuard.recovery()`), as an ordinary user turn, at the point the
# guard has seen RECOVER_AT repeats or PLAN_REPEATS_AT announcements of a change of approach that
# changed nothing. That second trigger is the analyst's report — *"it will announce this over and
# over, 'I'm hitting a loop, let me try a different approach' without saying what it is going to do
# different"* — and it is read off the turn's PROSE (`guard.begin_turn(prose)`), because when each
# repeated turn calls a slightly different tool the call-shape rules cannot see the loop at all. The
# plan names the calls this run has NOT made, forbids the announcement in those words, and offers two
# exits that are not another call (the report; "the evidence is not in this workspace"). Bounded at
# MAX_RECOVERIES, and each one SHORTENS the fuse (`repeat_limit`) — two ignored plans is evidence a
# third would be ignored too, and the report the work earned is worth more than six more turns.
# How many turns a run may lose to the PROVIDER refusing the model's own tool-call arguments before
# the run fails. The client already re-sends such a turn once (client.stream_chat); this is the next
# layer — the model is TOLD its call did not run and asked for a smaller one, which is the only thing
# that actually changes the outcome, since the failure is a call too long to finish in one reply.
# Bounded because a model that cannot write a parsable call will not learn to on the tenth attempt —
# but exhausting it is NOT the end of the run: the tool channel is unusable, so the loop stops calling
# tools and takes the wrap-up turn. Ending a 37-call investigation with `state: error` and no report,
# which is what a bare re-raise did, throws away every finding for a sampling accident. The count is
# CONSECUTIVE: any turn the provider parses resets it, so three unrelated accidents spread across a
# long run are not treated as one escalating failure.
MAX_ARG_FAILURES = 3
MAX_ARG_FAILURES_OFF = 12     # ...with the run limits OFF; see `limits()` on which bounds are POLICY
# How many times the loop may ask for a call the model DESCRIBED and then did not make. An empty turn
# is how the loop recognises "finished", so a turn that trails off into the call it was about to make
# ("Let me write one and update the case:") used to be published as the final report with the work
# undone. Bounded, because a model that narrates twice will narrate a third time; the run then takes
# the wrap-up turn instead of shipping the fragment.
MAX_CONTINUE_NUDGES = 2
MAX_CONTINUE_NUDGES_OFF = 8
# ---- the provider's OWN context window, which Iris cannot see and which is often SMALLER than
# IRIS_AI_MAX_CONTEXT_TOKENS. Reported live as `openai HTTP 400 at .../chat/completions` and a dead
# run: the analyst's llama.cpp gateway (context shift on — which only helps GENERATED tokens) refused
# a prompt larger than n_ctx, Iris's estimate was still under its 60k ceiling, so nothing compacted
# and the run ended with every finding unrecorded. Now the 400 is the compaction trigger: fold, lower
# this run's ceiling to below what just failed, retry the turn. Bounded per turn and per run.
CONTEXT_RETRIES = 4           # attempts to fit ONE turn
CONTEXT_RECOVERIES = 12       # forced folds per run
CONTEXT_SHRINK = 0.75         # the new ceiling, as a fraction of the estimate the provider refused
MIN_CEILING = 3_000           # below this there is no room for a tool result at all
ELIDE_RESULT_CHARS = 600      # a tool result in the kept tail is cut to this when folding was not enough
TOOL_RESULT_CHARS_SMALL = 2500   # new tool results are clipped harder once the window is known to be small
# ROW READS (search_events / get_events / sample_events …) may use more of the window than other tools:
# their whole value is the log lines, and 25 proxy lines cannot fit in 6,000 characters — reported as
# "the rows came back without the raw lines". ~5 % of the context ceiling, never less than the ordinary
# clip and never more than ROW_RESULT_MAX; once the provider has refused a transcript it follows the
# smaller clip like everything else.
ROW_RESULT_MAX = 12_000
ROW_RESULT_SHARE = 0.05


def _row_chars(ceiling_tokens: int, result_chars: int) -> int:
    if result_chars < TOOL_RESULT_CHARS:           # the window is known to be small
        return result_chars
    return int(max(TOOL_RESULT_CHARS, min(ROW_RESULT_MAX, ceiling_tokens * 4 * ROW_RESULT_SHARE)))


def _clip_for(name: str, result_chars: int, row_chars: int) -> int:
    return row_chars if name in ROW_TOOLS else result_chars
# ---- a reply CUT OFF at the provider's output limit (finish_reason 'length') with no tool call in it.
# The loop reads "no tool call" as "finished", so a report truncated mid-sentence was published as the
# final answer — on a local model with a small n_predict, most long reports. The model is asked to go
# on from where it stopped and the pieces are joined; bounded, because a model that cannot finish in
# four replies is not going to.
MAX_OUTPUT_CONTINUES = 3
MAX_OUTPUT_CONTINUES_OFF = 12   # a long report on a small n_predict legitimately needs many pieces
# ---- an IN-RUN RESTART when folding cannot fit. The brief plus the kept tail plus the fixed cost of
# the system prompt and the tool schemas can exceed a small window outright, and the run used to END
# there — "budget" between steps, an AIError telling the analyst to raise n_ctx on a provider refusal.
# The analyst's own remedy was to type "continue": a NEW run seeded from the record of the old one
# (ai/continuation.py). `_reset_transcript` does exactly that inside the same run — the transcript is
# rebuilt from the run's own persisted record, which ai/history.py has been writing as it went.
MAX_RESETS = 3
# ...and with the limits off there is no cap at all, which is safe by CONSTRUCTION rather than by
# luck: a restart is taken only when it strictly shrinks the transcript (`est(reset) >= est()` is
# refused below), so an unbounded count cannot spin — when a restart stops buying room the run ends
# on the context wall with its own note, exactly as it does today.

# When the TOOL SCHEMAS are this share of the whole window, they are the problem and the
# transcript is not: a fold cannot touch them, because they are not in the messages. Past it
# the descriptions are traded for room. A third is the point at which the fixed cost plus a
# system prompt leaves less than half the window for the investigation itself.
TOOLS_SHARE_COMPACT = 0.33
# ---- transient provider failures (5xx, 429, a dropped connection, a timeout): retried with a backoff
# before the run is failed. Nothing of the turn has reached the transcript when they happen.
PROVIDER_RETRIES = 3
PROVIDER_BACKOFF = (2.0, 5.0, 10.0)
# A 429 that is a RATE limit clears on the provider's clock, not ours: Open-Source-Model-Manager
# counts requests per key per MINUTE (60 by default), so three retries inside seventeen seconds could
# all land in the same window. Wait longer for those, and never less than a Retry-After the provider sent.
RATE_LIMIT_BACKOFF = (15.0, 30.0, 60.0)
MAX_PROVIDER_WAIT = 120.0


def provider_delay(exc: "ProviderUnavailable", attempt: int) -> float:
    """How long to wait before re-sending after a transient provider failure (`attempt` from 1)."""
    ladder = RATE_LIMIT_BACKOFF if getattr(exc, "status", 0) == 429 else PROVIDER_BACKOFF
    base = ladder[min(attempt - 1, len(ladder) - 1)]
    return min(MAX_PROVIDER_WAIT, max(base, float(getattr(exc, "retry_after", 0.0) or 0.0)))
# ---- record AS YOU GO. The analyst's report: findings need to be documented "as it is finding, then
# build a full summary at the end". The compaction and provider-failure paths above are why it is not
# tidiness: the transcript is finite and a run can end mid-way, so a finding that lives only in the
# chat is one crash from gone.
#
# THE TRIGGER IS EVIDENCE, NOT A COUNT (2026-09-27). The analyst: "the model will often not post the
# second it has something and will wait a long time before posting." On their own run the objective's
# domain came back with 28 events at step 1 and the first note landed at step 5, eight minutes later —
# and only after the nudge, which then counted CALLS ("8 tool calls returned evidence") and named
# nothing, so the model answered it with more reading. The ledger now keeps the FINDINGS: reads that
# came back with hits about a nameable thing and that no write since has named (ai/ledger.py). Once
# RECORD_AFTER_FINDINGS strong ones are open that have not been raised before, the loop names them —
# value, hits, sample ids — so they can be written in one reply. The call count stays as the FALLBACK
# for results the ledger cannot name. Bounded by MAX_RECORD_NUDGES (more with the run limits off: no
# budget is coming to end a run that writes nothing), and never inside RECORD_COOLDOWN_STEPS of the
# last one, because a message that arrives every turn is a nag the model learns to skim.
RECORD_MIN_CALLS = 2
RECORD_EVERY = 6
RECORD_AFTER_FINDINGS = 2
RECORD_COOLDOWN_STEPS = 3
RECORD_SHOW = 6
MAX_RECORD_NUDGES = 3
MAX_RECORD_NUDGES_UNLIMITED = 8

# KEEPING TWO THINGS IN FLIGHT. `_lanes` parallelises whatever one turn asks for and
# `delegate_investigation` runs several agents, but nothing makes the model USE either — and a model
# that emits one read per turn gets the old serial behaviour with all the machinery idle. These bound
# the reminder: four consecutive single-read turns earn one, twice in a run at most. High and soft on
# purpose — a chain of DEPENDENT reads is correct work, and a nudge that pushed it into a fan-out it
# cannot form would be the check-in's old mistake in a new place.
PARALLEL_STREAK = 4
MAX_PARALLEL_NUDGES = 2
# A tool turn with no narration line is a card nobody can follow (see NARRATE in the system prompt).
NARRATE_STREAK = 2
MAX_NARRATE_NUDGES = 3
# What counts as "the summary is written", so the end-of-run SUMMARY_CHECK is skipped: a note of
# kind='summary', or update_case setting the case summary. A FINDING note does not count — those are
# written as findings are found, and the summary is the one that ties them together.
SUMMARY_TOOLS = ("add_note", "update_case")
# A final answer shorter than this is a reply, not a report: it is never filed as the summary note.
AUTO_SUMMARY_MIN_CHARS = 400


def _join_report(report: str, text: str) -> str:
    """The run's answer after a closing check. The checks are sent once the report is written and
    accept a one-line reply, so a short reply is added to the report and only a full one replaces it."""
    a, b = report.strip(), text.strip()
    if not a or a in b or (len(b) >= AUTO_SUMMARY_MIN_CHARS and len(b) * 2 >= len(a)):
        return text
    return f"{a}\n\n{b}" if b and b not in a else report


def _env_int(name: str, default: int, cap: int) -> int:
    try:
        v = int(os.environ.get(name, "") or default)
    except ValueError:
        v = default
    return max(1, min(cap, v))


def _of(limit: int) -> str:
    """" of N" for a real ceiling, and nothing at all for one the analyst has switched off.

    A note that reads "restart 4 of 1000000000" tells the analyst there is a limit where there is
    none, which is the whole complaint this answers from the other end.
    """
    return "" if limit >= NO_LIMIT else f" of {limit}"


def limits(max_steps: Optional[int] = None, max_seconds: Optional[int] = None) -> dict[str, int]:
    """The bounds in force for a run.

    `maxSteps` defaults to 40, not the old 14. The step count was standing in for the context ceiling —
    a long investigation ran out of steps while it was still working, and the analyst got "budget
    reached (max_steps)" instead of an answer. Context is now handled by compaction (ai/compaction.py),
    so steps only have to stop a genuine LOOP, and 40 is where a loop is obvious while real work is not
    yet finished. The wall clock is the bound that actually protects the analyst's time.

    All three of those are now SETTINGS (`settings.ai`), not env-only constants: changing them used to
    take a restart and a shell, so a case that genuinely needed forty more steps just hit the wall.
    `settings.ai.enforceLimits = False` removes them entirely — `enforced: False` in the result, and
    the ceilings come back as a sentinel no counter reaches. Env vars still SEED the defaults for a
    headless install; a value saved in the UI wins.

    OFF HAS TO MEAN OFF, and it did not. Reported: *"I found an issue with 'Limit how far a run can go'
    — I found that the assistant still stopped even with that toggle set to off. So make sure that when
    it's off, the assistant has no limits and will continue until it has finished the work in its
    entirety."* The switch reached the three headline ceilings (steps, seconds, writes) and the
    compaction count, and FOUR more ceilings sat behind it, each a module constant that no setting
    could see and each of which ends a run in a way the analyst reads as a limit:

      * `maxResets` — in-run restarts when folding cannot free room. At 3 a long run stopped with
        `reason: budget`, i.e. "budget reached" with the budget switched off. Now uncapped when the
        limits are off, which is safe by construction (see MAX_RESETS above).
      * `maxArgFailures` — CONSECUTIVE turns the provider refused for unparsable tool arguments.
      * `maxContinueNudges` — times the loop asks for a call the model described and did not make.
      * `maxOutputContinues` — pieces a reply cut off at the output limit may be continued in.

    The last three stay FINITE with the limits off (the `_OFF` twins) and that is deliberate, not a
    half-measure: each one counts turns in which the model produced NOTHING — no parsable call, no
    call at all, no more report — so an unbounded count is not "working to the end", it is a spin with
    no evidence coming in and nothing else able to stop it. They are raised to where a model that can
    make progress has plainly stopped making it.

    THREE things the switch still does not touch, because none of them is policy, and the Settings
    copy says so: `maxToolSeconds` (one call may never eat the whole run — `_watch`), the context
    ceiling itself (the provider's window is a fact, and compaction is how a run survives it), and the
    LOOP GUARD (ai/loopguard.py — a model repeating one call is not working, and it now gets a
    recovery plan naming other calls before the run is ended at all).
    """
    ai = None
    try:
        ai = get_settings().ai
    except Exception:  # noqa: BLE001 — a settings read must never stop a run from starting
        ai = None
    steps = _env_int("IRIS_AI_MAX_STEPS", 40, MAX_STEPS_CAP)
    secs = _env_int("IRIS_AI_MAX_SECONDS", 600, MAX_SECONDS_CAP)
    writes = MAX_WRITES
    resets, arg_fails = MAX_RESETS, MAX_ARG_FAILURES
    nudges, out_continues = MAX_CONTINUE_NUDGES, MAX_OUTPUT_CONTINUES
    enforced = True
    if ai is not None:
        enforced = bool(getattr(ai, "enforceLimits", True))
        steps = max(1, int(getattr(ai, "maxSteps", steps) or steps))
        secs = max(5, int(getattr(ai, "maxSeconds", secs) or secs))
        writes = max(1, int(getattr(ai, "maxWrites", writes) or writes))
    ctx = _env_int("IRIS_AI_MAX_CONTEXT_TOKENS", 60_000, 500_000)
    compactions = _env_int("IRIS_AI_MAX_COMPACTIONS", 6, MAX_COMPACTIONS_CAP)
    if max_steps:
        steps = max(1, int(max_steps))
    if max_seconds:
        secs = max(5, int(max_seconds))
    if not enforced:
        # A sentinel rather than a branch at every checkpoint: `step >= NO_LIMIT` is simply never true,
        # so no comparison in the loop has to learn about this and none can be forgotten.
        # The COMPACTION COUNT goes with them. The context CEILING is a fact about the provider and
        # stays; how many times a run may fold to stay under it is policy, and with the switch off it
        # was the one ceiling left — a long run hit its seventh fold and stopped on "budget" with the
        # limits supposedly off. A fold that makes no progress is still refused (the floor below).
        steps = secs = writes = compactions = resets = NO_LIMIT
        # ...and the three that count EMPTY turns are raised rather than removed — see the docstring.
        arg_fails, nudges, out_continues = (MAX_ARG_FAILURES_OFF, MAX_CONTINUE_NUDGES_OFF,
                                            MAX_OUTPUT_CONTINUES_OFF)
    return {"maxSteps": steps, "maxSeconds": secs, "maxContextTokens": ctx, "maxWrites": writes,
            "maxCompactions": compactions, "enforced": int(enforced), "maxResets": resets,
            "maxArgFailures": arg_fails, "maxContinueNudges": nudges,
            "maxOutputContinues": out_continues,
            # a FIFTH bound, per CALL rather than per run: without it one tool could eat the whole
            # wall clock with nothing able to interrupt it. See `_watch`.
            "maxToolSeconds": tool_budget_seconds()}


# NO OUTPUT CAP. Iris sends no `max_tokens` on any request — the analyst's instruction, and the right
# one: a cap Iris picks is a cap Iris cannot pick correctly. The hard-coded 1400 here is what cut
# `build_case_graph` off at char 3313 and `add_note` at char 2308 mid-argument, and the provider then
# refused the whole call as invalid JSON ("could not parse the arguments you sent"). The backend model
# knows its own context window and enforces its own ceiling; a second, blind, smaller limit in front of
# it can only truncate replies that were going to finish. See `client._chat_body`. What stays is
# `ai/argrepair.py`, which salvages a reply the PROVIDER truncated, and the CONTEXT bound
# (IRIS_AI_MAX_CONTEXT_TOKENS) — that one is not a limit on the model, it is when Iris folds its own
# transcript into a brief so a long run keeps working.


def _bad_args_message(exc: Exception, finish: str) -> str:
    """The refusal a model gets when even the repair pass could not salvage its arguments.

    It names TRUNCATION when that is what happened, because "send valid JSON" is unactionable advice
    for a reply that was cut off — the model would send the same oversized call again.
    """
    low = str(exc).lower()
    cut = finish == "length" or "unexpected end" in low or "eof" in low or "unterminated" in low
    if cut:
        return ("your arguments were CUT OFF before they finished (" + str(exc) + "). The reply hit "
                "its token limit — this call was too big to write in one turn. Send the SAME call "
                "with fewer items (split a large `links` / `eventIds` / note into several calls) and "
                "keep prose short.")
    return f"could not parse the arguments you sent ({exc}). Send valid JSON."


def _est_tokens(messages: list[dict[str, Any]]) -> int:
    """Cheap, deliberately pessimistic estimate — 4 characters per token over the serialized transcript."""
    try:
        return len(orjson.dumps(messages)) // 4
    except TypeError:
        return sum(len(str(m)) for m in messages) // 4


def _clip(text: str, limit: int = TOOL_RESULT_CHARS) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n… [truncated, {len(text) - limit} more characters — narrow the query]"


def _fit_context(messages: list[dict[str, Any]], actions: list[dict[str, Any]],
                 ceiling: int, overhead: int = 0,
                 brief_chars: int = compaction.MAX_BRIEF_CHARS,
                 ledger: Optional[Ledger] = None) -> tuple[list[dict[str, Any]], int, int, bool]:
    """Make the transcript fit under `ceiling` after the PROVIDER refused it: (messages, folded, elided, fits).

    Folds first (progressively shorter tails, forced), then — if the kept tail is itself too big, which
    on a run with large tool results it can be — elides the biggest tool results in what is left down
    to a stub that tells the model to re-run the call narrower if it still needs it. The system message
    and the objective are never touched; if those two alone do not fit, nothing here can help and the
    caller says so.
    """
    # `overhead` is what every request carries that is NOT in `messages`: the tool schemas (~11k
    # tokens for the full registry) and the estimate's measured bias. The FLOOR is measured on the
    # room above the fixed cost (overhead + system message + objective), not on the ceiling: on a
    # small window 80 % of the ceiling can sit BELOW the fixed cost, and then no fold can ever pass
    # it — every fold was refused and the run went straight to restarts.
    target = _floor_target(messages, ceiling, overhead) - overhead
    before = _est_tokens(messages)
    folded = 0
    for tail, chars in _fit_ladder(brief_chars):
        if _est_tokens(messages) < target:
            break
        attempt = compaction.compact(messages, actions, keep_tail=tail, force=True,
                                     max_chars=chars, ledger=ledger)
        if attempt is None:
            continue
        messages, d = attempt
        folded += d
    elided = 0
    if _est_tokens(messages) >= target:
        for m in messages[2:]:
            if m.get("role") != "tool":
                continue
            body = str(m.get("content") or "")
            if len(body) <= ELIDE_RESULT_CHARS:
                continue
            m["content"] = (body[:ELIDE_RESULT_CHARS] + "\n… [result elided to fit the model's context "
                            "window — call again with a narrower query if you still need it]")
            elided += 1
            if _est_tokens(messages) < target:
                break
    after = _est_tokens(messages)
    # A fold that did not make the transcript SMALLER (a brief can outweigh a handful of tiny results)
    # is reported as no progress, so the caller stops retrying instead of re-sending the same size.
    if after >= before:
        folded, elided = 0, 0
    return messages, folded, elided, after + overhead < ceiling


def _fit_ladder(brief_chars: int) -> tuple[tuple[int, int], ...]:
    """The same ladder as `_brief_ladder`, from an explicit brief size rather than from a ceiling.

    `_fit_context` is handed the size its caller already computed, so it cannot call `_brief_chars`
    again without ignoring that argument.
    """
    return ((compaction.TAIL_MESSAGES, brief_chars), (4, brief_chars), (2, brief_chars),
            (2, max(2_000, brief_chars // 2)), (2, 1_500))


def _floor_target(messages: list[dict[str, Any]], ceiling: int, overhead: int) -> int:
    """What a fold has to get the estimate (messages + overhead) under to count as progress."""
    fixed = overhead + _est_tokens(messages[:2])
    return int(fixed + max(0, ceiling - fixed) * COMPACT_FLOOR)


def _brief_ladder(ceiling: int) -> tuple[tuple[int, int], ...]:
    """(keep_tail, brief chars) to try, in order, when folding.

    Two dimensions, not one. The TAIL is what the model is mid-thought about and the BRIEF is what
    it has established; which of the two a given run can afford to give up depends on the shape of
    the run, so the ladder walks both. Shortening the tail first is deliberate — a tail of six large
    tool results is usually the bigger half, and the brief is the half that was written to survive.

    The last rung is deliberately tiny. A 1,500-character brief is a poor record, and it is still a
    far better outcome than the alternative at that point, which is an in-run RESTART: a restart
    throws the kept tail away as well and costs a full rebuild from the persisted record.
    """
    full = _brief_chars(ceiling)
    return ((compaction.TAIL_MESSAGES, full), (4, full), (2, full),
            (2, max(2_000, full // 2)), (2, 1_500))


def _brief_chars(ceiling: int) -> int:
    """How big a running brief this run can afford: ~15 % of the ceiling, 6k-24k characters."""
    return max(compaction.MAX_BRIEF_CHARS, min(24_000, int(ceiling * 4 * 0.15)))


# Restarts from the run's own record after the loop guard trips, before the report is asked for.
MAX_LOOP_RESTARTS = 2


def _earlier_answer(ctx: Any, name: str, args: dict[str, Any], writes: bool) -> str:
    """The gist of the answer an identical READ already got, for a refusal to carry.

    "Its answer is in this transcript above" stopped being true the moment a fold ran: on the run
    this was written for, the two searches made just before compaction 3 were folded away, and the
    model re-sent them six times against a refusal pointing at text it could no longer see. The
    refusal now repeats what the call returned, so it is never a dead end.
    """
    if writes:
        return ""
    try:
        cached = ctx.cache.get(_cache_key(name, args))
    except Exception:                    # noqa: BLE001 - an unhashable argument is just no gist
        cached = None
    if cached is None:
        return ""
    try:
        body = orjson.dumps(cached).decode() if not isinstance(cached, str) else cached
    except (TypeError, ValueError):
        return ""
    return ("\nWHAT THAT CALL RETURNED (repeated because the earlier part of this conversation may "
            "have been summarised since): " + compaction._result_gist(body)[:600])


def _loop_restart_note(ctx: Any, looped: list[tuple[str, dict[str, Any]]]) -> str:
    """The user turn after a loop restart: the calls that looped, what they returned, and go on."""
    lines = []
    for name, args in looped[-6:]:
        gist = _earlier_answer(ctx, name, args, False).split(": ", 1)[-1] if name else ""
        shown = ", ".join(f"{k}={str(v)[:80]}" for k, v in args.items())
        lines.append(f"- {name}({shown})" + (f" -> {gist}" if gist else ""))
    done = "\n".join(lines) if lines else "- (the calls repeated in the last turns)"
    return ("THE RUN WAS RESTARTED because the last turns kept repeating calls that had already been "
            "made. Those calls are DONE and will be refused if sent again; this is what they returned:\n"
            + done +
            "\n\nDo NOT make them again. Continue the investigation from the record above: take the "
            "next item that is still open (an open lead, a finding not yet recorded, a question your "
            "own notes say is unanswered) and make a DIFFERENT call for it. When nothing is left "
            "open, write the final report.")


def _reset_transcript(messages: list[dict[str, Any]], run_id: str,
                      ledger: Optional[Ledger] = None) -> Optional[list[dict[str, Any]]]:
    """The transcript REBUILT from this run's own persisted record — an in-run "continue".

    ai/history.py records every call, result summary, write and line of prose as the run goes, and
    ai/continuation.py already turns such a record into the brief a follow-up turn starts from. The
    same brief, built from the CURRENT run's record, replaces everything after the objective: the
    system message and the objective (messages[0] and [1] — the latter already carrying the earlier
    turns' brief on a follow-up) are kept verbatim.

    Returns None when there is no record to build from (a run that has not persisted anything yet
    has nothing to lose to a fold either).
    """
    rec = runs.get(run_id)
    if not rec:
        return None
    brief = continuation.build([rec], ledger=ledger)
    if not brief:
        return None
    return [messages[0], messages[1], {"role": "user", "content": RESET_NOTE + "\n\n" + brief}]


def _tell_compacted(messages: list[dict[str, Any]]) -> bool:
    """Tell the MODEL, in the transcript, that the middle of the conversation was folded.

    Only the panel was told. The model was handed a re-shaped conversation and had to work out from the
    brief alone what had happened to it — and on the run this was written for, the very next turn was
    "No summary note exists yet. Let me write one and update the case:" with no call attached, which the
    loop read as completion.

    Idempotent: a single turn can fold several times (`_fit_context` tries progressively shorter tails),
    and repeating the note once per fold would itself be transcript to carry.
    """
    for m in reversed(messages):
        if m.get("role") != "user":
            continue
        if str(m.get("content") or "").startswith(COMPACTED_CONTINUE[:40]):
            return False
        break
    messages.append({"role": "user", "content": COMPACTED_CONTINUE})
    return True


# An action the model announced in the first person. Deliberately a small, closed list of openings: the
# cost of a MISS is the original bug (a dangling sentence published as the report), and the cost of a
# false positive is one wasted turn, but a detector that fires on ordinary report prose would waste one
# on every run.
_PROMISE_RE = re.compile(
    r"\b(let me\b|let's\b|i'?ll\b|i will\b|i'?m going to\b|i am going to\b|"
    r"going to (?:add|write|record|create|update|call|check|search|query|build|annotate)\b|"
    r"now i(?:'?ll| will)?\b|next,? i\b)",
    re.I)


def _promises_action(text: str) -> bool:
    """Did this turn narrate the call it was about to make, instead of making it?

    Both conditions have to hold, because the phrase alone appears in perfectly good reports ("I will
    note that the account was disabled"):
      • an action phrase in the LAST 400 characters — where a trailing announcement lives;
      • and either the text ends on a colon (a real report does not trail off into one) or it is under
        300 characters (too short to be the report a run owes the analyst).
    """
    body = (text or "").strip()
    if not body:
        return False
    tail = body[-400:]
    if not _PROMISE_RE.search(tail):
        return False
    return body.endswith(":") or len(body) < 300


def _has_summary(actions: list[dict[str, Any]]) -> bool:
    for a in actions:
        if a.get("undone") or str(a.get("tool") or "") not in SUMMARY_TOOLS:
            continue
        s = str(a.get("summary") or "").lower()
        if a.get("tool") == "update_case" and "summary" in s:
            return True
        if a.get("tool") == "add_note" and ("summary note" in s or not s.startswith("wrote a finding note")):
            # a pre-`kind` action ("wrote a case note") is taken as a summary — never nag a run twice
            return True
    return False


#: Characters of per-source field names the orientation block may carry, all sources together.
FIELDS_BLOCK_CHARS = 1_600


def build_context(store: Any, fresh: bool = False) -> str:
    """A short orientation block. Deliberately small: the agent's job is to go and look, and a huge
    prompt preamble both costs budget and invites the model to answer from the preamble instead.

    `fresh` = this run starts a NEW conversation. The active case is then whatever was open when the
    analyst typed — a previous investigation, as often as not — and saying "Active case X" without
    that caveat read as "write here": a new chat asked to create a case renamed and re-summarised an
    unrelated one. The follow-up brief (continuation.py) already says which case earlier turns used.
    """
    lines: list[str] = []
    shown_fields = False
    try:
        c = store.case()
        if c.pending:
            lines.append("No case exists yet (the workspace is case-less; analysis still works). If this "
                         "objective is an investigation, create_case FIRST and record findings into it.")
        else:
            lines.append(f"Active case {c.id} '{c.name}' — {len(c.caseSet)} events curated into the case set, "
                         f"{len(c.notes)} note(s).")
            if getattr(store, "summary", ""):
                lines.append(f"Case summary: {store.summary[:500]}")
            if fresh:
                lines.append("THIS IS A NEW CONVERSATION: that case was simply open when the analyst typed, "
                             "and nothing here has been said about it. Write into it only if this objective "
                             "is about it; if the analyst asked for a new case or this is a different "
                             "investigation, create_case (named for this one) before the first write, and "
                             "never rename or re-summarise the open case to fit this objective.")
        lines.append(f"Pool: {c.poolEventCount:,} events across {len(c.sources) + len(c.librarySources)} source(s)."
                     + (" A background load is still in progress — results may be incomplete." if c.poolLoading else ""))
        # The FIELD NAMES of each source, with an example value, so the first query can be a correct
        # field:value term instead of a discovery call or a guess that returns 0. A stride sample —
        # never a pool walk — and budgeted so a workspace of many sources does not bloat every request.
        try:
            from .tools import field_catalog, source_fields_text
            catalog = field_catalog()
        except Exception:  # noqa: BLE001 — orientation must never sink the run
            catalog = None
        every = list(c.sources) + list(c.librarySources)
        listed = every[:20]
        # A few sources can show every field (a 26-column proxy export is ~700 characters); many share
        # the budget. source_profile / list_event_fields have the rest.
        per_src = 30 if len(listed) <= 4 else (14 if len(listed) <= 8 else (9 if len(listed) <= 12 else 6))
        # ONE budget for the whole block, not per source. This message is kept verbatim through every
        # compaction, so every character here is fixed cost on every request - measured, the
        # uncapped block (~3k chars on a 7-source pool, more once the search index is warm) turned
        # a small-window run's folds into restarts. Shrink the per-source count until it fits.
        fields_txt: dict[str, str] = {}
        if catalog is not None:
            todo = [s for s in listed if str(getattr(s, "enrich", "") or "") in ("", "enriched")]
            while True:
                fields_txt = {s.id: source_fields_text(s.id, per_src, catalog=catalog) for s in todo}
                if per_src <= 3 or sum(len(t) for t in fields_txt.values()) <= FIELDS_BLOCK_CHARS:
                    break
                per_src = max(3, per_src * 2 // 3)
        for s in listed:
            rng = f" {s.range[0][:19]}→{s.range[1][:19]}" if s.range else ""
            # WHETHER A SOURCE IS INTERPRETED IS PART OF ITS IDENTITY here. A raw source has no parsed
            # fields and no extracted entities, so `field:value` and `entity:"…"` cannot match it — the
            # agent was answering scope questions over the interpreted subset and calling it the pool.
            state = str(getattr(s, "enrich", "") or "")
            tag = "" if state == "enriched" else f", RAW — not interpreted ({state or 'raw'})"
            lines.append(f"- source {s.id} {s.file} ({s.parser}, {s.events:,} events{rng}{tag})")
            if catalog is not None and (not state or state == "enriched"):
                txt = fields_txt.get(s.id, "")
                if txt:
                    lines.append(f"    fields: {txt}")
                    shown_fields = True
        if len(every) > len(listed):
            lines.append(f"- and {len(every) - len(listed)} more source(s) not listed here: list_sources has them all.")
        raw_n = sum(1 for s in every if str(getattr(s, "enrich", "") or "enriched") != "enriched")
        if raw_n:
            lines.append(
                f"SCOPE WARNING: {raw_n} of the {len(every)} sources are RAW. Their lines ARE searchable and ARE in "
                "the pool, but only by FREE TEXT — they carry no parsed fields and no extracted entities, "
                "so entity:\"…\" and field:value silently skip them. For any question about totals, "
                "coverage or 'which logs mention X', search the bare value as free text (or read "
                "entity_profile's `coverage` block, which counts both) and say which sources are raw.")
    except Exception as exc:  # noqa: BLE001 — orientation must never sink the run
        lines.append(f"(workspace summary unavailable: {exc})")
    # The per-source `fields:` lines above replace the old "most common parsed fields" line: that was a
    # facet over the NEWEST 20,000 events, which on a mixed pool is whichever log happens to end last —
    # measured on a 300k-event workspace it offered `file, level, sev, source` and not one real field.
    if shown_fields:
        lines.append("Field names are per source (sampled, commonest first; `name=example`). Query them as "
                     "field:value with the exact spelling shown; the value match is case-insensitive.")
    return "\n".join(lines)


# `_cache_key` is loopguard.call_key: the dedupe cache and the identical-call refusal MUST key on the
# same canonical form, or a call the cache misses could still be refused as a repeat (or the reverse).


# How many tool calls of one turn may be in flight at once. The analyst sets it (settings.ai.agents,
# the "Parallel tool calls" slider); the cap is a real bound, not a guess: every concurrent call holds
# a worker thread and an O(pool) handler's worth of memory, and the point of the feature is the four
# independent reads a model actually asks for, not a fan-out.
MAX_PARALLEL_CAP = 4
DEFAULT_PARALLEL = 3

# How often the dispatch loop drains `ai/subagents` progress while it waits for a lane, and how often
# it may roll the workers' individual calls into one line. The poll never delays a result — the wait
# is still FIRST_COMPLETED, the timeout only gives it somewhere to come up for air.
AGENT_POLL = 0.5
AGENT_TICK = 3.0


def parallel_limit(settings_ai: Any = None) -> int:
    """The analyst's fan-out, clamped. 1 restores the old strictly-serial behaviour exactly."""
    raw = getattr(settings_ai, "agents", DEFAULT_PARALLEL) if settings_ai is not None else DEFAULT_PARALLEL
    try:
        n = int(raw or DEFAULT_PARALLEL)
    except (TypeError, ValueError):
        n = DEFAULT_PARALLEL
    return max(1, min(MAX_PARALLEL_CAP, n))


def agents_enabled(settings_ai: Any = None) -> bool:
    """May this run use worker agents at all? Both switches must say yes.

    `autoDelegate` off means ONE agent - not "only when the model asks": a model that is offered
    `delegate_investigation` and told to use it will, so off has to take the tool away. The slider at
    1 means one as well; `subagents.max_agents` floors a delegation at two, so leaving the tool on
    there silently ran twice what the analyst had set.
    """
    if settings_ai is None:
        return True
    return bool(getattr(settings_ai, "autoDelegate", True)) and parallel_limit(settings_ai) >= 2


def _without_delegation(schemas: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [s for s in schemas if (s.get("function") or {}).get("name") != "delegate_investigation"]


def _lanes(calls: list[dict[str, Any]], max_parallel: int) -> list[list[dict[str, Any]]]:
    """Split one turn's tool calls into lanes that may run together, preserving emitted order.

    Consecutive READS share a lane (up to `max_parallel`) because they are independent questions about
    a pool that is not changing. A WRITE is always a lane of its own: two writes race on case.json and
    on the run's write budget, the undo list must record them in the order they were asked for, and a
    write clears the read cache — so a read beside it could answer about a case that has just changed.
    A read is never moved past a write, so `[read, write, read]` is three lanes, not two.
    """
    lanes: list[list[dict[str, Any]]] = []
    seen: set[str] = set()          # dedupe keys already in the OPEN lane
    open_read = False
    width = max(1, int(max_parallel))
    for call in calls:
        fn = call.get("function") or {}
        name = str(fn.get("name") or "")
        t = REGISTRY.get(name)
        # A write is a barrier for CORRECTNESS; a `solo` read is a barrier for RESOURCE
        # (`delegate_investigation` is a fan-out of its own — two of them in one turn would be eight
        # worker agents against a ceiling of four). Both run alone, in the position they were emitted.
        if bool(getattr(t, "writes", False)) or bool(getattr(t, "solo", False)):
            lanes.append([call])
            open_read, seen = False, set()
            continue
        # TWO IDENTICAL READS ARE NOT TWO QUESTIONS — the second IS the first, and the run's own
        # dedupe cache is what makes it free. That cache is only consulted when the call is
        # dispatched, so siblings in one lane would both miss it and both do the work; splitting the
        # lane on the key restores it exactly. The key is the cache's own (loopguard.call_key), so
        # the two cannot disagree about what "identical" means.
        try:
            key = _cache_key(name, orjson.loads(fn.get("arguments") or "{}"))
        except Exception:  # noqa: BLE001 — unparsable arguments are refused later, not grouped here
            key = name + "|" + str(fn.get("arguments") or "")
        if open_read and key not in seen and len(lanes[-1]) < width:
            lanes[-1].append(call)
            seen.add(key)
        else:
            lanes.append([call])
            open_read, seen = True, {key}
    return lanes


def _finish_call(run_id: str, entry: dict[str, Any], result_chars: int) -> list[dict[str, Any]]:
    """Record one finished call and return the events to stream for it.

    Separated from the dispatch loop because a lane's results arrive in completion order while the
    transcript the provider sees must stay in emitted order: this writes the entry's `body` for that
    later ordered pass and streams the analyst's copy now.
    """
    payload = entry["result"] if entry["ok"] else {"error": entry["result"]}
    if entry["repairs"] and isinstance(payload, dict):
        # the model has to know what it actually sent, or it cannot re-send what was lost
        payload = {**payload, "argumentsRepaired": entry["repairs"]}
    body = _clip(orjson.dumps(fit_result(payload, result_chars)).decode(), result_chars)
    entry["body"] = body
    summary = _summarize(entry["name"], entry["ok"], entry["result"])
    HISTORY.tool_result(run_id, entry["id"], entry["ok"], summary, entry["took"])
    return [{"type": "tool_result", "id": entry["id"], "name": entry["name"], "ok": entry["ok"],
             "tookMs": entry["took"], "summary": summary,
             "data": payload if len(body) <= 4000 else {"truncated": True}}]


async def _run_tool(name: str, args: dict[str, Any], ctx: RunContext,
                    room: int = 0) -> tuple[bool, Any]:
    # `room` = the characters this call's result will be clipped at (0 = the fixed default). Set per
    # call — the lead and its worker agents share `ctx` — and read by the row tools' fitting.
    set_result_room(room)
    t = REGISTRY.get(name)
    if t is None:
        known = ", ".join(sorted(REGISTRY))
        return False, f"no such tool: {name}. The tools you have are: {known}"
    try:
        t.validate_args(args)
    except ToolError as exc:
        return False, str(exc)
    # A read the run has already done is served from the run's own cache. Re-running it costs wall
    # clock and, worse, fills the context with a byte-identical second copy of an answer the model
    # already has — which is exactly the pressure compaction then has to relieve.
    key = "" if t.writes else _cache_key(name, args)
    if key and key in ctx.cache:
        ctx.cache_hits += 1
        cached = ctx.cache[key]
        if name in ROW_TOOLS:
            cached = refit_rows(cached)     # fitted for a larger room (the lead's) than this caller's
        if isinstance(cached, dict):
            return True, {**cached, "cached": True,
                          "note": "identical call already made in this run — the previous result is repeated "
                                  "verbatim, nothing was re-run. A third identical call will be REFUSED."}
        return True, cached
    # A call an EARLIER TURN of this conversation already made, against this same world (same pool,
    # rules, exclusions, process — `readcache.state_token`), is the work the analyst reported being
    # redone after a "continue". Its recorded answer is handed back instead of being re-derived, and
    # the model is told so in words. Only for pure functions of the pool, and only on an exact
    # state match: an answer that may no longer be true is never served as if it were.
    led = getattr(ctx, "ledger", None)
    if key and led is not None:
        earlier = led.prior_call(name, args, readcache.state_token(name, args))
        if earlier is not None:
            ctx.cache_hits += 1
            return True, {"alreadyDone": True, "askedIn": earlier.prior, "answer": earlier.gist,
                          "note": (f"you already made this exact call in {earlier.prior} of this "
                                   f"conversation and nothing in the workspace has changed since; its "
                                   f"answer is above and it was NOT re-run. Build on it. If you need the "
                                   f"rows themselves, re-send with a different limit or offset.")}
    # Per-tool budget. Almost every tool is one query and the factor is 1.0; `delegate_investigation`
    # is legitimately long (several agents, each with a tool loop of its own) and would otherwise be
    # abandoned mid-fan-out, losing every agent's report at once — see Tool.budget_factor.
    # ...and a read ANOTHER run (or another agent of this one) already did against this exact pool is
    # served from `readcache`. Not announced to the model: unlike a repeat inside the run, this is
    # the first time THIS transcript has seen the answer, and it is byte-for-byte what running it
    # would return - the key holds every counter the tool reads, so a changed pool is a miss.
    if key:
        remembered = readcache.get(name, args)
        if remembered is not None:
            ctx.cache[key] = remembered
            out = refit_rows(remembered) if name in ROW_TOOLS else remembered
            mine = led.calls.get(key) if led is not None else None
            if mine is not None and not mine.prior and isinstance(out, dict):
                # THIS run asked it before (the in-run cache was cleared by a write in between, and
                # the transcript may since have been folded): the same answer, said to be a repeat.
                ctx.cache_hits += 1
                return True, {**out, "cached": True,
                              "note": f"you already made this exact call at step {mine.step} of this run; "
                                      f"the same answer is repeated, nothing was re-run."}
            return True, out
    budget = float(tool_budget_seconds()) * float(getattr(t, "budget_factor", 1.0) or 1.0)
    ctx.begin_call(name, budget)
    try:
        # Tool handlers are synchronous and can be O(the pool) — a search over a million events on the
        # event loop would stall every other request in the process.
        result = await _watch(t, args, ctx, budget)
        if key:
            ctx.cache[key] = result
            readcache.put(name, args, result)
        return True, result
    except ToolError as exc:
        return False, str(exc)
    except Exception as exc:  # noqa: BLE001
        return False, f"{type(exc).__name__}: {exc}"


# Abandoned handler threads whose result nobody will read. Kept referenced so the event loop does not
# log "Task was destroyed but it is pending", and drained so a late exception is not reported as
# "never retrieved". The THREAD is never killed: a half-built derived structure or a partially swapped
# source is worse than a slow stop.
_ORPHANS: set[Any] = set()


def _abandon(task: Any) -> None:
    _ORPHANS.add(task)
    task.add_done_callback(lambda f: (_ORPHANS.discard(f), None if f.cancelled() else f.exception()))


async def _watch(t: Any, args: dict[str, Any], ctx: RunContext, budget: float) -> Any:
    """Run one handler off the event loop, watching the stop flag and the deadline while it runs.

    All three of the run's stop checkpoints fire BETWEEN operations, so a tool already executing could
    not be interrupted at all — measured live, a Stop accepted in 100 ms had no effect on a run parked
    inside `entity_profile` at step 1. A handler that calls `ctx.check()` now refuses within 250 ms.
    This is the backstop for one that does not: after `budget + TOOL_GRACE` (or immediately once the
    analyst has pressed Stop) the loop stops WAITING for it and reports a ToolError the model can act
    on. The work carries on to completion on its thread and its result is discarded.

    A WRITE gets a much longer rope and is never abandoned merely because the analyst stopped. Its
    `action` lands in `ctx.actions` — the list `runs.finish` persists and `POST /api/ai/runs/{id}/undo`
    reverses — so walking away from one mid-flight could leave a change on the case that the run's own
    record does not know about, i.e. an un-undoable write. Writes are bounded work; the only O(pool)
    ones (add_graph_link, the rule tools' detection re-run) are seconds, not minutes. But `never` is
    not a bound: a run that cannot terminate is the harm this whole mechanism exists to prevent, so at
    WRITE_DEADLINE_FACTOR x the budget it is abandoned too, and the refusal SAYS the change may still
    land and may be missing from the run's undo record. That is a bad outcome stated plainly, which
    beats a run that hangs for thirty minutes past every one of its four other budgets.
    """
    task = asyncio.ensure_future(asyncio.to_thread(t.fn, args, ctx))
    started = time.monotonic()
    hard = started + budget + TOOL_GRACE
    hard_write = started + budget * WRITE_DEADLINE_FACTOR + TOOL_GRACE
    while True:
        done, _pending = await asyncio.wait({task}, timeout=TOOL_POLL)
        if done:
            return task.result()
        if t.writes:
            if time.monotonic() < hard_write:
                continue
            _abandon(task)
            raise ToolError(
                f"{t.name} did not finish within {int(budget * WRITE_DEADLINE_FACTOR)}s and the run "
                "stopped waiting for it. It is a WRITE, so it may still complete on its own — check "
                "the case before repeating it, and tell the analyst it may be missing from this run's "
                "list of changes. Do not simply call it again.")
        stopped = ctx.stopping()
        if stopped or time.monotonic() >= hard:
            _abandon(task)
            if stopped:
                raise ToolError(f"stopped by the analyst while {t.name} was still running. It was left to "
                                "finish on its own thread and its result was discarded — nothing was "
                                "written and nothing is half done.")
            raise ToolError(
                f"{t.name} did not finish within {int(budget)}s on this workspace and was abandoned. "
                "This is a size problem, not an error, and it is NOT an empty result — do not report it "
                "as an absence of evidence. Make a narrower call: add a `sources`, `from`/`to` or "
                "`query` filter, use count_events / aggregate_events instead of reading rows, or use "
                "entity_profile for a single entity.")


def _n(v: Any) -> str:
    try:
        return f"{int(v):,}"
    except (TypeError, ValueError):
        return str(v)


def _len(d: dict[str, Any], key: str) -> int:
    v = d.get(key)
    return len(v) if isinstance(v, (list, dict)) else 0


# The transcript line for each READ tool, keyed by tool name.
#
# This used to sniff the payload for well-known keys, in a fixed order — and `get_event` returns a
# payload with a `detections` key, so every single-event fetch summarised itself as "0 rule(s) fired":
# a status line about the wrong question entirely, on the tool the analyst watched the agent call
# twenty times in a row. Key-sniffing cannot be fixed by reordering, because two tools legitimately
# return the same key meaning different things. The tool knows what it was asked; it names its own line.
def _names(items: Any, key: str, cap: int = 3) -> str:
    """`nginx-access.log, auth.log +2 more` — WHERE the hits are, which a bare count never says.

    The analyst's complaint was that "1,284 matching events" does not tell them anything they can act
    on; the files those events live in is the first thing they would ask next. Every caller guards with
    `.get`, so a payload that does not carry the key degrades to the plain count, never to an error.
    """
    if not isinstance(items, list):
        return ""
    seen: list[str] = []
    for it in items:
        v = str((it or {}).get(key, "")).strip() if isinstance(it, dict) else str(it or "").strip()
        if v and v not in seen:
            seen.append(v)
    if not seen:
        return ""
    head = ", ".join(seen[:cap])
    return head + (f" +{len(seen) - cap} more" if len(seen) > cap else "")


def _where(d: dict[str, Any]) -> str:
    """The FILES behind an entity_profile answer, from its own top-N breakdown.

    Not the `source` breakdown: that is what a line was parsed AS, and several logs share a parser —
    three CSV exports all read "delimited.csv", so an address seen in two different logs was
    summarised as "1 source(s) — delimited.csv". The file is what the analyst opens.
    """
    bd = d.get("breakdown") or {}
    top = (bd.get("file") or bd.get("source") or {}).get("top")
    return _names(top, "value")


def _file_count(d: dict[str, Any]) -> int:
    bd = d.get("breakdown") or {}
    return int((bd.get("file") or bd.get("source") or {}).get("distinct", 0) or 0)


_SUMMARY: dict[str, Callable[[dict[str, Any]], str]] = {
    # `file` is on each row, or once in `common` when every row shares it (tools._hoist_common).
    "search_events": lambda d: (f"{d.get('returned', _len(d, 'rows'))} of {_n(d.get('total', 0))} matching events"
                                + (f" — {_names(d.get('rows'), 'file') or (d.get('common') or {}).get('file', '')}"
                                   if _names(d.get("rows"), "file") or (d.get("common") or {}).get("file")
                                   else "")),
    "get_events": lambda d: (f"read {d.get('returned', 0)} of {d.get('requested', 0)} event(s)"
                             + (f" — {_len(d, 'missing')} id(s) do not exist" if d.get("missing") else "")),
    "get_event": lambda d: (f"event {d.get('id', '?')} — {d.get('source', '?')} {d.get('ts') or 'no timestamp'}"
                            + (f", {_len(d, 'detections')} detection(s)" if d.get("detections") else "")),
    "checkpoint": lambda d: (f"checkpoint #{d.get('checkpoint')} kept — {_n(d.get('doneTotal', 0))} line(s) "
                             f"of enquiry marked done" + (f", closed {d['closedLeads']} lead(s)"
                                                          if d.get("closedLeads") else "")),
    "count_events": lambda d: f"{_n(d.get('total', 0))} event(s) match",
    "aggregate_events": lambda d: (f"{d.get('distinctGroups', 0)} {d.get('groupBy', '')} group(s) "
                                   f"over {_n(d.get('total', 0))} event(s)"
                                   + (f" — top: {_names(d.get('groups'), 'value')}"
                                      if _names(d.get("groups"), "value") else "")),
    "distinct_values": lambda d: (f"{d.get('distinct', 0)} distinct {d.get('field', '')} value(s) "
                                  f"over {_n(d.get('total', 0))} event(s)"),
    "events_over_time": lambda d: (f"{_n(d.get('total', 0))} event(s) across "
                                   f"{d.get('distinctBuckets', 0)} {d.get('bucket', '')} bucket(s)"),
    "sample_events": lambda d: f"{d.get('sampled', 0)} sample row(s) from {_n(d.get('total', 0))} match(es)",
    "list_sources": lambda d: (f"{_len(d, 'caseSources')} case + {_len(d, 'librarySources')} library "
                               f"source(s), {_n(d.get('poolEventCount', 0))} events"),
    "list_event_fields": lambda d: f"{_len(d, 'fields')} field(s) over {_n(d.get('events', 0))} event(s)",
    "get_timeline": lambda d: f"{_len(d, 'clusters')} of {d.get('totalClusters', 0)} correlated cluster(s)",
    "list_detections": lambda d: f"{_len(d, 'detections')} of {d.get('total', 0)} rule(s) fired",
    "list_anomalies": lambda d: f"{d.get('shown', _len(d, 'anomalies'))} anomal(ies), {_n(d.get('totalHits', 0))} hits",
    "list_detection_rules": lambda d: f"{_len(d, 'rules')} of {d.get('total', 0)} rule(s) in the catalogue",
    "list_exclusions": lambda d: (f"{d.get('total', 0)} exclusion(s), suppressing "
                                  f"{_n(d.get('suppressedTotal', 0))} detection(s)"),
    "list_graph_findings": lambda d: (f"{_len(d, 'findings')} of {d.get('total', 0)} entity-graph finding(s) "
                                      f"over the {d.get('scope', 'all')} scope"),
    "preview_detection_rule": lambda d: (f"would flag {_n(d.get('hits', 0))} event(s)"
                                         + (f" ({d.get('sharePercent')}% of the pool)" if d.get('sharePercent') is not None else "")
                                         + " — nothing saved"),
    "build_graph": lambda d: (f"{(d.get('totals') or {}).get('entitiesShown', 0)} entit(ies), "
                              f"{(d.get('totals') or {}).get('relationsShown', 0)} relation(s)"),
    "graph_sources": lambda d: f"{_len(d, 'sources')} of {d.get('total', 0)} source(s) contribute entities",
    "graph_find": lambda d: f"{_len(d, 'nodes')} matching node(s) of {d.get('totalNodes', 0)}",
    "graph_node": lambda d: (f"{(d.get('node') or {}).get('id', 'node')} — {_len(d, 'neighbours')} "
                             f"relation(s), {_len(d, 'timeline')} event(s)"),
    "graph_path": lambda d: (f"path found: {' → '.join(d.get('path') or [])}" if d.get("found")
                             else "no path between those entities"),
    "entity_profile": lambda d: (f"{d.get('value', '?')}: {_n(d.get('total', 0))} event(s) in "
                                 f"{_file_count(d)} file(s)"
                                 + (f" — {_where(d)}" if _where(d) else "")
                                 + f", {(d.get('graph') or {}).get('totalRelations', 0)} relation(s)"),
    "list_iocs": lambda d: f"{_len(d, 'iocs')} indicator(s)",
    "list_notes": lambda d: f"{_len(d, 'notes')} case note(s)",
    "list_graph_links": lambda d: f"{_len(d, 'links')} manual graph link(s)",
    "list_charts": lambda d: f"{_len(d, 'charts')} chart(s) on the case",
    "list_cases": lambda d: f"{d.get('total', _len(d, 'cases'))} case(s), active {d.get('activeCaseId') or 'none'}",
    "get_case_set": lambda d: f"{d.get('shown', _len(d, 'entries'))} of {d.get('total', 0)} curated event(s)",
    "get_case_state": lambda d: (f"case {d.get('caseId')} '{d.get('name')}'" if d.get("hasCase")
                                 else "no case — the workspace is case-less"),
    # The batch reads: the line has to say how much was actually answered, or a call that resolved
    # twelve questions reads exactly like one that resolved none.
    "workspace_overview": lambda d: (
        f"{_len(d, 'sources')} source(s), {(d.get('pool') or {}).get('events', 0)} events"
        + (f", {_len(d, 'detections')} rule(s) fired" if d.get("detections") is not None else "")
        + (f" — {_names(d.get('omitted'), 'what')} not built yet" if d.get("omitted") else "")),
    "batch_query": lambda d: f"{d.get('withMatches', 0)} of {d.get('queries', 0)} queries matched something",
    "profile_entities": lambda d: f"{d.get('present', 0)} of {d.get('profiled', 0)} entities appear in the logs",
    "find_related_events": lambda d: (
        f"{d.get('relatedEvents', 0)} related event(s) around {_len(d, 'pivots')} pivot(s): "
        f"{_names(d.get('pivots'), '')}" if d.get("pivots") else "no entities to pivot on"),
    "source_profile": lambda d: (f"{(d.get('source') or {}).get('file', '?')}: "
                                 f"{(d.get('source') or {}).get('events', 0)} events, "
                                 f"{_len(d, 'fields')} parsed field(s)"),
    "delegate_investigation": lambda d: (
        f"{d.get('agents', 0)} agent(s) ran in parallel, {d.get('toolCallsTotal', 0)} tool calls between "
        f"them, {int(d.get('tookMs', 0)) / 1000:.0f}s"
        + (f" — {_names(d.get('incomplete'), '')} did not finish" if d.get("incomplete") else "")),
}


# `_returned_something` — whether a call moved the investigation — lives in ai/loopguard.py now,
# because the guard and the check-in have to agree on it. Imported above under its old name.


def _summarize(name: str, ok: bool, data: Any) -> str:
    """One line for the transcript UI — the analyst should be able to follow without opening payloads."""
    if not ok:
        return f"refused: {str(data)[:200]}"
    if not isinstance(data, dict):
        return "ok"
    # a write reports what it changed; that summary is written by the tool itself
    action = data.get("action")
    if isinstance(action, dict):
        return str(action.get("summary", "changed the case"))
    if data.get("alreadyDone"):
        return f"already answered in {data.get('askedIn') or 'an earlier turn'}, not re-run: {str(data.get('answer') or '')[:160]}"
    fn = _SUMMARY.get(name)
    line = ""
    if fn is not None:
        try:
            line = fn(data)
        except Exception:  # noqa: BLE001 — a transcript line must never sink a run
            line = ""
    if not line:
        line = "ok"
    return line + (" (repeat of an earlier call)" if data.get("cached") else "")


def _case_tag(store: Any) -> tuple[str, str]:
    """The case this run is ASSOCIATED with — empty in the case-less workspace. See ai/history.py."""
    try:
        if getattr(store, "pending", False):
            return "", ""
        return str(getattr(store, "case_id", "") or ""), str(getattr(store, "name", "") or "")
    except Exception:  # noqa: BLE001 — a transcript tag must never sink a run
        return "", ""


def _case_open(store: Any) -> bool:
    """Is there a case to write into? `pending` means an id held in reserve and nothing on disk."""
    try:
        return not bool(getattr(store, "pending", False))
    except Exception:  # noqa: BLE001 — never sink a run over an orientation question
        return False


def _case_line(store: Any) -> str:
    """The extra sentence a write-up nudge carries when there is no case: create one, then record.

    The nudges used to be SKIPPED in a case-less workspace ("every case-scoped write refuses while
    pending, so asking would only waste a turn"). The analyst's rule is the opposite: *"no case — the
    workspace is case-less — it should then create the case."* The model can create one itself
    (`create_case` is a tool), so a missing case is an instruction, not an exemption.
    """
    return "" if _case_open(store) else NO_CASE_LINE


def _findings_block(ledger: Ledger, limit: int = RECORD_SHOW) -> tuple[str, list[Any]]:
    """The STRONG unrecorded findings, rendered for a nudge, and the list itself.

    Strong = above `FINDING_WEIGHT_FLOOR`: a profiled entity with hits, a detection with events. A
    search, a count or a breakdown over a query is tracked but never raised — "query X matched 40" is
    not a thing to write to a case, and a nudge listing it teaches the model to skim the next one.
    """
    strong = ledger.unrecorded(FINDING_WEIGHT_FLOOR)
    lines = [f"  {i + 1}. {f.line()}" for i, f in enumerate(strong[:limit])]
    if len(strong) > limit:
        lines.append(f"  … and {len(strong) - limit} more.")
    return "\n".join(lines), strong


def _writer_names() -> frozenset[str]:
    """The registry's own list of tools that write to the case — what the ledger closes a finding on."""
    return frozenset(n for n, t in REGISTRY.items() if getattr(t, "writes", False))


async def investigate(store: Any, objective: str, run_id: str,
                      max_steps: Optional[int] = None, max_seconds: Optional[int] = None,
                      client: Optional[LLMClient] = None, focus: str = "",
                      continue_from: str = "", system_prompt_id: Optional[str] = None) -> AsyncIterator[dict[str, Any]]:
    """Async generator of SSE-ready dicts — see docs/API_CONTRACT.md → "AI investigator".

    `continue_from` is the previous run of the SAME conversation. The turn is still its own run —
    its own budget, its own stop, its own undo list — but it starts from a brief of what the earlier
    turns established (ai/continuation.py) instead of from nothing. Without it, "now build me the
    timeline" re-ran the entire investigation it had just reported on.

    Every event that the panel renders is ALSO appended to the persisted transcript
    (`ai/history.py`), so a client that refreshes, opens a second tab or reconnects after a dropped
    stream can rejoin by polling `GET /api/ai/runs/{id}?since=<seq>` instead of losing the run.
    """
    lim = limits(max_steps, max_seconds)
    settings = get_settings()
    max_parallel = parallel_limit(settings.ai)
    built_here = client is None      # capacity discovery is for the real provider, never a test double
    client = client or LLMClient.from_settings(settings.ai)
    # `stopper` is what makes a stop observable INSIDE a tool: a handler that waits on a derived build
    # calls ctx.check() and refuses within 250 ms, instead of the run sitting at `steps: 0` for minutes
    # after the analyst pressed Stop and got an instant HTTP 200.
    ctx = RunContext(run_id=run_id, model=client.model, max_writes=lim["maxWrites"],
                     stopper=lambda: runs.stop_requested(run_id),
                     # so `delegate_investigation`'s worker agents run on THIS run's provider
                     client=client)
    case_id, case_name = _case_tag(store)
    ctx.case_id = case_id
    # A follow-up inherits the conversation, not the run: same thread, fresh budgets. Resolved BEFORE
    # `runs.start`, because the record it writes is what carries `threadId` for every later turn.
    prior_brief, thread_id, parent_id = "", "", ""
    # THE LEDGER (ai/ledger.py) — what this investigation has asked, and what it has turned up and not
    # yet looked at. It is created here, BEFORE the transcript, because it deliberately does not live
    # in the transcript: compaction, a provider refusing the request for its size and an in-run
    # restart all re-shape `messages` and none of them can reach this object. On a follow-up it is
    # seeded from the earlier turns of the thread, so "now build me the timeline" does not re-ask the
    # twenty questions the previous turn already answered.
    writers = _writer_names()
    ledger = Ledger(writers)
    if continue_from:
        prior_brief, thread_id, parent_id, _parent = await asyncio.to_thread(
            continuation.for_run, continue_from, exclude=run_id)
        try:
            ledger = Ledger.from_records(await asyncio.to_thread(runs.thread, continue_from), writers)
        except Exception:  # noqa: BLE001 — a follow-up must run even with an unreadable parent record
            ledger = Ledger(writers)
    # The `checkpoint` tool writes here, and `_run_tool` reads it to recognise a call an EARLIER turn
    # already answered against the same world.
    ctx.ledger = ledger
    runs.start(run_id, objective, client.model, focus=focus, case_id=case_id, case_name=case_name,
               parent_id=parent_id, thread_id=thread_id)
    yield {"type": "run", "runId": run_id, "model": client.model,
           "threadId": thread_id or run_id, "parentId": parent_id, **lim}

    objective = (objective or "").strip()
    if not objective:
        msg = "Type what you want investigated — the agent needs an objective."
        runs.finish(run_id, "error", "error", 0, 0, "", [], [], msg)
        yield {"type": "error", "message": msg}
        return

    if not client.configured:
        runs.finish(run_id, "error", "error", 0, 0, "", [], [], DISABLED_MESSAGE)
        yield {"type": "error", "message": DISABLED_MESSAGE}
        return

    multi_agent = agents_enabled(settings.ai)
    worker_override = list(getattr(settings.ai, "workerModels", None) or [])
    # WHAT THE PROVIDER CAN RUN (ai/capacity.py). A gateway that lists its models and slots is read
    # once here: the LEAD is placed on the strongest member of a pool alias - on the analyst's
    # `auto` it had been landing on the 14B model every turn while the 27B sat idle - and whether
    # agents can run at all is answered from the slots it reports rather than from a timing probe.
    pool = await capacity.discover(client) if built_here else None
    configured_model = str(client.model or "")
    lead = capacity.lead_model(pool, configured_model)
    if lead and lead != client.model:
        client.pool_model = configured_model     # the alias the workers are scheduled across
        client.model = lead
        ctx.model = lead
        note = (f"the lead runs on {capacity.short_name(lead)} — the strongest model in the "
                f"'{configured_model}' pool; worker agents are placed on the models with free slots")
        HISTORY.append(run_id, {"kind": "status", "text": note})
        yield {"type": "status", "text": note, "leadModel": lead}
    pool_slots = (len(capacity.worker_models(pool, configured_model, 99, worker_override, free_only=False) or [])
                  if pool is not None else None)
    # A provider already measured (or described) to serve one request at a time runs this
    # investigation as ONE agent: delegating there is slower than the lead working alone.
    serial_known = multi_agent and (pool_slots < 2 if pool_slots is not None
                                    else subagents.known_parallel(client) is False)
    if serial_known:
        multi_agent = False
        HISTORY.append(run_id, {"kind": "status", "text": subagents.SERIAL_PROVIDER_NOTE})
        yield {"type": "status", "text": subagents.SERIAL_PROVIDER_NOTE, "providerSerialised": True}
    tools = tool_schemas() if multi_agent else _without_delegation(tool_schemas())
    # The system prompt: the built-in one, plus the analyst's saved instructions (ai/system_prompts.py) —
    # `system_prompt_id` None = the settings default, '' = built-in, an id = that prompt. A missing id
    # is REPORTED and the built-in prompt runs; it is never swapped for some other saved prompt.
    system_text, sp = PROMPTS.resolve(system_prompt_id)
    if sp["missing"]:
        msg = (f"saved system prompt {sp['missing']!r} no longer exists — running on the built-in prompt. "
               f"Pick another under Settings → System prompts.")
        HISTORY.append(run_id, {"kind": "warning", "text": msg})
        yield {"type": "warning", "message": msg, "ids": []}
    if sp["id"] or sp["builtinEdited"]:
        parts = []
        if sp["builtinEdited"]:
            parts.append("built-in prompt: edited (Settings → System prompts)")
        if sp["id"]:
            parts.append(f"additional instructions: {sp['name']}")
        note = " · ".join(parts)
        HISTORY.append(run_id, {"kind": "status", "text": note})
        yield {"type": "status", "text": note,
               "systemPrompt": {"id": sp["id"], "name": sp["name"], "builtinEdited": sp["builtinEdited"]}}
    # the focus note is context for the MODEL only — the transcript stores the analyst's words verbatim
    asked = objective + (f"\n\n(The analyst opened this from: {focus})" if focus else "")
    messages: list[dict[str, Any]] = [
        # The budget block goes on the SYSTEM message, after whatever prompt is in force (shipped,
        # analyst-edited, or with saved instructions appended): a run has to know what it is actually
        # working under, and with the limits off that block is the only thing that says so.
        # ...plus the DELEGATION block, for the same reason the budget block is appended rather than
        # baked in: it states how many agents THIS workspace will run (the analyst's setting), and the
        # analyst may have edited the built-in prompt — a run must still be told what it actually has.
        {"role": "system", "content": system_text
                                      + (delegation_block(subagents.max_agents(max_parallel)) if multi_agent else "")
                                      + run_budget(lim)},
        {"role": "user", "content": investigator_user_prompt(asked, await asyncio.to_thread(build_context, store, fresh=not continue_from),
                                                              prior_brief)},
    ]
    started = time.monotonic()
    step = 0
    tool_calls = 0
    compactions = 0
    check_ins = 0            # scope nudges sent (see CHECK_IN_MIN_CALLS)
    arg_failures = 0         # CONSECUTIVE turns the provider refused for unparsable tool arguments
    provider_args_exhausted = False   # the tool channel is unusable — go to the wrap-up, not to an error
    continue_nudges = 0      # times the model was asked for a call it described but never made
    barren = 0               # consecutive tool calls that returned nothing new (cached / refused / empty)
    next_check_in = CHECK_IN_MIN_CALLS
    budget_noticed = False   # the "leave room for the report" nudge has been sent once
    documented = False       # the "you wrote nothing to the case" prompt has been sent once
    lead_checks = 0          # times the run has been asked about leads it left open
    summarised = False       # the "write the summary note" prompt has been sent once
    document_checks = 0      # ...and how many times in all (re-armed after a fold, bounded)
    summary_checks = 0
    # The loop guard — see ai/loopguard.py; not subject to the limits switch. It is told which tools
    # this run actually has, because its refusals NAME the calls to make instead and a suggestion the
    # model cannot act on is worse than none.
    guard = LoopGuard(available=frozenset(REGISTRY))
    loop_recoveries = 0      # recovery plans handed to a model that kept repeating itself
    loop_restarts = 0        # in-run restarts after the loop guard tripped (see MAX_LOOP_RESTARTS)
    lane_no = 0              # per-run ordinal of the dispatch lane, so the panel can GROUP a lane
    record_nudges = 0        # "record as you go" nudges sent
    solo_turns = 0           # consecutive turns that asked for exactly ONE read
    # AUTOMATIC DELEGATION (ai/autodelegate.py): how long the lead has worked alone, how many times
    # a split has been PLANNED for it, and how many delegations actually ran (its own included).
    turns_alone = 0
    auto_attempts = 0
    delegations = 0
    serial_warned = False    # the provider served the agents one at a time - said once
    auto_delegate_on = multi_agent
    parallel_nudges = 0      # ...and how many times that has been pointed out
    silent_turns = 0         # tool turns in a row with no narration line (a write counts as a full streak)
    narrate_nudges = 0       # ...and how many times the assistant has been asked to narrate
    productive_since_write = 0   # reads that returned evidence since the last write (or the start)
    last_record_step = -RECORD_COOLDOWN_STEPS   # the step the last record nudge went out on
    wrapup_listed = False    # the unrecorded findings were named at the wrap-up (once, whichever check carried them)
    ceiling = lim["maxContextTokens"]   # lowered when the provider refuses the transcript (ContextTooLong)
    result_chars = TOOL_RESULT_CHARS
    row_chars = _row_chars(ceiling, result_chars)
    context_recoveries = 0
    # THE FIXED COST OF EVERY REQUEST. `_est_tokens` measures the messages and nothing else, but the
    # provider counts the tool schemas too — ~11k tokens for the full registry, on top of a ~5.5k
    # system prompt — so the estimate the loop compacted on was short by more than a 16k window holds.
    # On a 32k model the loop believed it had half the window it did not have. `est_bias` is the
    # remaining measured error, learned from the provider's own "limit N, requested M" the first time
    # it refuses a request.
    tools_tokens = len(orjson.dumps(tools)) // 4
    tools_compact = False    # the schemas have been trimmed to fit a small window
    est_bias = 0
    resets = 0               # in-run restarts from the run's own record (see _reset_transcript)
    output_continues = 0     # replies cut off at the output limit and continued (CONTINUE_OUTPUT)
    partial_answer = ""      # the pieces of a cut-off final reply, joined when it finishes
    text_mode = False        # the provider is not doing native tool calling; we parsed the text form
    answer = ""
    report = ""              # what was written before the last closing check (see _join_report)
    reason = "complete"
    state = "done"
    error = ""

    def elapsed() -> float:
        return time.monotonic() - started

    def est(msgs: Optional[list[dict[str, Any]]] = None) -> int:
        """What the NEXT request will cost the provider: the messages plus the fixed overhead."""
        return _est_tokens(messages if msgs is None else msgs) + tools_tokens + est_bias

    def floor() -> int:
        return _floor_target(messages, ceiling, tools_tokens + est_bias)

    def note_ledger_writes() -> None:
        """Fold the run's own action log into the ledger. Cheap and idempotent (`note_write` dedupes),
        so it runs at every point the ledger is about to be rendered rather than being threaded
        through the six places a write can land."""
        for a in ctx.actions:
            if not a.get("undone"):
                ledger.note_write(a)

    def persist_checkpoint(flush: bool = False) -> None:
        """Write the ledger onto the run's record — the CHECKPOINT that outlives the transcript.

        Once per step and once at the end. A fold, an in-run restart, a provider error that ends the
        run, a restart of the server mid-run: each of those loses the transcript or part of it, and
        none of them can reach this. A follow-up or a Continue rebuilds the ledger from it
        (`Ledger.from_records`), leads, findings and the model's own checkpoints included.
        """
        try:
            note_ledger_writes()
            HISTORY.set_checkpoint(run_id, ledger.to_state(), flush=flush)
        except Exception as exc:  # noqa: BLE001 — bookkeeping may never end a run
            print(f"[ai] could not persist the run checkpoint: {type(exc).__name__}: {exc}", flush=True)

    def re_arm() -> None:
        # A fold or a reset can swallow the very message carrying DOCUMENT_CHECK / SUMMARY_CHECK —
        # that is how a run ended having been asked for its summary note and never seeing the
        # request. Re-armed only while the work is still outstanding, so neither is asked twice.
        nonlocal documented, summarised
        if documented and ctx.writes == 0 and document_checks < MAX_DOCUMENT_CHECKS:
            documented = False
        if summarised and not _has_summary(ctx.actions) and summary_checks < MAX_SUMMARY_CHECKS:
            summarised = False

    try:
        # The old line read "up to 40 steps, 600s, 46 tools", which the analyst reasonably took as a
        # plan the agent intended to work through. Those numbers are a runaway-loop ceiling, and the
        # line now says which is which.
        opening = (f"investigating with {client.model} — it stops as soon as it can answer "
                   + (f"(ceiling: {lim['maxSteps']} steps / {lim['maxSeconds']}s, {len(tools)} tools "
                      f"available)" if lim.get("enforced", 1) else
                      f"(no step or time limit — only Stop, or the loop guard catching it repeating "
                      f"itself, ends it early; {len(tools)} tools available)"))
        if continue_from:
            opening = (f"continuing the conversation with {client.model} — it already has what the "
                       f"earlier turns established")
        HISTORY.append(run_id, {"kind": "status", "text": opening})
        yield {"type": "status", "text": opening}
        while True:
            if runs.stop_requested(run_id):
                reason, state = "stopped", "stopped"
                break
            if step >= lim["maxSteps"]:
                reason = "max_steps"
                break
            if elapsed() >= lim["maxSeconds"]:
                reason = "timeout"
                break
            if est() >= ceiling:
                # The context ceiling is not a reason to abandon an investigation: fold the earlier turns
                # into a running brief and carry on. Bounded by maxCompactions (NO_LIMIT with the limits
                # off) and by the floor below; when folding cannot buy room the run RESTARTS from its own
                # record (`_reset_transcript`), and only past `maxResets` does it stop on the
                # context wall — which with the limits OFF is never, by construction.
                folded = None
                if compactions < lim["maxCompactions"]:
                    # Try progressively shorter tails: on a run whose individual tool results are large,
                    # six recent messages can be over the ceiling on their own, and giving up there would
                    # stop an investigation that a two-message tail could have carried on.
                    for tail, chars in _brief_ladder(ceiling):
                        note_ledger_writes()
                        attempt = compaction.compact(messages, ctx.actions, keep_tail=tail,
                                                     max_chars=chars, ledger=ledger)
                        if attempt is None:
                            continue
                        folded = attempt
                        if est(attempt[0]) < floor():
                            break
                if folded is not None and est(folded[0]) >= floor():
                    folded = None      # it fits no better than before: not a fold worth taking
                if folded is None:
                    note_ledger_writes()
                    reset = (_reset_transcript(messages, run_id, ledger)
                             if resets < lim["maxResets"] else None)
                    if reset is None or est(reset) >= floor() or est(reset) >= est():
                        note = ("context is full and neither summarising the earlier steps nor restarting "
                                "from the run's own record frees enough room — stopping and reporting "
                                "what is established. A model with a larger context window would not "
                                "stop here.")
                        HISTORY.append(run_id, {"kind": "warning", "text": note})
                        yield {"type": "warning", "message": note, "ids": []}
                        reason = "budget"
                        break
                    messages = reset
                    resets += 1
                    re_arm()
                    note = (f"context is full and folding could not free enough room — restarted the "
                            f"conversation from this run's own record (restart {resets}{_of(lim['maxResets'])}): "
                            f"the objective, every tool call made, the findings so far, the verified "
                            f"event ids and everything written to the case were carried over. The "
                            f"assistant continues from where it was.")
                    HISTORY.append(run_id, {"kind": "status", "text": note})
                    yield {"type": "status", "text": note, "reset": resets, "compactions": compactions}
                else:
                    candidate, dropped = folded
                    messages = candidate
                    compactions += 1
                    _tell_compacted(messages)
                    re_arm()
                    of = _of(lim["maxCompactions"])
                    note = (f"compacted {dropped} earlier steps into a running brief "
                            f"(compaction {compactions}{of}) — the objective, the "
                            f"verified event ids and everything already written to the case were kept")
                    HISTORY.append(run_id, {"kind": "status", "text": note})
                    yield {"type": "status", "text": note, "compactions": compactions, "droppedMessages": dropped}

            # SCOPE CHECK-IN. Injected as a user turn between steps, and ONLY when the last
            # CHECK_IN_STREAK calls each returned nothing new — a repeat, a refusal or an empty
            # result. That is the signature of a drill-down that has stopped changing the answer;
            # a run still finding things is never interrupted, however many calls it has made.
            # Never a forced stop: the model may decline and carry on, and the copy says so.
            if (barren >= CHECK_IN_STREAK and tool_calls >= next_check_in
                    and check_ins < MAX_CHECK_INS):
                check_ins += 1
                next_check_in = tool_calls + CHECK_IN_COOLDOWN
                barren = 0
                messages.append({"role": "user", "content": CHECK_IN.format(streak=CHECK_IN_STREAK)})
                note = (f"the last {CHECK_IN_STREAK} tool calls returned nothing new — asked the "
                        f"assistant for a different angle, or the report")
                HISTORY.append(run_id, {"kind": "status", "text": note})
                yield {"type": "status", "text": note, "checkIn": check_ins}
            # BUDGET NOTICE. Not "can you stop yet?" but "leave room to write it up": past this point
            # a hard stop is close, and the failure mode is a run that spends its last steps on one
            # more search and hands the analyst nothing. Once per run.
            # ...and never when there is no budget to be three-quarters of: the notice names a
            # number of steps remaining, which would be nonsense, and its whole purpose is to leave
            # room before a stop that is not coming.
            elif (lim.get("enforced", 1) and not budget_noticed
                  and (step >= lim["maxSteps"] * BUDGET_NOTICE_AT
                       or elapsed() >= lim["maxSeconds"] * BUDGET_NOTICE_AT)):
                budget_noticed = True
                left = max(0, lim["maxSteps"] - step)
                messages.append({"role": "user", "content": BUDGET_NOTICE.format(
                    steps=left, seconds=max(0, int(lim["maxSeconds"] - elapsed())))})
                note = (f"{left} steps left — reminded the assistant to leave room to write the "
                        f"report and record what it found")
                HISTORY.append(run_id, {"kind": "status", "text": note, })
                yield {"type": "status", "text": note, "budgetNotice": True}
            # RECORD AS YOU GO. Fired on EVIDENCE: the ledger holds RECORD_AFTER_FINDINGS strong findings
            # (a profiled entity with hits, a detection with events, a search that returned lines) that
            # no write has named and no earlier nudge has raised — and the message NAMES them, with
            # their ids, so they can be written in one reply. The call count is the fallback for
            # evidence the ledger cannot name. Never a request to finish, never inside the cooldown.
            elif (record_nudges < (MAX_RECORD_NUDGES if lim.get("enforced", 1) else MAX_RECORD_NUDGES_UNLIMITED)
                  and tool_calls >= RECORD_MIN_CALLS
                  and step - last_record_step >= RECORD_COOLDOWN_STEPS
                  and (sum(1 for f in ledger.unrecorded(FINDING_WEIGHT_FLOOR) if not f.nudged) >= RECORD_AFTER_FINDINGS
                       or productive_since_write >= RECORD_EVERY)):
                record_nudges += 1
                last_record_step = step
                calls_since = productive_since_write
                productive_since_write = 0
                body, strong = _findings_block(ledger)
                if strong:
                    for f in strong:
                        f.nudged = True
                    messages.append({"role": "user", "content": RECORD_NUDGE.format(findings=body,
                                                                                     case=_case_line(store))})
                    names = ", ".join(f.value for f in strong[:RECORD_SHOW])
                    note = (f"{len(strong)} finding(s) came back with evidence and none of it is recorded in "
                            f"the case yet — asked the assistant to write them down before continuing: {names}")
                else:
                    messages.append({"role": "user", "content": RECORD_NUDGE_COUNT.format(calls=calls_since,
                                                                                           case=_case_line(store))})
                    note = (f"{calls_since} tool calls returned evidence and none of it is recorded in the "
                            f"case yet — asked the assistant to write down what is solid before continuing")
                HISTORY.append(run_id, {"kind": "status", "text": note})
                yield {"type": "status", "text": note, "recordNudge": record_nudges, "unrecorded": len(strong)}
            # KEEP TWO THINGS WORKING WITHOUT WAITING TO BE ASKED. The lead has taken a couple of tool
            # turns alone, so it has found the shape of the problem and there is something to split;
            # asking it to delegate is what the parallel nudge does, and on the analyst's model that
            # was ignored. So the split is PLANNED here, by one small request with no tool schemas in
            # it, and dispatched below as an ordinary delegate_investigation turn - see
            # ai/autodelegate.py for why it is a plain completion and not a forced tool_choice.
            auto_msg: Optional[dict[str, Any]] = None
            if (autodelegate.due(enabled=auto_delegate_on, turns_alone=turns_alone,
                                 attempts=auto_attempts, delegations=delegations,
                                 enforced=bool(lim.get("enforced", 1)),
                                 open_leads=sum(1 for l in ledger.open_leads()
                                                if l.weight >= LEAD_WEIGHT_FLOOR))
                    and not guard.tripped and not guard.needs_recovery()
                    and not runs.stop_requested(run_id) and est() < ceiling * 0.8):
                auto_attempts += 1
                alone = turns_alone
                turns_alone = 0
                width = subagents.max_agents(max_parallel)
                # ASK THE PROVIDER FIRST. On a one-slot model the planner call alone costs a lead
                # turn, and the delegation it plans runs its agents in turn: measured live, 417 s
                # for two agents that both ran out of time. Known verdicts are free; an unknown one
                # costs two tiny concurrent requests, once per model per half hour.
                # Only a client that can plan is asked: one that cannot is skipped in silence by the
                # planner below, and a probe must not spend requests on it either — a scripted test
                # provider's turns are the run's, not the probe's.
                free: Optional[list[str]] = None
                if pool is not None:
                    # FRESH: `free` moves with every request, and a split planned onto one free slot
                    # is two agents taking turns. No planner call is spent when the slots are not there.
                    now_pool = await capacity.discover(client, fresh=True)
                    free = capacity.worker_models(now_pool, configured_model, width, worker_override)
                    parallel = None if free is None else True
                else:
                    parallel = (await subagents.probe_parallel(client)
                                if callable(getattr(client, "complete", None)) else None)
                if free is not None and len(free) < subagents.MIN_TASKS:
                    plan, why_not = None, (f"only {len(free)} inference slot(s) are free on your AI "
                                           f"provider right now, so agents would take turns")
                elif parallel is False:
                    auto_delegate_on = False
                    plan, why_not = None, ""
                    if not serial_warned:
                        serial_warned = True
                        HISTORY.append(run_id, {"kind": "status", "text": subagents.SERIAL_PROVIDER_NOTE})
                        yield {"type": "status", "text": subagents.SERIAL_PROVIDER_NOTE,
                               "providerSerialised": True}
                else:
                    plan, why_not = await autodelegate.plan(
                        autodelegate.planner_client(client, pool), objective, messages,
                        await asyncio.to_thread(build_context, store, fresh=False), len(free) if free else width,
                        lambda: runs.stop_requested(run_id))
                if plan:
                    auto_msg = autodelegate.assistant_turn(run_id, auto_attempts, plan)
                    note = (f"the assistant had worked alone for {alone} tool turns — Iris split the "
                            f"remaining work into {len(plan)} lines of enquiry and is running an "
                            f"agent on each at the same time (automatic delegation)")
                    HISTORY.append(run_id, {"kind": "status", "text": note})
                    yield {"type": "status", "text": note, "autoDelegate": True}
                elif why_not:
                    note = f"automatic delegation skipped — {why_not}; the assistant carries on itself"
                    HISTORY.append(run_id, {"kind": "status", "text": note})
                    yield {"type": "status", "text": note, "autoDelegate": False}
            step += 1
            ctx.step = step
            persist_checkpoint()
            HISTORY.append(run_id, {"kind": "step", "step": step})
            yield {"type": "step", "step": step, "elapsedSec": round(elapsed(), 1)}
            buf: list[str] = []
            final_msg: dict[str, Any] = {}
            finish = ""
            retry_turn = False       # BadToolArguments: the model is told and the step is re-taken
            ctx_tries = 0            # ContextTooLong recoveries on THIS turn
            prov_tries = 0           # transient provider failures on THIS turn
            cut_tries = 0            # replies cut as a runaway / a silent provider on THIS turn
            while True:
                buf, final_msg, finish = [], {}, ""
                if auto_msg is not None:
                    # The planned delegation IS this turn. Everything below treats it exactly as a
                    # turn the model wrote: its narration is back-filled into the transcript, the
                    # call is laned, guarded, dispatched and answered like any other.
                    final_msg, finish = auto_msg, "tool_calls"
                    break
                try:
                    # guarded: Stop is seen twice a second even while the provider sends nothing,
                    # a reply that runs past reply_max_seconds() is cut as a runaway, and a cut
                    # CLOSES the request so the gateway cancels the generation.
                    async for item in guarded(client.stream_chat(messages, tools=tools, temperature=0.1),
                                              stopping=lambda: runs.stop_requested(run_id)):
                        # Checked INSIDE the token loop, not only between steps: a plain question
                        # streams prose and never calls a tool, so a stop that was only checked at the
                        # two old checkpoints could not interrupt it at all — which is what "there is
                        # no way to stop it" meant.
                        if runs.stop_requested(run_id):
                            break
                        if item["type"] == "text":
                            buf.append(item["text"])
                            HISTORY.append_text(run_id, item["text"])
                            yield {"type": "delta", "text": item["text"], "step": step}
                        elif item["type"] == "message":
                            final_msg = item["message"]
                            finish = str(item.get("finish") or "")
                    break
                except BadToolArguments as exc:
                    # The provider rejected what the MODEL wrote, so this turn does not exist: no prose
                    # was streamed, no call was made, and the transcript is unchanged. Ending a 27-call
                    # investigation here — which is what used to happen — throws away every finding
                    # for a sampling accident. Tell the model instead, and let it send a smaller call.
                    arg_failures += 1
                    if arg_failures > lim["maxArgFailures"]:
                        # The tool channel is unusable, but the investigation is not: 37 calls and 16
                        # writes were on the case when this used to `raise`. Stop calling tools and take
                        # the wrap-up turn, which is exactly what a budget stop does.
                        provider_args_exhausted = True
                        note = (f"the provider could not parse the tool-call arguments the model wrote "
                                f"{lim['maxArgFailures']} turns running; no further tool calls will be made. "
                                f"Writing the report from what the run already established. Provider "
                                f"said: {str(exc)[:200]}")
                        HISTORY.append(run_id, {"kind": "warning", "text": note})
                        yield {"type": "warning", "message": note, "ids": []}
                        break
                    note = (f"the provider could not parse the tool-call arguments the model wrote "
                            f"(attempt {arg_failures} of {lim['maxArgFailures']}); nothing ran. Asked it to "
                            f"send a smaller call. Provider said: {str(exc)[:200]}")
                    HISTORY.append(run_id, {"kind": "warning", "text": note})
                    yield {"type": "warning", "message": note, "ids": []}
                    messages.append({"role": "user", "content": ARG_TOO_BIG})
                    retry_turn = True
                    break
                except ContextTooLong as exc:
                    # THE PROVIDER'S WINDOW IS THE REAL CEILING. Iris's estimate said there was room;
                    # the model's server said there was not, and it is right. Fold the transcript,
                    # drop this run's ceiling to below what was just refused so the between-step
                    # compaction fires earlier from now on, and re-send the SAME turn — nothing of it
                    # reached the transcript. This used to be the end of the run, reported as
                    # "openai HTTP 400 ... the assistant stops working after that".
                    ctx_tries += 1
                    context_recoveries += 1
                    base = _est_tokens(messages) + tools_tokens
                    if exc.requested and exc.requested > base:
                        # The provider said what it counted; the difference is the estimate's error,
                        # and every later comparison is corrected by it.
                        est_bias = exc.requested - base
                    est_now = base + est_bias
                    # The new ceiling: below the provider's OWN limit when it stated one — that is the
                    # exact figure, and it makes the between-step compaction fire before the next
                    # refusal instead of after it — else below what was just refused.
                    real = exc.limit if exc.limit else est_now
                    ceiling = max(MIN_CEILING, min(ceiling, int(real * CONTEXT_SHRINK)))
                    result_chars = min(result_chars, TOOL_RESULT_CHARS_SMALL)
                    row_chars = _row_chars(ceiling, result_chars)
                    # THE PART OF THE REQUEST A FOLD CANNOT REACH. The tool schemas are sent on every
                    # request and are not in `messages`, so once they are a large share of the window
                    # no amount of compacting the transcript can make it fit — measured on this very
                    # recovery, a fold that got the messages to 8,025 tokens still missed a 21,011
                    # ceiling, because 13,230 of it was schema. The descriptions are teaching, and on
                    # a window this size the teaching costs more than it is worth: trimmed to a
                    # sentence or two the same 58 tools measure ~10.3k. Tool NAMES and PARAMETERS are
                    # untouched, so nothing the model can call goes away — only the prose about when
                    # to call it. Once, and only when it actually helps.
                    if not tools_compact and tools_tokens > ceiling * TOOLS_SHARE_COMPACT:
                        small = tool_schemas(compact=True)
                        if not multi_agent:
                            small = _without_delegation(small)
                        saved = tools_tokens - len(orjson.dumps(small)) // 4
                        if saved > 0:
                            tools, tools_compact = small, True
                            tools_tokens -= saved
                            note = (f"the tool definitions alone were ~{tools_tokens + saved:,} tokens of a "
                                    f"~{ceiling:,}-token window, which no amount of folding can reduce — "
                                    f"their descriptions were shortened, freeing ~{saved:,} tokens. Every "
                                    f"tool and every parameter is still available.")
                            HISTORY.append(run_id, {"kind": "status", "text": note})
                            yield {"type": "status", "text": note, "toolsCompacted": saved}
                    messages, folded, elided, fits = _fit_context(
                        messages, ctx.actions, ceiling, overhead=tools_tokens + est_bias,
                        brief_chars=_brief_chars(ceiling), ledger=ledger)
                    if folded:
                        compactions += 1
                    exhausted = (ctx_tries > CONTEXT_RETRIES
                                 or (lim.get("enforced", 1) and context_recoveries > CONTEXT_RECOVERIES)
                                 or (not folded and not elided))
                    if exhausted:
                        note_ledger_writes()
                        # Folding is not enough: RESTART from the run's own record, the recovery the
                        # analyst would otherwise perform by hand with "continue" in a new turn.
                        reset = (_reset_transcript(messages, run_id, ledger)
                                 if resets < lim["maxResets"] else None)
                        if reset is not None and est(reset) < est_now:
                            messages = reset
                            resets += 1
                            ctx_tries = 0
                            re_arm()
                            note = (f"the provider refused the request because the conversation no longer "
                                    f"fits the model's context window (estimated ~{est_now:,} tokens) and "
                                    f"folding could not make it fit — restarted the conversation from this "
                                    f"run's own record (restart {resets}{_of(lim['maxResets'])}): every tool call "
                                    f"made, the findings so far, the verified event ids and everything "
                                    f"written to the case were carried over. Retrying the same turn.")
                            HISTORY.append(run_id, {"kind": "status", "text": note})
                            yield {"type": "status", "text": note, "reset": resets,
                                   "contextCeiling": ceiling, "compactions": compactions}
                            continue
                        raise AIError(
                            f"{exc}. Folding the transcript could not make it fit"
                            f"{'' if folded or elided else ' (nothing left to fold: the system prompt, the tool definitions and the objective alone are over the limit)'}"
                            f" — give the model a larger context window (n_ctx / max context) or continue "
                            f"in a new conversation. Everything written to the case so far is kept.") from exc
                    _tell_compacted(messages)
                    re_arm()
                    note = (f"the provider refused the request because the conversation no longer fits the "
                            f"model's context window (estimated ~{est_now:,} tokens). Folded {folded} earlier "
                            f"message(s) into a running brief"
                            + (f" and elided {elided} large tool result(s)" if elided else "")
                            + f"; this run now compacts at ~{ceiling:,} tokens. Retrying the same turn — "
                            f"the objective, the verified event ids and everything already written to the "
                            f"case were kept"
                            + (", and the assistant continues from where it was" if fits
                               else ". It may still not fit"))
                    # A RECOVERED fold is the mechanism working, not a failure — and it was the last
                    # line on screen when a run ended for an unrelated reason, which is what made the
                    # fold look like the cause. A fold that may still not fit stays a warning: that one
                    # genuinely may end the run.
                    kind = "warning" if not fits else "status"
                    HISTORY.append(run_id, {"kind": kind, "text": note})
                    yield {"type": kind, "message": note, "text": note, "ids": [],
                           "contextCeiling": ceiling, "compactions": compactions}
                    continue
                except ReplyCut as cut:
                    if cut.kind == "stop":
                        break                # the checkpoint below records the stop
                    cut_tries += 1
                    if cut_tries > 2:
                        raise AIError(f"{cut.why}, {cut_tries} times on one turn. Everything written to "
                                      f"the case so far is kept; send a follow-up in this conversation "
                                      f"to continue.") from cut
                    note = (f"{cut.why}; asking the model again (attempt {cut_tries} of 2) — nothing "
                            f"from the cut reply was acted on")
                    HISTORY.append(run_id, {"kind": "warning", "text": note})
                    yield {"type": "warning", "message": note, "ids": []}
                    if cut.kind == "runaway":
                        messages.append({"role": "user", "content": (
                            "Your previous reply ran for minutes without finishing and was cut off - "
                            "nothing in it was used. Do not reason at length: make the next tool call, "
                            "or write the answer, now.")})
                    continue
                except ProviderUnavailable as exc:
                    prov_tries += 1
                    if prov_tries > PROVIDER_RETRIES:
                        raise AIError(f"{exc} — gave up after {PROVIDER_RETRIES} retries. Everything "
                                      f"written to the case so far is kept; send a follow-up in this "
                                      f"conversation to continue from here once the provider is back.") from exc
                    delay = provider_delay(exc, prov_tries)
                    note = (f"the AI provider failed ({str(exc)[:200]}); retrying in {delay:.0f}s "
                            f"(attempt {prov_tries} of {PROVIDER_RETRIES}) — the run continues from where "
                            f"it was, nothing is lost")
                    HISTORY.append(run_id, {"kind": "warning", "text": note})
                    yield {"type": "warning", "message": note, "ids": [], "retry": prov_tries}
                    waited = 0.0
                    while waited < delay and not runs.stop_requested(run_id):
                        await asyncio.sleep(0.25)
                        waited += 0.25
                    if runs.stop_requested(run_id):
                        break
                    continue
            if provider_args_exhausted:
                reason = "tool_arguments"
                break
            if retry_turn:
                continue
            # CONSECUTIVE, not cumulative: the provider parsed this turn, so whatever went wrong before
            # was a sampling accident and not an escalating failure.
            arg_failures = 0
            if runs.stop_requested(run_id):
                answer = _join_report(report, final_msg.get("content") or "".join(buf))
                reason, state = "stopped", "stopped"
                break
            if not final_msg:
                final_msg = {"role": "assistant", "content": "".join(buf)}
            # The one place text-mode tool calls are turned into real ones, whatever client produced the
            # message. `textToolCalls*` are markers absorb_text_calls leaves behind, not part of the wire schema —
            # they must not be echoed back to the provider on the next turn.
            final_msg = absorb_text_calls(final_msg)
            parsed_text_call = bool(final_msg.pop("textToolCalls", False))
            unparsed_text_call = bool(final_msg.pop("textToolCallsUnparsed", False))
            if parsed_text_call and not text_mode:
                text_mode = True
                note = ("this provider is not returning native tool calls — the model wrote the call out as "
                        "text and Iris parsed it. Results may be less reliable; a model with proper "
                        "tool-calling support is strongly preferred.")
                HISTORY.append(run_id, {"kind": "warning", "text": note})
                yield {"type": "warning", "message": note, "ids": []}
            if unparsed_text_call:
                note = ("the model emitted tool-call markup that could not be parsed into a real call; it was "
                        "removed from the transcript. Ask it to use the tools directly.")
                HISTORY.append(run_id, {"kind": "warning", "text": note})
                yield {"type": "warning", "message": note, "ids": []}
            messages.append(final_msg)

            calls = final_msg.get("tool_calls") or []
            # Did this turn say anything alongside its calls? Read before the back-fill below, which
            # only moves the same text into the transcript.
            turn_said = bool(("".join(buf) or str(final_msg.get("content") or "")).strip())
            # NARRATION THAT NEVER STREAMED. The transcript's prose comes only from `text` deltas, and a
            # provider is perfectly entitled to return the turn's content in the assembled message and
            # stream no deltas at all — the wrap-up turn below already guards exactly that case, with
            # the note explaining why. The main loop did not, so on such a provider every line the model
            # wrote ALONGSIDE its tool calls was dropped on the floor and the run read as a column of
            # silent calls. Back-filled only when the deltas carried nothing, so a streaming provider is
            # untouched, and before the tool entries of this turn are appended, so it keeps its place in
            # front of the calls it is about.
            if calls and not buf:
                said = str(final_msg.get("content") or "").strip()
                if said:
                    HISTORY.append_text(run_id, said)
                    yield {"type": "delta", "text": said, "step": step}
            if calls:
                partial_answer = ""     # the prose before a call was narration, not the report
                turns_alone += 1        # reset below when a delegation actually RUNS
            if not calls:
                piece = final_msg.get("content") or "".join(buf)
                # A REPLY CUT OFF AT THE OUTPUT LIMIT IS NOT THE REPORT. finish_reason 'length' with no
                # call in it means the model was still writing; ask it to go on and join the pieces.
                if (finish == "length" and output_continues < lim["maxOutputContinues"]
                        and not runs.stop_requested(run_id)):
                    output_continues += 1
                    partial_answer += piece
                    messages.append({"role": "user", "content": CONTINUE_OUTPUT})
                    note = (f"the model's reply was cut off at its output limit — asked it to continue "
                            f"from where it stopped ({output_continues} of {lim['maxOutputContinues']})")
                    HISTORY.append(run_id, {"kind": "status", "text": note})
                    yield {"type": "status", "text": note, "outputContinue": output_continues}
                    continue
                if partial_answer and piece.strip().upper() == "DONE":
                    piece = ""
                said = partial_answer + piece
                answer = _join_report(report, said)
                partial_answer = ""
                # THE CASE IS THE POINT. A run that investigated and wrote nothing down leaves the
                # analyst to re-key every finding by hand — reported as "didn't interact with the case
                # at all when it should, that include everything in the case from the timeline to
                # iocs". So once, before letting it finish, ask. It is a prompt and not a forced write:
                # the model may answer "nothing here warrants recording", which for a plain question is
                # the right answer, and inventing a finding to have something to file would be worse
                # than filing nothing. Only when there IS a case (writes refuse while pending) and the
                # run did real work (DOCUMENT_MIN_CALLS).
                # LEADS FIRST. The run is about to say it is finished; the ledger knows whether it
                # is. Everything in the DOCUMENT_CHECK guard below applies for the same reasons —
                # only a real investigation, only with room to pay for the turn, never over a stop —
                # and the one extra condition is that there is actually something worth naming.
                if (lead_checks < MAX_LEAD_CHECKS and tool_calls >= DOCUMENT_MIN_CALLS
                        and not runs.stop_requested(run_id)
                        and elapsed() < lim["maxSeconds"] and step < lim["maxSteps"]
                        and est() < ceiling):
                    strong = [l for l in ledger.open_leads() if l.weight >= LEAD_WEIGHT_FLOOR]
                    if strong:
                        report = answer
                        lead_checks += 1
                        shown = strong[:LEAD_SHOW]
                        body = "\n".join(f"  {i + 1}. {l.line()}" for i, l in enumerate(shown))
                        if len(strong) > len(shown):
                            body += f"\n  … and {len(strong) - len(shown)} more."
                        messages.append({"role": "user",
                                         "content": LEADS_OPEN.format(n=len(strong), leads=body)})
                        note = (f"{len(strong)} lead(s) from this investigation have not been followed "
                                f"— asking the assistant to follow them or rule them out")
                        HISTORY.append(run_id, {"kind": "status", "text": note})
                        yield {"type": "status", "text": note, "openLeads": len(strong)}
                        continue
                if (not documented and ctx.writes == 0 and tool_calls >= DOCUMENT_MIN_CALLS
                        and not runs.stop_requested(run_id)
                        and elapsed() < lim["maxSeconds"] and step < lim["maxSteps"]
                        # ...and only if there is room to pay for the turn. A run at its context
                        # ceiling that is handed one more user message compacts or stops on the
                        # budget, and the report it had ALREADY WRITTEN is replaced by whatever
                        # the wrap-up manages. Losing the answer to ask for a write-up is a much
                        # worse trade than finishing with an unwritten case.
                        and est() < ceiling):
                    report = answer
                    documented = True
                    document_checks += 1
                    # ...naming what the ledger saw come back with hits, so the write-up can be
                    # specific rather than "you wrote nothing" (which is answered with more reading).
                    body, strong = _findings_block(ledger)
                    tail = ""
                    if strong and not wrapup_listed:
                        wrapup_listed = True
                        for f in strong:
                            f.nudged = True
                        tail = UNRECORDED_TAIL.format(findings=body)
                    messages.append({"role": "user", "content": DOCUMENT_CHECK.format(case=_case_line(store)) + tail})
                    note = ("nothing recorded in the case yet — asking the assistant to write up what it found"
                            + ("" if _case_open(store) else " (and to create the case first)"))
                    HISTORY.append(run_id, {"kind": "status", "text": note})
                    yield {"type": "status", "text": note, "documentCheck": True}
                    continue
                # THE FULL SUMMARY AT THE END. A run that recorded as it went has events, a timeline
                # and indicators on the case — and no narrative tying them together. Once, ask for the
                # summary note (and the case summary) before the report. Skipped when a note already
                # exists, because that is what "an equivalent summary" looks like on the case.
                if (not summarised and ctx.writes > 0 and tool_calls >= DOCUMENT_MIN_CALLS
                        and not _has_summary(ctx.actions)
                        and not runs.stop_requested(run_id)
                        and elapsed() < lim["maxSeconds"] and step < lim["maxSteps"]
                        and est() < ceiling):
                    report = answer
                    summarised = True
                    summary_checks += 1
                    body, strong = _findings_block(ledger)
                    tail = ""
                    if strong and not wrapup_listed:
                        wrapup_listed = True
                        for f in strong:
                            f.nudged = True
                        tail = UNRECORDED_TAIL.format(findings=body)
                    messages.append({"role": "user", "content": SUMMARY_CHECK + tail})
                    note = "findings were recorded as the run went — asking the assistant for the case summary"
                    HISTORY.append(run_id, {"kind": "status", "text": note})
                    yield {"type": "status", "text": note, "summaryCheck": True}
                    continue
                # FOUND, NOT ON THE CASE, AND NEITHER CHECK ABOVE APPLIED (the summary is written, or
                # the run wrote plenty and the ledger still holds things with hits nobody named). Once:
                # name them, and let the model record each or dismiss it in a line. A PROMPT, never a
                # write by Iris — an indicator invented to fill a gap is the worst outcome here.
                body, strong = _findings_block(ledger)
                if (strong and not wrapup_listed and tool_calls >= DOCUMENT_MIN_CALLS
                        and not runs.stop_requested(run_id)
                        and elapsed() < lim["maxSeconds"] and step < lim["maxSteps"]
                        and est() < ceiling):
                    report = answer
                    wrapup_listed = True
                    for f in strong:
                        f.nudged = True
                    messages.append({"role": "user", "content": RECORD_BEFORE_FINISH.format(findings=body)})
                    note = (f"{len(strong)} finding(s) came back with evidence and are not on the case — "
                            f"asking the assistant to record them or rule them out before it finishes")
                    HISTORY.append(run_id, {"kind": "status", "text": note})
                    yield {"type": "status", "text": note, "recordCheck": len(strong)}
                    continue
                # AN EMPTY TURN IS HOW THE LOOP KNOWS THE MODEL IS FINISHED — and a model handed a
                # freshly folded transcript answered "No summary note exists yet. Let me write one and
                # update the case:" with no call attached. That half-sentence became the final report
                # and the summary note was never written. Ask for the call; past the bound, take the
                # wrap-up turn so the analyst gets a real report rather than the fragment.
                if _promises_action(said) and not runs.stop_requested(run_id):
                    if continue_nudges < lim["maxContinueNudges"]:
                        continue_nudges += 1
                        messages.append({"role": "user", "content": CONTINUE_WORK})
                        note = ("the assistant described a tool call and did not make it — asked it to "
                                f"make the call or say the work is finished (nudge {continue_nudges} of "
                                f"{lim['maxContinueNudges']})")
                        HISTORY.append(run_id, {"kind": "status", "text": note})
                        yield {"type": "status", "text": note, "continueNudge": continue_nudges}
                        continue
                    reason = "unfinished"
                    break
                reason = "complete"
                break

            # THE LOOP GUARD sees every call of this turn: the per-turn cap counts from here, and once
            # it trips mid-turn the remaining calls are refused (never skipped — every tool_call must
            # be answered or the provider rejects the transcript) and the run goes to the wrap-up.
            # It also sees what the turn SAID. A turn that narrates "I'm hitting a loop, let me try a
            # different approach" and then sends a call that is refused again is the reported symptom,
            # and it is invisible to the call-shape rules when the repeated turns call different tools.
            # The prose is taken from the assembled message with the deltas as the fallback, exactly as
            # the back-fill above does, so a provider that streams no deltas is read too.
            guard.begin_turn(str(final_msg.get("content") or "") or "".join(buf))
            # LANES. A turn's tool calls used to run one after another, however many the model asked
            # for in one reply — so four independent counts over an 11 M-event pool cost four times
            # one search, in series, while the analyst watched a single spinner. They are independent
            # questions about a pool that is not changing, so consecutive READS now run AT THE SAME
            # TIME, up to `max_parallel` (settings.ai.agents).
            #
            # A WRITE is a barrier and runs alone, in the position the model emitted it:
            #   * two writes would race on case.json, on `ctx.writes` and on `ctx.actions` — and the
            #     undo list has to record them in the order they were asked for, or "revert" replays
            #     a different investigation;
            #   * `ctx.record` CLEARS the read cache, because a write can change what a read returns,
            #     so a read running alongside a write would answer about a case that no longer exists.
            # Reads are never hoisted past a write either: the lanes preserve emitted order exactly.
            #
            # What stays strictly in EMITTED order regardless of who finishes first: the tool messages
            # appended to the transcript (a provider matches them to its own tool_calls), the guard's
            # view of the turn, and the barren/record streak counters. Only the waiting overlaps.
            for lane in _lanes(calls, max_parallel):
                if runs.stop_requested(run_id):
                    break
                lane_no += 1
                prepared: list[dict[str, Any]] = []
                for call in lane:
                    fn = call.get("function") or {}
                    name = str(fn.get("name") or "")
                    raw_args = fn.get("arguments") or "{}"
                    # A local model writing a long call is the common failure here, and it fails in one
                    # of two ways: the reply is cut off mid-string at the token limit, or a quote/newline
                    # inside a long string was never escaped. Both used to refuse the whole call, which
                    # cost the run a turn and the analyst the write. Try strict JSON, then the mechanical
                    # repair in ai/argrepair.py — and if the repair DROPPED anything, say so loudly:
                    # a write that quietly lands nine of ten links is the silent-omission bug.
                    writes = bool(getattr(REGISTRY.get(name), "writes", False))
                    repairs: list[str] = []
                    parse_err = ""
                    blocked_write = False
                    try:
                        args = orjson.loads(raw_args) if raw_args.strip() else {}
                        if not isinstance(args, dict):
                            raise ValueError("arguments were not a JSON object")
                    except (orjson.JSONDecodeError, ValueError) as exc:
                        fixed, repairs = repair_arguments(raw_args)
                        if fixed is None:
                            args, repairs = {}, []
                            parse_err = _bad_args_message(exc, finish)
                        else:
                            args = fixed
                    # A SALVAGED WRITE IS NOT A WRITE. `argrepair` closes a cut-off blob by dropping the
                    # incomplete trailing element, which is a reasonable trade for a read — the model can
                    # see what came back and ask again. For a write it is the silent-omission bug: an
                    # add_note whose `text` survived and whose trailing `citedEventIds` did not would land
                    # on the analyst's case as a finding with no evidence behind it. On the run this was
                    # written for, the salvage happened to come out `{}` and the schema check refused it —
                    # that was luck. Refuse it here instead, before the handler exists to be called.
                    if writes and any("CUT OFF" in r for r in repairs):
                        blocked_write = True
                        args, repairs = {}, []
                        parse_err = ("your arguments were CUT OFF before they finished, and this tool WRITES "
                                     "to the case — the call was refused whole rather than run with the "
                                     "missing part guessed at. NOTHING was changed. Send it again smaller: "
                                     "split a long `links` / `eventIds` / note into several calls and keep "
                                     "prose short.")
                    tool_calls += 1
                    call_id = str(call.get("id") or f"{run_id}-c{tool_calls}")
                    # Stamped INTO the assistant message too (it is the same dict — `final_msg` is already
                    # on the transcript), so the tool result below answers an id the provider can match. A
                    # tool message whose `tool_call_id` names no call in the preceding assistant turn is
                    # rejected outright by an OpenAI-shaped API.
                    call["id"] = call_id
                    entry: dict[str, Any] = {"id": call_id, "name": name, "args": args, "writes": writes,
                                             "repairs": repairs, "run": False, "ok": False,
                                             "result": "", "took": 0, "body": "", "t0": 0.0,
                                             "blocked": blocked_write, "lane": len(lane),
                                             "laneId": lane_no}
                    if parse_err:
                        guard.skip()
                        entry["result"] = parse_err
                    else:
                        # An identical call on its third attempt, an identical successful write, a ninth
                        # page of one query or a 25th call in one turn is refused HERE, before the handler
                        # exists to be called, with a message that says what to do instead.
                        refusal = guard.admit(name, args, writes)
                        if refusal:
                            entry["result"] = refusal + _earlier_answer(ctx, name, args, writes)
                        else:
                            entry["run"] = True
                    # The guard stages one decision at a time and `observe` consumes it. A lane admits
                    # several before any of them runs, so each decision is carried on its own call.
                    entry["pending"] = guard.take_pending()
                    prepared.append(entry)

                # THE ANNOUNCEMENT COMES FIRST, then the cards it announces. Nothing above this point
                # has been shown to the analyst — parsing and the guard's decision are silent — so the
                # lane can say what it is about to do before it does it. The analyst has to be able to
                # SEE that two things are in flight; several spinners at once is the live signal, and
                # this line is the one that survives into the persisted transcript, so a reloaded
                # conversation says it too.
                runnable = [e for e in prepared if e["run"]]
                if len(runnable) > 1:
                    note = (f"{len(runnable)} tools running in parallel: "
                            + ", ".join(e["name"] for e in runnable))
                    HISTORY.append(run_id, {"kind": "status", "text": note})
                    yield {"type": "status", "text": note, "parallel": len(runnable)}
                for entry in prepared:
                    HISTORY.append(run_id, {"kind": "tool", "id": entry["id"], "name": entry["name"],
                                            "args": entry["args"], "writes": entry["writes"],
                                            "lane": entry["lane"], "laneId": entry["laneId"]})
                    # The STAMPED id, not the provider's: one that omits the id (or repeats one) made
                    # every live tool_call carry `id: null`, so the panel matched the RESULT against the
                    # first null-id card and the rest span forever. The persisted transcript already
                    # used the stamped id; the stream uses the same one, so live and reloaded agree.
                    yield {"type": "tool_call", "id": entry["id"], "name": entry["name"],
                           "arguments": entry["args"], "step": step, "lane": entry["lane"],
                           "laneId": entry["laneId"]}
                    if entry["blocked"]:
                        note = (f"the model's arguments for {entry['name']} were CUT OFF mid-value (the "
                                f"reply hit its token limit). {entry['name']} writes to the case, so the "
                                f"call was refused whole rather than repaired — the write was blocked and "
                                f"nothing was changed. The assistant was asked to send a smaller call.")
                        HISTORY.append(run_id, {"kind": "warning", "text": note})
                        yield {"type": "warning", "message": note, "ids": []}
                    elif entry["repairs"]:
                        note = (f"the model's arguments for {entry['name']} were not valid JSON and were "
                                f"repaired before the call: {'; '.join(entry['repairs'])}. Check what this "
                                f"{'wrote to the case' if entry['writes'] else 'returned'}.")
                        HISTORY.append(run_id, {"kind": "warning", "text": note})
                        yield {"type": "warning", "message": note, "ids": []}
                # Refusals next: they answer instantly, and holding them back until the lane's real
                # work lands would make a refused call look like it was running all that time.
                for entry in prepared:
                    if not entry["run"]:
                        for ev in _finish_call(run_id, entry, _clip_for(entry["name"], result_chars, row_chars)):
                            yield ev
                tasks: dict[Any, dict[str, Any]] = {}
                for entry in runnable:
                    entry["t0"] = time.perf_counter()
                    tasks[asyncio.ensure_future(_run_tool(entry["name"], entry["args"], ctx,
                                                          _clip_for(entry["name"], result_chars, row_chars)))] = entry
                waiting = set(tasks)
                # WHILE A LANE IS IN FLIGHT, SAY WHAT THE WORKER AGENTS ARE DOING.
                # `delegate_investigation` runs several agents inside ONE tool call, on a worker
                # thread, so it cannot reach this generator or the live bus itself (an asyncio queue
                # touched off the loop is a data race). It records progress into a thread-safe
                # registry instead and this is the one place that is both on the event loop and
                # already waiting: the wait gains a timeout purely so it can drain that registry.
                # FIRST_COMPLETED still returns the instant a call lands, so nothing is slowed down.
                # Start and finish are reported per agent as they happen; the calls in between are
                # rolled into ONE line every few seconds, because thirty "agent A called
                # count_events" rows is exactly the transcript noise this panel keeps deleting.
                # PER-AGENT PROGRESS, PATCHED IN PLACE. The calls in between used to be rolled into one combined
                # "agents working: A (3 calls), B (2 calls)" line that the roster then DROPPED, so a row said
                # "working" and nothing else for the whole delegation - which is most of what the analyst meant
                # by not being able to see the agents work. Each agent's own line now says how many calls it has
                # made and which tool it is on, refreshed every AGENT_TICK; `HISTORY.agent_progress` updates that
                # ONE line rather than appending, so a two-minute delegation costs three transcript entries.
                agent_calls: dict[str, int] = {}
                agent_tool: dict[str, str] = {}
                agent_said: dict[str, str] = {}     # the agent's own latest narration line
                agent_model: dict[str, str] = {}    # which provider model each agent runs on
                agent_dirty: set[str] = set()
                said_at = time.monotonic()
                while waiting:
                    done, waiting = await asyncio.wait(waiting, timeout=AGENT_POLL,
                                                       return_when=asyncio.FIRST_COMPLETED)
                    for ev in subagents.drain(run_id):
                        phase = str(ev.get("phase") or "")
                        who = str(ev.get("agent") or "agent")
                        if phase == "call":
                            agent_calls[who] = agent_calls.get(who, 0) + 1
                            agent_tool[who] = str(ev.get("tool") or "")
                            agent_dirty.add(who)
                            continue
                        if phase == "say":
                            # WHAT THE AGENT IS DOING, in its own words. A count of calls says an agent
                            # is busy; this says what it has found and what it is checking next.
                            agent_said[who] = _s(ev.get("text"), 300)
                            agent_dirty.add(who)
                            continue
                        if phase == "start":
                            task = _s(ev.get("objective"), 400)
                            model = str(ev.get("model") or "")
                            # WHICH MODEL. On a pool the agents run on different models, and a shallow
                            # report from the smaller one reads very differently once that is known.
                            on = f" on {capacity.short_name(model)}" if model else ""
                            agent_model[who] = on
                            line = f"agent {who} started{on}: {_s(task, 160)}"
                            HISTORY.append(run_id, {"kind": "status", "text": line, "agent": who,
                                                    "phase": phase, "task": task, "model": model})
                            yield {"type": "status", "text": line, "agent": who, "phase": phase,
                                   "task": task, "model": model}
                            continue
                        ended = _s(ev.get("stopped"), 120)
                        line = (f"agent {who} finished{agent_model.get(who, '')} — {int(ev.get('calls') or 0)} tool calls in "
                                f"{int(ev.get('tookMs') or 0) / 1000:.1f}s"
                                + (f" ({ended})" if ended else ""))
                        agent_dirty.discard(who)
                        HISTORY.agent_progress(run_id, who, line, phase="end", said=agent_said.get(who, ""))
                        yield {"type": "status", "text": line, "agent": who, "phase": "end",
                               "said": agent_said.get(who, "")}
                    if agent_dirty and time.monotonic() - said_at >= AGENT_TICK:
                        said_at = time.monotonic()
                        for who in sorted(agent_dirty):
                            n = agent_calls.get(who, 0)
                            line = (f"agent {who} working — {n} call{'s' if n != 1 else ''} so far"
                                    + (f", on {agent_tool[who]}" if agent_tool.get(who) else ""))
                            said = agent_said.get(who, "")
                            HISTORY.agent_progress(run_id, who, line, phase="call", said=said)
                            yield {"type": "status", "text": line, "agent": who, "phase": "call", "said": said}
                        agent_dirty.clear()
                    for task in done:
                        entry = tasks[task]
                        try:
                            entry["ok"], entry["result"] = task.result()
                        except Exception as exc:  # noqa: BLE001 — a lane sibling must still be reported
                            entry["ok"], entry["result"] = False, f"{type(exc).__name__}: {exc}"
                        entry["took"] = int((time.perf_counter() - entry["t0"]) * 1000)
                        # Streamed the moment it lands, out of order on purpose: the card was appended
                        # in emitted order and is PATCHED in place by id, so one result arriving while
                        # its neighbour still spins is exactly what the analyst should see.
                        for ev in _finish_call(run_id, entry, _clip_for(entry["name"], result_chars, row_chars)):
                            yield ev
                # ...and everything the RUN's own state depends on, strictly in emitted order.
                for entry in prepared:
                    messages.append({"role": "tool", "tool_call_id": entry["id"],
                                     "name": entry["name"], "content": entry["body"]})
                    # ONE judgement of "did this move the investigation", shared by the guard's streaks and
                    # the check-in's — two implementations would eventually disagree about a result.
                    productive = guard.observe(entry["ok"], entry["result"], pending=entry["pending"])
                    # The ledger sees every finished call, in emitted order, exactly once. It is fed
                    # HERE rather than in `_run_tool` for one reason: this is the point at which the
                    # run's own state is updated, and a call whose result was streamed but whose
                    # effect on the run has not been applied yet is not a call the model can be told
                    # it has already made.
                    if entry["name"] == "checkpoint":
                        # Bookkeeping, not a question: it neither moves the investigation (so it
                        # cannot reset the barren streak a looping run is caught by) nor belongs in
                        # ALREADY ASKED, and its own record is `ledger.checkpoints`.
                        pass
                    else:
                        ledger.observe(entry["name"], entry["args"], entry["ok"], entry["result"],
                                       step=step, productive=productive,
                                       state=readcache.state_token(entry["name"], entry["args"]))
                        barren = 0 if productive else barren + 1
                    if entry["writes"] and entry["ok"]:
                        productive_since_write = 0
                    elif productive and not entry["writes"]:
                        productive_since_write += 1
                    if (entry["name"] == "delegate_investigation" and entry["ok"]
                            and isinstance(entry["result"], dict)):
                        # A delegation that RAN - the model's own or the planned one. A refused one
                        # does not count: the lead is still alone and the split is still owed.
                        delegations += 1
                        turns_alone = 0
                        solo_turns = 0
                        if entry["result"].get("providerSerialised"):
                            # no more automatic splits this run: each would cost the same again
                            auto_delegate_on = False
                        if entry["result"].get("providerSerialised") and not serial_warned:
                            # SAID ONCE, IN WORDS THE ANALYST CAN ACT ON. Three agents "working" on a
                            # provider with one inference slot are three agents QUEUING, and nothing
                            # on screen can show that - only the measured overlap can.
                            serial_warned = True
                            note = (f"the agents were dispatched together but your AI provider served "
                                    f"them one at a time (two agents were receiving tokens at the same "
                                    f"moment only {float(entry['result'].get('agentOverlap') or 0):.0%} "
                                    f"of the time). To make agents genuinely "
                                    f"parallel, give the provider more than one inference slot — "
                                    f"llama.cpp: start the server with --parallel 3 (-np 3); vLLM, "
                                    f"Ollama with OLLAMA_NUM_PARALLEL, and hosted APIs do this already. "
                                    f"Until then delegation keeps the evidence out of the assistant's "
                                    f"context but saves no time; Settings → AI assistant → "
                                    f"Delegate automatically turns it off.")
                            HISTORY.append(run_id, {"kind": "status", "text": note})
                            yield {"type": "status", "text": note, "providerSerialised": True}
                    action = (entry["result"].get("action")
                              if (entry["ok"] and isinstance(entry["result"], dict)) else None)
                    if action:
                        HISTORY.note_action(run_id, action)
                        yield {"type": "write", "action": action}
            # KEEP MORE THAN ONE THING WORKING.
            # The lanes and the worker agents are both already there; what neither can do is make the
            # model ASK for concurrency. A run that emits one read per turn gets exactly the serial
            # behaviour the feature exists to remove, and the analyst watches one spinner at a time.
            # The threshold is deliberately high and the nudge is deliberately soft: a chain of
            # DEPENDENT reads (search, then read those ids, then pivot on what they said) is correct
            # work and must not be pushed into a fan-out it cannot form. So it fires only after
            # PARALLEL_STREAK consecutive single-read turns, at most twice, and it asks — it does not
            # instruct — for the independent reads to go together or for a delegation.
            if len(calls) == 1 and not any(bool(getattr(REGISTRY.get(
                    str((c.get("function") or {}).get("name") or "")), "writes", False)) for c in calls):
                solo_turns += 1
            else:
                solo_turns = 0
            # ...and NOT while the run is looping. A model whose calls are being refused is about to be
            # handed a recovery plan, and "you could have run those reads in parallel" is advice about
            # the SHAPE of work that is not happening — two user messages in one turn, one of them
            # irrelevant, competing for the attention of the model least able to spare it.
            # With one call at a time and no agents there is nothing to point out: the nudge would
            # advertise machinery the analyst switched off.
            if (solo_turns >= PARALLEL_STREAK and parallel_nudges < MAX_PARALLEL_NUDGES
                    and (multi_agent or max_parallel > 1)
                    and not guard.tripped and not guard.needs_recovery() and not guard.repeat_streak
                    and not runs.stop_requested(run_id) and est() < ceiling):
                parallel_nudges += 1
                solo_turns = 0
                messages.append({"role": "user", "content": (
                    PARALLEL_NUDGE.format(n=PARALLEL_STREAK, agents=subagents.max_agents(max_parallel))
                    if multi_agent else PARALLEL_NUDGE_SOLO.format(n=PARALLEL_STREAK))})
                note = (f"{PARALLEL_STREAK} turns in a row with a single read — reminded the assistant "
                        f"that independent reads run together"
                        + (" and that it can delegate" if multi_agent else ""))
                HISTORY.append(run_id, {"kind": "status", "text": note})
                yield {"type": "status", "text": note, "parallelNudge": parallel_nudges}

            # SILENT WORK IS WORK NOBODY CAN FOLLOW. The narration line is the commentary the analyst
            # reads while the run happens and the outline the finished trail is summarised by; a run
            # of tool turns with no line is a column of cards with nothing saying what was found or
            # why the next call was made. A silent WRITE counts at once (it changed the case); reads
            # after NARRATE_STREAK in a row. Bounded, and never while the guard is recovering a loop.
            if calls:
                wrote = any(bool(getattr(REGISTRY.get(str((c.get("function") or {}).get("name") or "")),
                                         "writes", False)) for c in calls)
                silent_turns = 0 if turn_said else silent_turns + (NARRATE_STREAK if wrote else 1)
                if (silent_turns >= NARRATE_STREAK and narrate_nudges < MAX_NARRATE_NUDGES
                        and not guard.tripped and not guard.needs_recovery()
                        and not runs.stop_requested(run_id) and est() < ceiling):
                    narrate_nudges += 1
                    silent_turns = 0
                    messages.append({"role": "user", "content": NARRATE_NUDGE})
                    note = "tool calls went out with no commentary — asked the assistant to narrate its steps"
                    HISTORY.append(run_id, {"kind": "status", "text": note})
                    yield {"type": "status", "text": note, "narrateNudge": narrate_nudges}

            # RECOVERY BEFORE ENDING. The guard has seen enough to know this run is looping, and the
            # analyst's instruction was not "stop it sooner" but *"have the model be able to recover
            # and progress"*. A third identical refusal cannot do that: the model has already read two
            # and answered them with a sentence about trying a different approach. So it is handed a
            # PLAN as an ordinary user turn — what did not run, what it has already called, what it has
            # NOT, and one instruction with three acceptable answers, one of which is the report.
            #
            # `recovered()` then clears the STREAKS so the plan gets a real chance, and nothing else:
            # the identical call stays refused (the plan asks for a different one, and letting the
            # repeated call through would make the plan a reset button) and the fuse shortens, so an
            # ignored plan costs the run less than the one before it.
            if (not guard.tripped and guard.needs_recovery() and not runs.stop_requested(run_id)
                    # ...and only with room to pay for the turn. A run at its ceiling that is handed
                    # one more user message compacts or stops on the budget, which is the same trade
                    # DOCUMENT_CHECK refuses to make: losing the report to ask for a re-plan is worse
                    # than letting the streaks end the run with what it has.
                    and est() < ceiling):
                plan = guard.recovery()          # counts the recovery and builds the body
                loop_recoveries = guard.recoveries
                guard.recovered()
                messages.append({"role": "user", "content": LOOP_RECOVERY.format(state=plan)})
                note = (f"the assistant was repeating itself — handed it a recovery plan naming the "
                        f"calls it has not made (plan {loop_recoveries} of {MAX_LOOP_RECOVERIES})")
                HISTORY.append(run_id, {"kind": "status", "text": note})
                yield {"type": "status", "text": note, "loopRecovery": loop_recoveries}

            if (guard.tripped and loop_restarts < MAX_LOOP_RESTARTS
                    and not runs.stop_requested(run_id)):
                # THE TRIP IS NOT THE END OF THE WORK. Ending here forced a report that itself listed
                # what was still to do (2026-09-27). The loop is in the TRANSCRIPT - after a fold the
                # model kept re-sending the two calls it had made just before it - so the run is
                # restarted from its own record with those calls and their answers stated, and the
                # model carries on. Bounded; past MAX_LOOP_RESTARTS the report is asked for as before.
                note_ledger_writes()
                reset = _reset_transcript(messages, run_id, ledger)
                if reset is not None:
                    looped = guard.refused_calls()
                    reset.append({"role": "user", "content": _loop_restart_note(ctx, looped)})
                    messages = reset
                    loop_restarts += 1
                    why = guard.tripped
                    guard.restarted()
                    re_arm()
                    note = (f"the assistant was repeating itself ({why}) — restarted the conversation "
                            f"from this run's own record with those calls and their answers stated, so it "
                            f"can carry on with the work still open (loop restart {loop_restarts} of "
                            f"{MAX_LOOP_RESTARTS})")
                    HISTORY.append(run_id, {"kind": "status", "text": note})
                    yield {"type": "status", "text": note, "loopRestart": loop_restarts}
                    continue

            if guard.tripped:
                # A WARNING, never folded in the panel: the analyst should see that the run was ended
                # by Iris and why. The report still follows — `loop` takes the wrap-up turn below.
                note = (f"loop guard: {guard.tripped} — the run is being stopped and the assistant "
                        f"asked for its report. Press Continue to carry on from here with a different "
                        f"angle.")
                HISTORY.append(run_id, {"kind": "warning", "text": note})
                yield {"type": "warning", "message": note, "ids": [], "loop": guard.stats()}
                reason = "loop"
                break

        # ---- wrap-up: a budget stop still owes the analyst the report the work earned.
        # This is also where raw tool-call syntax used to reach the analyst: the final turn is asked for
        # with tool_choice:'none', so a model that still wants to act writes the call out as prose. It is
        # stripped here and reported as what it was — an attempted call after the budget ran out.
        # `tool_arguments` and `unfinished` are not budget stops: the run is being taken off the tool
        # channel because that channel is unusable, or because the model kept describing calls without
        # making them. Both still owe the analyst the report the work earned — which is the whole reason
        # this turn exists — so they route here too, with a prompt that does not claim a spent budget.
        if reason in ("max_steps", "timeout", "budget", "tool_arguments", "unfinished", "loop") and not runs.stop_requested(run_id):
            budget_stop = reason in ("max_steps", "timeout", "budget")
            # ...and with the LIMITS OFF there is no budget to have reached. `budget` is still reachable
            # there — it is the one ceiling that is a fact rather than a policy, the provider's context
            # window, once folding and restarting have both stopped buying room — so the note names
            # THAT instead. Saying "budget reached" to an analyst who switched the budget off is how
            # this was reported in the first place ("the assistant still stopped even with that toggle
            # set to off"), and it sends them looking for a setting that is not there.
            note = (("the model's context window is full and could not be freed — writing the final "
                     "report from what is established" if not lim.get("enforced", 1) else
                     f"budget reached ({reason}) — writing the final report") if budget_stop else
                    ("the provider could not parse the assistant's tool calls — writing the final report "
                     "from what it established" if reason == "tool_arguments" else
                     "the assistant was repeating itself — asking it for the final report" if reason == "loop" else
                     "the assistant kept describing calls without making them — asking it for the final "
                     "report"))
            HISTORY.append(run_id, {"kind": "status", "text": note})
            yield {"type": "status", "text": note}
            # `loop` gets its own prompt: the model has to be told WHY its calls stopped running, or the
            # report it writes apologises for a budget that was never reached.
            messages.append({"role": "user", "content": WRAP_UP if budget_stop else
                             (LOOP_STOP.format(why=guard.tripped) if reason == "loop" else REPORT_NOW)})
            pieces: list[str] = []
            for _n in range(int(lim["maxOutputContinues"]) + 1):
                buf = []
                wrap_msg: dict[str, Any] = {}
                wrap_finish = ""
                try:
                    async for item in guarded(client.stream_chat(messages, tools=None, temperature=0.1,
                                                                 tool_choice="none"),
                                              stopping=lambda: runs.stop_requested(run_id)):
                        if item["type"] == "text":
                            buf.append(item["text"])
                            HISTORY.append_text(run_id, item["text"])
                            yield {"type": "delta", "text": item["text"], "step": step}
                        elif item["type"] == "message":
                            wrap_msg = item["message"]
                            wrap_finish = str(item.get("finish") or "")
                except ReplyCut as cut:
                    # What the report had written before the cut is kept - it is the report. A stop
                    # ends here exactly as the old in-loop break did.
                    if cut.kind != "stop":
                        note = f"{cut.why}; the report below is what was written before the cut"
                        HISTORY.append(run_id, {"kind": "warning", "text": note})
                        yield {"type": "warning", "message": note, "ids": []}
                    wrap_finish = "stop"
                # The assembled message is the fallback, exactly as in the main loop. Collecting ONLY the
                # `text` deltas meant that a provider which streams no prose deltas — perfectly legal, the
                # client always yields the assembled `message` — produced an EMPTY report after a run had
                # spent its entire budget. That is the "it ran for ages and gave me no answer" case, and the
                # report the model actually wrote was sitting in the message the whole time.
                piece = "".join(buf) or str(wrap_msg.get("content") or "")
                if piece and not buf:
                    HISTORY.append_text(run_id, piece)       # deltas never carried it into the transcript
                    yield {"type": "delta", "text": piece, "step": step}
                if pieces and piece.strip().upper() == "DONE":
                    piece = ""
                pieces.append(piece)
                # The report itself can be cut off at the output limit — the same continuation as
                # in the main loop, or a budget stop hands the analyst half a report.
                if (wrap_finish != "length" or runs.stop_requested(run_id)
                        or _n >= lim["maxOutputContinues"]):
                    break
                messages.append({"role": "assistant", "content": piece})
                messages.append({"role": "user", "content": CONTINUE_OUTPUT})
                note = (f"the report was cut off at the model's output limit — asked it to continue "
                        f"from where it stopped ({_n + 1} of {lim['maxOutputContinues']})")
                HISTORY.append(run_id, {"kind": "status", "text": note})
                yield {"type": "status", "text": note, "outputContinue": _n + 1}
            wrapped = "".join(pieces)
            # A WRAP-UP THAT IS ONLY A TOOL CALL IS NO REPORT. Measured live twice in a row on the
            # analyst's gateway: the model answered the closed tool channel by writing a call out as
            # markup (create_case, then search_events), the markup was stripped, and the run ended
            # `done` with an EMPTY report after five minutes of work. It is asked once more, in words
            # that leave no room for another call; what it writes then is the report.
            if (parse_text_tool_calls(wrapped)[0].strip() == "" and not runs.stop_requested(run_id)):
                attempted = parse_text_tool_calls(wrapped)[1]
                # it was streamed into the record as if it were the report; take it back off
                HISTORY.retract_text(run_id, wrapped)
                messages.append({"role": "user", "content": WRAP_UP_NO_CALLS})
                note = ("the model answered the final turn with " + ("a tool call" if attempted else "nothing")
                        + " instead of a report — asked it once more for the report in prose")
                HISTORY.append(run_id, {"kind": "status", "text": note})
                yield {"type": "status", "text": note, "wrapRetry": True}
                buf = []
                wrap_msg = {}
                try:
                    async for item in guarded(client.stream_chat(messages, tools=None, temperature=0.0,
                                                                 tool_choice="none"),
                                              stopping=lambda: runs.stop_requested(run_id)):
                        if item["type"] == "text":
                            buf.append(item["text"])
                            HISTORY.append_text(run_id, item["text"])
                            yield {"type": "delta", "text": item["text"], "step": step}
                        elif item["type"] == "message":
                            wrap_msg = item["message"]
                except ReplyCut:
                    pass
                retry = "".join(buf) or str(wrap_msg.get("content") or "")
                if parse_text_tool_calls(retry)[0].strip():
                    wrapped = retry
            if not parse_text_tool_calls(wrapped)[0].strip() and not answer.strip():
                # STILL nothing: the analyst gets what the AGENTS established, labelled as exactly
                # that, rather than a finished run with a blank answer.
                fallback = _agent_reports(messages)
                if fallback:
                    wrapped = fallback
                    note = ("the model wrote no report; the answer below is what the worker agents "
                            "reported, unedited")
                    HISTORY.append(run_id, {"kind": "warning", "text": note})
                    yield {"type": "warning", "message": note, "ids": []}
            # never let an empty wrap-up erase what the run had already established - and a wrap-up
            # that is only call markup is empty once the markup is stripped
            if wrapped and (parse_text_tool_calls(wrapped)[0].strip() or not answer.strip()):
                answer = _join_report(report, wrapped)

        if has_tool_call_syntax(answer):
            answer, attempted = parse_text_tool_calls(answer)
            names = ", ".join(sorted({str((c.get("function") or {}).get("name") or "?") for c in attempted})) or "a tool"
            # The wrap-up turn is reached for reasons other than a spent budget now (`tool_arguments`,
            # `unfinished`), and telling the analyst a budget ran out when it did not is a false claim
            # about their run.
            note = (f"the model tried to call {names} "
                    + ("after its budget ran out" if reason in ("max_steps", "timeout", "budget")
                       else "in its final report")
                    + "; the call was NOT executed and its markup was removed from the report")
            HISTORY.append(run_id, {"kind": "warning", "text": note})
            yield {"type": "warning", "message": note, "ids": []}

        unverified = await asyncio.to_thread(unverified_citations, answer)
        if unverified:
            warn = ("these event ids in the answer do not exist in this workspace and must not be "
                    "trusted: " + ", ".join(unverified))
            HISTORY.append(run_id, {"kind": "warning", "text": warn})
            yield {"type": "warning", "message": warn, "ids": unverified}
        if answer:
            yield {"type": "answer", "text": answer}
        # THE FINAL SUMMARY IS POSTED TO THE CASE, BY IRIS IF NEED BE. SUMMARY_CHECK asks the model
        # for it once, and the model may decline, run out of window, or answer with the report and no
        # call — reported as "the final summary of the assistant doesn't get posted as a note". A run
        # that did real work and reached a report therefore has its report filed as the summary note
        # when no summary is on the case yet: cited with the verified ids in the report itself, else
        # with ids the run actually saw in its tool results. Never for a stopped run (the analyst
        # cut it off), never for a plain question (few calls, no writes, a short answer), and never
        # when the model already wrote one.
        if (state == "done" and answer and _case_open(store) and not _has_summary(ctx.actions)
                and tool_calls >= DOCUMENT_MIN_CALLS and len(answer) >= AUTO_SUMMARY_MIN_CHARS
                and not runs.stop_requested(run_id)):
            # the report itself, without the one-line reply to a closing check that follows it
            filed = report if len(report) >= AUTO_SUMMARY_MIN_CHARS and answer.startswith(report.strip()) else answer
            cited = [i for i in eventids.find(filed) if i not in unverified][:20]
            if not cited:
                seen: list[str] = []
                for m in messages:
                    if m.get("role") == "tool":
                        for i in eventids.find(str(m.get("content") or ""), cap=40):
                            if i not in seen and store.event(i) is not None:
                                seen.append(i)
                            if len(seen) >= 20:
                                break
                    if len(seen) >= 20:
                        break
                cited = seen
            ok, result = await _run_tool("add_note", {"text": filed, "kind": "summary",
                                                      "title": "Summary", "citedEventIds": cited}, ctx)
            if ok and isinstance(result, dict) and result.get("action"):
                HISTORY.note_action(run_id, result["action"])
                yield {"type": "write", "action": result["action"]}
                note = "the assistant did not file its summary in the case — Iris posted the final report as the case summary note"
                HISTORY.append(run_id, {"kind": "status", "text": note})
                yield {"type": "status", "text": note, "autoSummary": True}
            else:
                note = f"could not post the final report as the case summary note: {str(result)[:200]}"
                HISTORY.append(run_id, {"kind": "warning", "text": note})
                yield {"type": "warning", "message": note, "ids": []}
        persist_checkpoint()
        runs.finish(run_id, state, reason, step, tool_calls, answer, ctx.actions, unverified)
        yield {"type": "done", "runId": run_id, "threadId": thread_id or run_id,
               "parentId": parent_id, "reason": reason, "state": state, "steps": step,
               "toolCalls": tool_calls, "writes": ctx.writes, "actions": ctx.actions,
               "unverifiedCitations": unverified, "answer": answer, "elapsedSec": round(elapsed(), 1),
               "compactions": compactions, "cachedToolCalls": ctx.cache_hits, "textToolCalls": text_mode,
               # What the ledger knew at the end. `openLeads` is the honest measure of whether the
               # investigation finished or merely stopped, and it is reported whether or not the
               # nudge above ever fired.
               "ledger": ledger.counts(), "openLeads": len(ledger.open_leads()),
               # ...and what came back with hits that nothing on the case names (strong only)
               "unrecorded": len(ledger.unrecorded(FINDING_WEIGHT_FLOOR)),
               "contextCeiling": ceiling, "recordNudges": record_nudges, "resets": resets,
               "outputContinues": output_continues, "loopGuard": guard.stats()}
    except AIError as exc:
        error = _kept_note(str(exc), tool_calls, ctx.writes)
        persist_checkpoint()
        runs.finish(run_id, "error", "error", step, tool_calls, answer, ctx.actions, [], error)
        yield {"type": "error", "message": error, "actions": ctx.actions}
    except asyncio.CancelledError:
        persist_checkpoint()
        runs.finish(run_id, "stopped", "disconnected", step, tool_calls, answer, ctx.actions, [])
        raise
    except Exception as exc:  # noqa: BLE001 — never raise out of the stream
        error = _kept_note(f"investigation failed: {type(exc).__name__}: {exc}", tool_calls, ctx.writes)
        persist_checkpoint()
        runs.finish(run_id, "error", "error", step, tool_calls, answer, ctx.actions, [], error)
        yield {"type": "error", "message": error, "actions": ctx.actions}
    finally:
        # The worker agents' progress registry is drained by the dispatch loop while it waits; this is
        # the only thing that clears an entry nobody drained — a run that died mid-delegation, or a
        # caller that is not this loop at all (MCP). Bounded either way, so it is tidiness, not a leak.
        subagents.forget(run_id)


def _kept_note(error: str, tool_calls: int, writes: int) -> str:
    """A failed run is not a lost one: say what survives and how to go on.

    The follow-up is seeded with this run's transcript (ai/continuation.py carries an unfinished turn's
    calls AND its working notes), so "continue" resumes rather than restarting — which is what the
    analyst saw happen before.
    """
    if tool_calls == 0 and writes == 0:
        return error
    if "kept" in error and "follow-up" in error:
        return error
    return (f"{error} — the {tool_calls} tool call(s) already made and the {writes} change(s) written to "
            f"the case are kept; send a follow-up message in this conversation and the assistant "
            f"continues from where it stopped instead of starting over.")
