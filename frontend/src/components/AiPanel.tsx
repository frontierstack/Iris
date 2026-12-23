/**
 * The AI assistant panel: one free-text objective, a live conversation, and the history of every
 * conversation this workspace has had.
 *
 * THE SURFACE IS THE "MODERN AI ASSISTANT CHAT INTERFACE" TEMPLATE, transcribed — composition,
 * typography, shapes, sizes, spacing and interactions come from `.template-extract-ai/Assistant
 * Chat.dc.html`. What that buys, in the order it is read: a 58px header carrying a brand lozenge and
 * a serif wordmark; a CENTRED 792px thread column with 34px between messages; the objective as a
 * right-aligned BUBBLE with the 20/20/7/20 corner; THE ANSWER SET IN A SERIF at 19px/1.66, which is
 * the one thing that makes this read like a document rather than a console; an unnumbered,
 * collapsible steps card behind a 1px left rule; an artifact card for what the run changed; and a
 * 22px-radius composer pinned to the bottom of the scroller with a 34px round send button that
 * becomes a stop square while a run is live. The one deliberate deviation is COLOUR: every value in
 * `styles/ai-panel.css` is an Iris theme token, never the template's own hexes, so the panel belongs
 * to the same app as every other screen. Two places the product rules outrank the design and win:
 * the empty state offers NO canned suggestion pills (one free-text objective is a standing
 * instruction), and a WARNING is rendered outside the steps card and is never folded.
 *
 * There are deliberately NO suggested prompts. The analyst says what they want in their own words
 * ("trace everything to do with 45.83.140.22 and build me a case") and the agent carries it out with
 * the app's own tools.
 *
 * Four things this screen owes the analyst, all non-negotiable for an evidence tool:
 *   • the conversation SURVIVES a refresh, a tab switch and a server restart — it lives in
 *     `$IRIS_DATA_DIR/ai/history.json`, not in this component's state;
 *   • a Stop that actually stops the run server-side, reachable for the WHOLE duration of a run
 *     (it lives in the sticky composer, not in a metadata row that scrolls out of sight);
 *   • a visible, reversible record of everything the agent changed in the case; and
 *   • unresolved event ids called out, not buried.
 *
 * A CONVERSATION, NOT A SEQUENCE OF ONE-SHOTS. Typing into an open chat CONTINUES it: the follow-up
 * is a new run carrying `continueFrom`, so the server seeds it with what the earlier turns established
 * instead of re-investigating from scratch (the analyst's report was that asking it to continue made it
 * "redo the entire analysis"). The panel renders the whole thread — every turn, its answer and its
 * changes — because the run stays the unit of UNDO: "revert what it just did" has to mean one turn, and
 * a conversation-wide revert button would take back work the analyst kept.
 *
 * REJOINING A RUN. `POST /api/ai/investigate` now drives a background task and the SSE response is
 * only a live tail of it, so closing the panel or refreshing does not kill the investigation. The tab
 * that started a run reads it over SSE (per-token prose); any other tab, and this one after a refresh,
 * rejoins by POLLING `GET /api/ai/runs/{id}?since=<seq>`. Both write into the same
 * `AiTranscriptEntry[]`, so there is one renderer, not two.
 */
import { Component, Fragment, memo, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState,
         useSyncExternalStore, type ReactNode, type RefObject } from 'react';
import { flushSync } from 'react-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { ApiError, api } from '../api/client';
import type { AiAction, AiInvestigateRequest, AiRun, AiRunEvent, AiTranscriptEntry } from '../api/types';
import { qk, useSettings } from '../hooks/queries';
import { useEscape } from '../hooks/useEscape';
import { useFocusTrap } from '../hooks/useFocusTrap';
import { useToast } from '../hooks/useToast';
import { cx, errMsg } from '../utils/format';
import { renderMarkdown } from '../utils/markdown';
import { FloatingWindow } from './FloatingWindow';
import { PromptPicker } from './PromptPicker';
import { Icon } from './icons';
// The context, the `useAiPanel` hook and this type live in AiPanelContext.tsx, which is what the app
// imports. This module is loaded only when the panel is actually opened — see the note there.
import type { AiTarget } from './AiPanelContext';

const POLL_MS = 900;
/**
 * HOW STREAMED PROSE REACHES THE SCREEN.
 *
 * Tokens do not arrive evenly: a provider sends them in bursts, and the gaps between bursts are the
 * model thinking, the network, or Iris running a tool. Committing each burst as it lands — which a
 * fixed 90 ms timer effectively did — reproduces that shape exactly, so the report appeared as lumps
 * of a paragraph separated by stalls. That is what "very jumpy" is: the cadence of the wire, painted.
 *
 * So arrival is decoupled from painting. Deltas go into a buffer and one requestAnimationFrame loop
 * plays it out — and HOW MUCH it plays per frame is the part that was still wrong. The first cut
 * drained a fixed SHARE of the backlog per frame (`length * dt / 130`), which is an exponential decay:
 * a packet of five tokens went 3-2-2-1-1-1-1… characters a frame and then STOPPED until the next packet,
 * so the screen still pulsed with the wire, only rounded off. Reported as "skippy and not smooth".
 *
 * The loop is a JITTER BUFFER now, the way audio playback handles the same problem. It measures the
 * ARRIVAL rate over the recent window (`STREAM_RATE_WINDOW_MS`), runs a deliberate lag behind the
 * wire, and paints at that rate: a little under it while the backlog is still filling to the lag
 * (never below half, so a stall drains the last words rather than leaving them hanging), and over it
 * by whatever exceeds the lag, worked off across `STREAM_CATCHUP_MS` — so a burst plays out over a few
 * frames instead of landing at once, and the backlog is bounded whatever the wire does. Fractions of a
 * character carry between frames, so a slow model types at ITS rate rather than one whole character
 * per frame in spurts. Painting is on the frame clock, which is the only clock the screen has.
 *
 * The lag ADAPTS to the wire (`STREAM_LAG_MIN_MS` … `STREAM_LAG_MAX_MS`): a buffer can only absorb a
 * gap it is longer than, so it is sized from the largest gap between arrivals in the window. A
 * provider that streams per token pays the minimum; a gateway that coalesces 400 ms of tokens into one
 * packet pays ~500 ms once and then reads as a steady flow instead of a lump every 400 ms. Simulated
 * on that wire before shipping: 29 empty frames per 2.4 s down to 3.
 *
 * A frame is only affordable because the transcript around the growing paragraph does not re-render:
 * `Markdown`, `ToolCall` and `WorkLog` are all memoised, and the growing block itself is split by
 * `LiveMarkdown` so that only its unfinished tail is re-parsed. Take those away and this rate becomes a
 * stutter of a different kind.
 */
const STREAM_LAG_MIN_MS = 160;      // how far behind the wire the screen runs on a per-token stream
const STREAM_LAG_MAX_MS = 1200;     // and at most, however coarse the packets are
// ...raised from 600 on the third report of a skippy stream. A buffer can only absorb a gap it is
// LONGER than, and the lag is sized from the largest gap in the window (`1.2 * gap`), so a gateway
// that coalesces a second of tokens into one packet was clamped to 600 ms and still painted a lump
// every second. The window itself bounds this: gaps are measured inside STREAM_RATE_WINDOW_MS, so
// the lag can never exceed ~1.2x that, and a fine per-token stream still pays the MINIMUM — the cap
// only ever applies to a wire that has already been measured as coarse.
const STREAM_RATE_WINDOW_MS = 1200; // the window the arrival rate and the gaps are measured over
const STREAM_CATCHUP_MS = 1000;     // a backlog beyond the lag is worked off across this long (was 400: a surge)
const STREAM_DEFAULT_CPS = 180;     // characters per second assumed until there is a rate to measure
const EVENT_DRAIN_MS = 260;         // longest a tool card waits for the sentence that introduces it
const EVENT_DRAIN_MIN = 12;         // ...below which draining is a frame's work and not worth waiting

/**
 * DOCKED OR DETACHED, and the choice is remembered.
 *
 * The panel is a modal slide-over: it covers the right of the screen and an overlay takes every click
 * behind it. That is wrong for THIS panel specifically — the whole value of watching a run is reading
 * the evidence it cites while it works, and the docked panel makes that two alternating screens (open
 * the panel, read the answer, close it, find the event, open it again). Detached it is a window: put
 * it beside the search results, size it to the transcript, and the page underneath stays live.
 *
 * Same primitive as the raw log viewer (`FloatingWindow`), same storage-key convention, so the
 * geometry survives a close and a reload — re-arranging the window on every open is its own annoyance.
 */
const AI_DETACHED_KEY = 'iris.ai.detached';
const SP_KEY = 'iris.ai.systemPrompt';   // the composer's system-prompt choice; absent = the settings default

/**
 * THE TEMPLATE'S RIGHT-HAND CANVAS EXISTS ONLY WHERE THERE IS ROOM.
 *
 * The template puts a 470px panel on its own darker ground beside the thread; here that panel is the
 * conversation HISTORY. 470px of canvas next to 90px of thread is neither of them, so below this
 * width the history takes the panel instead — the same doctrine the tool rail was built on, and the
 * reason the number is a measurement rather than a breakpoint: 470 of canvas + 330 of readable
 * thread + the gutters.
 */
const CANVAS_MIN_CONTENT = 880;

/**
 * Which tools change the case. The PERSISTED transcript carries `writes` on every tool entry, but the
 * live `tool_call` SSE event does not, so the panel needs its own answer while a run is streaming —
 * and a write mislabelled as a read is exactly the distinction this screen exists to make. The real
 * set is fetched once from GET /api/ai/tools (that IS the registry); this literal is only the fallback
 * when that call fails, and it must stay in step with `writes=True` in backend/app/ai/tools.py.
 */
const WRITE_TOOLS = new Set([
  'create_case', 'update_case', 'activate_case',
  'add_events_to_case', 'remove_events_from_case', 'annotate_case_event', 'annotate_case_events',
  'add_ioc', 'update_ioc', 'delete_ioc',
  'add_note', 'update_note', 'delete_note',
  'add_graph_link', 'delete_graph_link', 'build_case_graph',
  'link_events', 'delete_event_link',
  'create_detection_rule', 'update_detection_rule', 'delete_detection_rule',
  'set_detection_rule_enabled', 'set_builtin_rule_params',
  'add_exclusion', 'delete_exclusion',
  'create_chart', 'delete_chart',
  // NOT preview_detection_rule: a dry run saves nothing and changes nothing on the case.
]);

function focusOf(t: AiTarget): string | undefined {
  if (t.scope === 'event' && t.id) return `event ${t.id}`;
  if (t.scope === 'cluster' && t.id) return `incident cluster ${t.id}${t.label ? ` (${t.label})` : ''}`;
  if (t.scope === 'selection' && t.eventIds?.length) return `a selection of ${t.eventIds.length} events: ${t.eventIds.slice(0, 20).join(', ')}`;
  if (t.scope === 'selection' && t.label) return t.label;
  return undefined;
}

/** One argument, rendered as a value rather than dumped: an array says what is in it and how many. */
function argValue(v: unknown): string {
  if (v === null || v === undefined || v === '') return '';
  if (Array.isArray(v)) {
    if (!v.length) return '';
    const head = v.slice(0, 6).map((x) => (typeof x === 'object' ? JSON.stringify(x) : String(x))).join(', ');
    return v.length > 6 ? `${head}, … (${v.length} in all)` : head;
  }
  if (typeof v === 'object') return JSON.stringify(v);
  return String(v);
}

/**
 * Arguments that are PROSE the model wrote for the analyst — a note body, a case summary, a link's
 * `why`. They are markdown, and flattening one into a single ellipsised line turned a note into
 * `## Indicators | value | kind | … |---|---|`, which is the note's own table read as a string.
 */
const PROSE_ARGS = new Set(['text', 'summary', 'why', 'description', 'note', 'notes', 'body', 'title']);
function isProse(k: string, raw: unknown): boolean {
  // A LONE HYPHEN IS NOT MARKDOWN. The old test put `-` in the character class, so any short title
  // containing one — "Credential stuffing against svc-backup" — was promoted to the full prose
  // treatment and drawn as a bordered, 280px-tall scrolling panel for thirty-seven characters. A
  // dash only means a bullet at the START of a line, which is what this asks for instead.
  if (!PROSE_ARGS.has(k) || typeof raw !== 'string') return false;
  const md = /[\n#|`]/.test(raw) || /(^|\n)[ \t]*[-*+][ \t]/.test(raw);
  return raw.length > 80 || md || raw.includes('\\n');
}

/** Tool arguments as key/value rows — a labelled list, not one run-on line. */
function argRows(args: Record<string, unknown>): Array<{ k: string; v: string; prose: boolean }> {
  const out: Array<{ k: string; v: string; prose: boolean }> = [];
  for (const [k, raw] of Object.entries(args ?? {})) {
    const v = argValue(raw);
    if (v) out.push({ k, v, prose: isProse(k, raw) });
  }
  return out;
}

/** How many argument rows a call shows before it needs to be asked for the rest. */
const ARGS_SHOWN = 2;

function blank(seq: number, kind: AiTranscriptEntry['kind']): AiTranscriptEntry {
  return { seq, kind, text: '', step: 0, id: '', name: '', args: {}, writes: false, ok: null, summary: '', tookMs: 0 };
}

/** Merge a server tail (or a locally-built entry) into the transcript, keyed on `seq`. */
function mergeEntries(prev: AiTranscriptEntry[], incoming: AiTranscriptEntry[]): AiTranscriptEntry[] {
  if (!incoming.length) return prev;
  const bySeq = new Map(prev.map((e) => [e.seq, e]));
  for (const e of incoming) bySeq.set(e.seq, e);
  return [...bySeq.values()].sort((a, b) => a.seq - b.seq);
}

/**
 * The polling cursor. A streamed prose entry is COALESCED server-side — it keeps the same `seq` while
 * it grows — so asking for `since = lastSeq` would never see the rest of the paragraph being written.
 * While a run is live we therefore re-request the last entry each tick and let the merge replace it.
 */
function cursorOf(entries: AiTranscriptEntry[], live: boolean): number {
  const last = entries[entries.length - 1];
  if (!last) return 0;
  return live && last.kind === 'text' ? Math.max(0, last.seq - 1) : last.seq;
}

/** Relative time is a HOVER in this app, never a label — a conversation is read back weeks later. */
const RELATIVE = (iso: string): string => {
  if (!iso) return '';
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return iso;
  const s = Math.max(0, Math.round((Date.now() - t) / 1000));
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
};

/** The label the analyst actually reads: full, and marked UTC. */
const UTC = (iso: string): string => {
  if (!iso) return '';
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return iso;
  return `${new Date(t).toISOString().slice(0, 16).replace('T', ' ')} UTC`;
};

/** How long the run took, for the run's own footer. */
function spanOf(from: string, to: string): string {
  const t0 = Date.parse(from);
  const t1 = to ? Date.parse(to) : Date.now();
  if (Number.isNaN(t0) || Number.isNaN(t1) || t1 < t0) return '';
  const s = Math.round((t1 - t0) / 1000);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  return s % 60 ? `${m}m ${s % 60}s` : `${m}m`;
}

const STATE_LABEL: Record<AiRun['state'], string> = {
  running: 'running', done: 'complete', stopped: 'stopped', error: 'failed',
};

/** Copy to the clipboard, quietly. There is no fallback worth the code: every target browser has it. */
async function copyText(t: string): Promise<boolean> {
  try { await navigator.clipboard.writeText(t); return true; } catch { return false; }
}

/* ─────────────────────────────────── structure ───────────────────────────────────
 * FOUR kinds of thing arrive on one stream and they do not weigh the same, so they are not drawn the
 * same: prose is the answer, a WRITE changed the analyst's case, a read did not, and a warning is an
 * evidence-integrity signal. Reads are quiet rows on the steps card, writes carry the accent rail and
 * are ALSO listed in the artifact card with a Revert, warnings are bordered and are never folded.
 *
 * There are no "step 1 / step 2 / … / step 19" labels: the analyst reads them as noise, and the
 * template's own steps card is unnumbered. The sequence is carried structurally instead — one row per
 * call in order behind a 1px rule, and a model turn boundary (`kind:'step'`) becomes a BREAK in that
 * rule rather than a numbered line.
 */
type Block =
  | { kind: 'activity'; key: number; entries: AiTranscriptEntry[] }
  | { kind: 'prose'; key: number; text: string }
  | { kind: 'warning'; key: number; text: string };

function toBlocks(entries: AiTranscriptEntry[]): Block[] {
  const out: Block[] = [];
  for (const e of entries) {
    if (e.kind === 'text') {
      out.push({ kind: 'prose', key: e.seq, text: e.text });
    } else if (e.kind === 'warning') {
      out.push({ kind: 'warning', key: e.seq, text: e.text });
    } else {
      const last = out[out.length - 1];
      if (last && last.kind === 'activity') last.entries.push(e);
      else out.push({ kind: 'activity', key: e.seq, entries: [e] });
    }
  }
  return out;
}

/**
 * One row of the steps card. `turn` marks the first node after a model-turn boundary — that gap is
 * what replaced the step numbers, so a reader can still see where one round of thinking ended.
 */
type TrailNode =
  | { k: 'tool'; key: number; e: AiTranscriptEntry; turn: boolean; lead: string }
  | { k: 'note'; key: number; text: string; turn: boolean; agent?: string; phase?: string; task?: string; said?: string }
  | { k: 'prose'; key: number; text: string; turn: boolean };

function trailNodes(blocks: Block[]): TrailNode[] {
  const out: TrailNode[] = [];
  let turn = false;
  for (const b of blocks) {
    if (b.kind === 'warning') continue;            // never folded into the card — rendered on its own
    if (b.kind === 'prose') {
      if (b.text.trim()) out.push({ k: 'prose', key: b.key, text: b.text, turn });
      turn = false;
      continue;
    }
    for (const e of b.entries) {
      if (e.kind === 'step') { turn = out.length > 0; continue; }   // a break, not a numbered line
      if (e.kind === 'status') {
        // `agent`/`phase` ride along so the card can fold a delegation's per-agent lines into ONE
        // roster instead of a column of near-identical sentences. Persisted on the entry, so this
        // works in a polling tab and after a reload too.
        if (e.text.trim()) {
          // The "N tools running in parallel" line is written between a turn's boundary and the calls
          // it announces, so it must not take the turn marker from them: a SILENT turn whose calls
          // went out together read as "part of the same move" as the turn before it.
          const announces = LANE_NOTE.test(e.text);
          out.push({ k: 'note', key: e.seq, text: e.text, turn: announces ? false : turn,
                     agent: e.agent, phase: e.phase, task: e.task, said: e.said });
          if (!announces) turn = false;
        }
        continue;
      }
      // The model narrates what it is looking for in the SAME turn as the call (see the NARRATE
      // section of INVESTIGATOR_SYSTEM), so that sentence arrives as prose immediately before this
      // tool call. It is ABOUT this call — left as its own node it read as a floating remark one card
      // above the thing it explains, so it is folded into the card as its lead line. Only the prose
      // directly ahead of the call, and only within the same turn, is claimed this way; a sentence
      // that follows a result stays where it is, because there it is the conclusion drawn from it.
      // ...and a STATUS LINE IN BETWEEN MUST NOT ORPHAN IT. The lane announcement ("3 tools
      // running in parallel: …") is emitted after the sentence that introduces those calls and
      // before the calls themselves, so looking only at the node immediately behind meant every
      // PARALLEL lane left its narration behind — and the more the assistant fanned out, the more
      // stray paragraphs collected under the report. Look back PAST the notes; stop at anything
      // else, so a sentence written after a result is still never claimed by a later call.
      let back = out.length - 1;
      while (back >= 0 && out[back]!.k === 'note') back -= 1;
      const prev = back >= 0 ? out[back]! : undefined;
      let lead = '';
      if (prev && prev.k === 'prose' && !turn) { lead = prev.text; out.splice(back, 1); }
      out.push({ k: 'tool', key: e.seq, e, turn: lead ? prev!.turn : turn, lead });
      turn = false;
    }
  }
  return out;
}

/**
 * Markdown, parsed only when ITS OWN text changes.
 *
 * The transcript re-renders on every streamed token, and `renderMarkdown` re-parses whatever it is
 * handed — so a run holding thirty tool cards and several paragraphs re-parsed all of them for each
 * token of the closing report. That is what "the response generation is very jumpy when the assistant
 * is building the summary" was: the paragraph being written is one small string, and the work being
 * redone around it was the whole conversation. Memoised on (text, className), the only block that
 * re-parses is the one actually growing.
 */
const Markdown = memo(function Markdown({ text, className }: { text: string; className: string }) {
  return <div className={className}>{renderMarkdown(text)}</div>;
});

/**
 * The block that is still being WRITTEN.
 *
 * It goes through the same renderer as a finished one — headings, lists, tables and code render as they
 * stream, not once the turn ends — but the text is split at its last blank line that is not inside an
 * open fence. Everything before it is settled markdown and is parsed only when that boundary moves
 * (`LiveHead` is memoised on its own text); only the unfinished tail is re-parsed per frame, and it is
 * a paragraph, not the report. Blank-line splitting is exact for this renderer: a blank line already
 * ends a list, a quote and a table in `renderMarkdown`, so the two halves parse as the whole would —
 * a fence is the one construct that may span one, hence the parity check.
 *
 * The tail is also rendered with its dangling inline marks CLOSED: `**Finding 1` is drawn bold while
 * the closing mark is still on the wire, a half-typed `code` span as code. Without this the tail
 * reads as raw markdown for as long as a slow model takes to reach the closing mark — the last line
 * of the answer, the one being read, looking like source. Display only; the stored text is untouched.
 */
const FENCE_LINES = /^[ \t]*```/gm;
function splitLive(text: string): [string, string] {
  let at = text.lastIndexOf('\n\n');
  while (at > 0) {
    const head = text.slice(0, at);
    if ((head.match(FENCE_LINES) ?? []).length % 2 === 0) return [head, text.slice(at)];
    at = text.lastIndexOf('\n\n', at - 1);
  }
  return ['', text];
}
function closeDangling(tail: string): string {
  if ((tail.match(FENCE_LINES) ?? []).length % 2) return tail;      // inside a fence: it is code, not marks
  let out = tail;
  for (const mark of ['`', '**', '~~']) {
    if (out.endsWith(mark)) continue;                                // just opened: nothing to enclose yet
    if ((out.split(mark).length - 1) % 2) out += mark;
  }
  return out;
}
const LiveHead = memo(function LiveHead({ text }: { text: string }) {
  return <>{renderMarkdown(text)}</>;
});
const LiveMarkdown = memo(function LiveMarkdown({ text, className }: { text: string; className: string }) {
  const [head, tail] = splitLive(text.replace(/\r\n?/g, '\n'));
  return (
    <div className={className}>
      {head ? <LiveHead text={head} /> : null}
      {renderMarkdown(closeDangling(tail))}
    </div>
  );
});

/**
 * THE GROWING TAIL LIVES OUTSIDE REACT STATE, AND THAT IS WHAT MAKES THE STREAM SMOOTH.
 *
 * The jitter buffer above decides WHEN a character should appear. It cannot decide what that costs,
 * and the cost was the whole panel: each frame called `setEntries`, so `AiPanel` re-rendered, and
 * with it `toBlocks` over every entry, `trailNodes` twice, an `answer.includes` pass per prose block,
 * a fresh `nodes` array (so the work section reconciled every tool card it holds), the composer, the
 * header and the history rail. At sixty frames a second on a transcript holding thirty calls, the
 * frame budget went on rebuilding the conversation around the sentence being written — so frames were
 * dropped in clumps and the text arrived in the lumps the buffer had just smoothed out. Memoising the
 * markdown fixed the PARSING and left all of that in place.
 *
 * So the tail is a module-level store and one leaf subscribes to it. A frame now re-renders exactly
 * one component and re-parses exactly one paragraph; nothing above it in the tree is told anything.
 * The text is committed into `entries` only when a non-delta event arrives or the stream ends — the
 * same boundaries `flushText` always used, so the ORDER on screen is unchanged and a tool card can
 * still never appear ahead of the sentence that introduced it.
 *
 * `prefix` is the last committed prose block. The tail renders it in the same `<div>` so a sentence
 * that straddles a commit is one paragraph rather than two, and `splitLive`/`LiveHead` mean the
 * settled part of it is not re-parsed per frame either.
 */
const liveTail = {
  text: '',
  subs: new Set<() => void>(),
  get() { return this.text; },
  set(t: string) { if (t !== this.text) { this.text = t; this.subs.forEach((f) => f()); } },
  subscribe(f: () => void) { this.subs.add(f); return () => { this.subs.delete(f); }; },
};

/**
 * IS THE TEXT BEING TYPED THE REPORT, OR THE LINE BEFORE A CALL?
 *
 * Live, both arrive on one stream and only a LATER event says which: a tool call after it makes it
 * narration. Waiting for that meant every narration line was typed below the card in the report's
 * serif and then jumped into the card when its call landed. The shape decides it instead: NARRATE
 * asks for one or two plain sentences, and a report opens with a heading, a list or a table, breaks
 * lines, or simply runs long. Every one of those only becomes MORE true as the text grows, so the
 * answer flips at most once, from narration to report — never back.
 */
const NARRATION_MAX = 320;
function reportLike(text: string): boolean {
  const s = text.trim();
  return s.length > NARRATION_MAX || s.includes('\n') || /^(?:#|\||>|[-*+] |\d+[.)] )/.test(s);
}

/**
 * Did the model turn that wrote block `i` end there, with no tool call? Then the block is a report,
 * even if the run goes on: the closing checks ("record what you found", "follow these leads") are
 * sent after it is written.
 */
function endedTurn(blocks: Block[], i: number): boolean {
  let noted = false;
  for (const b of blocks.slice(i + 1)) {
    if (b.kind === 'warning') continue;
    if (b.kind === 'prose') return true;
    for (const e of b.entries) {
      if (e.kind === 'tool' || e.agent || LANE_NOTE.test(e.text)) return false;
      if (e.kind === 'step') return true;
      noted = true;
    }
  }
  return noted;
}

const LiveTail = memo(function LiveTail({ prefix, className, onPaint, where = 'below' }: {
  prefix: string; className: string; onPaint?: () => void;
  /** 'log' draws only narration-shaped text, as the newest line of the narration log; 'below'
   *  draws only the report, in the reading serif under the work. */
  where?: 'log' | 'below';
}) {
  const tail = useSyncExternalStore(
    useCallback((f: () => void) => liveTail.subscribe(f), []),
    useCallback(() => liveTail.get(), []),
  );
  // Pinning to the bottom is a LAYOUT effect for the reason the panel's own one is: a passive effect
  // runs after the frame has painted, so the paragraph would grow a line with the scroller still at
  // its old bottom and jump a frame later — a stutter at exactly the line being read. It lives here
  // rather than in the panel because the panel no longer re-renders while the text grows.
  useLayoutEffect(() => { onPaint?.(); }, [tail, prefix, onPaint]);
  if (!prefix && !tail) return null;
  const text = prefix + tail;
  if (!reportLike(text)) {
    // narration: the newest line of the log, in the style it keeps once its step is dispatched
    if (where === 'below') return null;
    return (
      <li className="nlog__step nlog__step--now nlog__step--typing">
        <span className="nlog__n" aria-hidden>…</span>
        <div className="nlog__body"><Narration text={text} typing /></div>
      </li>
    );
  }
  if (where === 'log') return null;
  return <LiveMarkdown className={className} text={text} />;
});

/**
 * THE PLAYER: ONE PLAYBACK ENGINE FOR BOTH WAYS PROSE REACHES THIS PANEL.
 *
 * "Randomly skippy — sometimes smooth, sometimes very choppy" (the fourth report about this stream)
 * was four separate PATHS that bypassed the jitter buffer, each taken only under some condition,
 * which is exactly why it read as random. Measured on a stub provider with irregular timing:
 *
 *  1. THE POLLING PATH HAD NO SMOOTHING AT ALL. Closing the panel unmounts it and aborts the SSE; a
 *     refresh does the same; so does any second tab. Reopening rejoins the run by polling every
 *     900 ms, and each poll replaced the growing paragraph wholesale: a median frame advance of 138
 *     characters, 18 advancing frames in a 20 s report. Any analyst who closed the panel to look at
 *     the evidence it cited got this for the rest of the run.
 *  2. A DELTA ARRIVING WHILE AN EVENT WAS QUEUED dumped the whole buffer instantly (`flushText`), to
 *     keep the text behind the event. Whether it happened depended on how quickly the next model turn
 *     started after a (cached, 1 ms) tool call.
 *  3. END OF STREAM dumped the remaining buffer — up to the whole lag, 1.2 s of text — in one frame.
 *  4. THE PLAYBACK RATE STEPPED. The lag was recomputed from scratch every frame from the largest
 *     gap in the window, so a pause entering the window raised it at once and the pause LEAVING the
 *     window dropped it at once — turning a second of buffered text into "excess" to be worked off in
 *     400 ms (a 2.5x surge), then a stall at the next pause. And an event's 260 ms deadline forced a
 *     jump from the wire's rate to `buffer / 260 ms` in one frame. A bursty provider (a local
 *     gateway, or one slot shared with worker agents) is what made that happen "sometimes".
 *
 * So everything goes through one FIFO of text and events, played by one frame loop:
 *  - text and events are queued IN ARRIVAL ORDER. An event runs the moment the text ahead of it has
 *    been typed, never before (a card can never precede its sentence), and text arriving behind an
 *    event simply waits its turn — nothing is ever dumped to keep the order;
 *  - the painted speed is SMOOTHED (it eases toward its target: ~140 ms to speed up, ~380 ms to slow
 *    down), so no single frame changes pace abruptly, whatever the wire or a deadline asks for;
 *  - the lag rises at once when a gap is seen and DECAYS over seconds, so a pause leaving the window
 *    is a gentle speed-up rather than a surge;
 *  - an event's deadline is sized from the text in front of it (at most ~2.5x the current speed,
 *    between 260 ms and 1.2 s), so a card waits a little longer instead of the sentence being flung;
 *  - the end of the stream is typed out too, and `end()` resolves when it has been;
 *  - a hidden tab, or a backlog past `STREAM_FLUSH_OVER`, is applied at once: a tab that has fallen a
 *    minute behind must not spend a minute typing.
 * The polling path feeds the SAME engine: each poll's new characters are `text`, every other change
 *  is an `event` — so a rejoined run types exactly like a streamed one.
 */
const STREAM_RATE_TAU_MS = 600;     // the arrival rate is eased over this long
const STREAM_LAG_DECAY_MS = 3000;   // a lag that is no longer needed shrinks over this long
const STREAM_ACCEL_MS = 140;        // the painted speed eases UP over this long...
const STREAM_DECEL_MS = 380;        // ...and down over this long
const STREAM_FLOOR_CPS = 25;        // nothing queued ever types slower than this
const STREAM_FLUSH_OVER = 6000;     // a backlog this big is applied at once
const EVENT_DRAIN_MAX_MS = 1500;    // longest an event waits for the text ahead of it
const EVENT_SPEEDUP = 1.8;          // how much faster than now the text ahead of an event may play
const POLL_LIVE_MS = 450;           // poll cadence while a rejoined run is live (was 900 ms lumps)

type PlayOp = { t: 'text'; s: string } | { t: 'ev'; fn: () => void; due: number };
interface Player {
  /** Characters to type. */
  text(s: string): void;
  /** Something to apply once everything queued before it has been typed. */
  event(fn: () => void): void;
  /** No more input: resolves once everything queued has played. */
  end(): Promise<void>;
  /** Everything queued, at once, in order. */
  flush(): void;
  /** Drop everything (a run replaced by another): nothing further is painted or applied. */
  abort(): void;
}

function createPlayer(opts: { commit: (t: string) => void; windowMs?: number; lagMaxMs?: number }): Player {
  const windowMs = opts.windowMs ?? STREAM_RATE_WINDOW_MS;
  const lagMaxMs = opts.lagMaxMs ?? STREAM_LAG_MAX_MS;
  const ops: PlayOp[] = [];
  let pending = 0;                                  // characters queued, across all text ops
  let raf = 0;
  let prevTs = 0;
  let carry = 0;                                    // the fraction of a character owed to the next frame
  let speed = 0;                                    // chars/ms being painted, eased
  let rateS = 0;                                    // arrival rate, eased
  let lagS = STREAM_LAG_MIN_MS;                     // the lag being run behind the wire, eased down
  let lastDue = 0;
  let lastPaint = 0;
  const arrivals: Array<[number, number]> = [];
  let arrived = 0;
  let ended = false;
  let endDue = 0;
  let dead = false;
  let waiters: Array<() => void> = [];
  let inEffect = false;                             // React cannot render synchronously from an effect's cleanup

  const settle = () => {
    if ((ended || dead) && !ops.length) { const w = waiters; waiters = []; w.forEach((f) => f()); }
  };
  /** The typed-out text becomes a transcript entry before anything that came after it applies. */
  const commitPlayed = () => {
    const played = liveTail.get();
    if (!played) return;
    // One render for both. The tail's store renders at once and the transcript's state a task later, so
    // now and then a frame was painted with the line in neither place.
    const move = () => { opts.commit(played); liveTail.set(''); };
    if (inEffect) move(); else flushSync(move);
  };
  const runEvent = (fn: () => void) => { commitPlayed(); fn(); };
  const schedule = () => { if (!raf && !dead) raf = requestAnimationFrame(tick); };
  const floor = STREAM_DEFAULT_CPS / 1000;

  /** Arrival rate (chars/ms) and the lag that absorbs the largest gap, over the recent window. */
  const wire = (now: number): { rate: number; lagMs: number } | null => {
    while (arrivals.length && now - arrivals[0]![0] > windowMs) arrived -= arrivals.shift()![1];
    if (arrivals.length < 2) return null;
    let gap = 0;
    for (let i = 1; i < arrivals.length; i++) gap = Math.max(gap, arrivals[i]![0] - arrivals[i - 1]![0]);
    return {
      rate: arrived / Math.max(STREAM_LAG_MIN_MS, now - arrivals[0]![0]),
      lagMs: Math.min(lagMaxMs, Math.max(STREAM_LAG_MIN_MS, 1.2 * gap)),
    };
  };

  function flushAll() {
    if (raf) { cancelAnimationFrame(raf); raf = 0; }
    prevTs = 0;
    carry = 0;
    let acc = '';
    while (ops.length) {
      const op = ops.shift()!;
      if (op.t === 'text') { acc += op.s; continue; }
      if (acc) { liveTail.set(liveTail.get() + acc); acc = ''; }
      runEvent(op.fn);
    }
    if (acc) liveTail.set(liveTail.get() + acc);
    pending = 0;
    commitPlayed();
    settle();
  }

  function tick(ts: number) {
    raf = 0;
    if (dead) return;
    if (document.hidden || pending > STREAM_FLUSH_OVER) { flushAll(); return; }
    const dt = prevTs ? Math.min(100, ts - prevTs) : 16;
    prevTs = ts;
    const w = wire(ts);
    const r = w ? w.rate : (rateS || floor);
    rateS = rateS ? rateS + (r - rateS) * (1 - Math.exp(-dt / STREAM_RATE_TAU_MS)) : r;
    const lagT = w ? w.lagMs : lagS;
    lagS = lagT >= lagS ? lagT : lagS + (lagT - lagS) * (1 - Math.exp(-dt / STREAM_LAG_DECAY_MS));
    const lag = Math.max(1, rateS * lagS);
    const fill = Math.min(1, pending / lag);
    const excess = Math.max(0, pending - lag);
    // Under the lag the buffer is still filling: play a little under the wire (never below half, so
    // the last words of a stalled stream still arrive). Over it, work the excess off gradually.
    let tgt = rateS * (0.55 + 0.45 * fill) + excess / STREAM_CATCHUP_MS;
    // Something is WAITING behind text (a card, the end of the stream): play the text ahead of it by
    // its deadline. The deadline was sized so this asks for at most a few times the current speed.
    let before = 0;
    let due = 0;
    for (const op of ops) {
      if (op.t === 'text') before += op.s.length;
      else { due = op.due; break; }
    }
    if (!due && ended) due = endDue;
    if (due) tgt = Math.max(tgt, before / Math.max(50, due - ts));
    tgt = Math.max(tgt, STREAM_FLOOR_CPS / 1000);
    // A new paragraph after a quiet spell starts from the wire's pace, not from the last one's.
    if (ts - lastPaint > 500) speed = Math.min(speed, rateS);
    speed += (tgt - speed) * (1 - Math.exp(-dt / (tgt > speed ? STREAM_ACCEL_MS : STREAM_DECEL_MS)));
    const want = speed * dt + carry;
    let n = Math.floor(want);
    carry = want - n;
    let out = '';
    while (ops.length) {
      const op = ops[0]!;
      if (op.t === 'ev') {
        // Everything ahead of it has been typed: it goes now, after the text it was waiting for.
        if (out) { liveTail.set(liveTail.get() + out); out = ''; }
        ops.shift();
        runEvent(op.fn);
        continue;
      }
      if (n <= 0) break;
      let take = Math.min(n, op.s.length);
      // Never cut between the halves of a surrogate pair: half of one is not a character.
      if (take < op.s.length && (op.s.charCodeAt(take - 1) & 0xfc00) === 0xd800) take += 1;
      out += op.s.slice(0, take);
      n -= take;
      pending -= take;
      if (take >= op.s.length) ops.shift();
      else op.s = op.s.slice(take);
    }
    if (out) { liveTail.set(liveTail.get() + out); lastPaint = ts; }
    if (!ops.length) {
      pending = 0;
      carry = 0;
      prevTs = 0;
      if (ended) { commitPlayed(); settle(); }
      return;
    }
    schedule();
  }

  return {
    text(s) {
      if (dead || !s) return;
      const last = ops[ops.length - 1];
      if (last && last.t === 'text') last.s += s;
      else ops.push({ t: 'text', s });
      pending += s.length;
      arrivals.push([performance.now(), s.length]);
      arrived += s.length;
      if (document.hidden) { flushAll(); return; }
      schedule();
    },
    event(fn) {
      if (dead) return;
      if (!ops.length) { runEvent(fn); return; }             // nothing ahead of it: at once
      if (pending <= EVENT_DRAIN_MIN || document.hidden) { flushAll(); runEvent(fn); return; }
      const r = Math.max(speed, rateS, floor);
      const now = performance.now();
      const due = Math.max(lastDue, now + Math.min(EVENT_DRAIN_MAX_MS, Math.max(EVENT_DRAIN_MS, pending / (EVENT_SPEEDUP * r))));
      lastDue = due;
      ops.push({ t: 'ev', fn, due });
      schedule();
    },
    end() {
      ended = true;
      const r = Math.max(speed, rateS, floor);
      endDue = performance.now() + Math.min(2000, Math.max(200, pending / (2 * r)));
      return new Promise<void>((resolve) => {
        waiters.push(resolve);
        if (!ops.length) { commitPlayed(); settle(); }
        else if (document.hidden) flushAll();
        else schedule();
      });
    },
    flush() { if (dead) return; inEffect = true; flushAll(); inEffect = false; },
    abort() {
      dead = true;
      if (raf) { cancelAnimationFrame(raf); raf = 0; }
      ops.length = 0;
      pending = 0;
      liveTail.set('');
      const w = waiters; waiters = []; w.forEach((f) => f());
    },
  };
}

/**
 * What a write DID, in the analyst's words — not the tool that did it.
 *
 * The row used to print the raw tool name under the summary: `create_case`, `annotate_case_events`.
 * That is the function Iris called, which is an implementation detail the analyst did not ask about
 * and cannot act on; snake_case in a column of prose reads as debug output left in by accident. The
 * summary above it already says WHAT happened ("created case CASE-0002 '…'"); this says what KIND of
 * change it was, so the list can be scanned for "did it write any indicators?" without reading every
 * line. Every write tool in `ai/tools.REGISTRY` is covered explicitly — a name that is not is shown
 * with its underscores opened up rather than as a raw identifier, so a tool added later degrades to
 * readable English instead of leaking a symbol.
 */
const WRITE_LABEL: Record<string, string> = {
  create_case: 'created a case',
  activate_case: 'switched case',
  update_case: 'updated the case',
  add_note: 'added a note',
  update_note: 'edited a note',
  delete_note: 'removed a note',
  add_ioc: 'added an indicator',
  update_ioc: 'edited an indicator',
  delete_ioc: 'removed an indicator',
  add_events_to_case: 'added events to the case',
  remove_events_from_case: 'removed events from the case',
  annotate_case_event: 'annotated a timeline entry',
  annotate_case_events: 'annotated timeline entries',
  add_graph_link: 'added a graph link',
  build_case_graph: 'drew the case graph',
  delete_graph_link: 'removed a graph link',
  create_detection_rule: 'created a detection rule',
  update_detection_rule: 'edited a detection rule',
  delete_detection_rule: 'removed a detection rule',
  set_detection_rule_enabled: 'enabled or disabled a rule',
  set_builtin_rule_params: 'tuned a built-in rule',
  add_exclusion: 'added an exclusion',
  delete_exclusion: 'removed an exclusion',
};

function writeLabel(tool: string): string {
  return WRITE_LABEL[tool] ?? tool.replace(/_/g, ' ');
}

/** A restrained line icon per tool FAMILY — the same glyph the screen that owns that data uses. */
function toolIcon(name: string): typeof Icon.Doc {
  if (name.includes('note')) return Icon.Note;
  if (name.includes('graph')) return Icon.Graph;
  if (name.includes('rule') || name.includes('detection') || name.includes('anomal')) return Icon.Anomalies;
  if (name.includes('ioc') || name.includes('indicator')) return Icon.Findings;
  if (name.includes('case')) return Icon.Cases;
  if (name.includes('timeline')) return Icon.Timeline;
  if (name.includes('source') || name.includes('field')) return Icon.Sources;
  if (name.includes('search') || name.includes('event') || name.includes('count')
      || name.includes('aggregate') || name.includes('distinct') || name.includes('sample')) return Icon.Search;
  return Icon.Doc;
}

/* ─────────────────────────────────── pieces ─────────────────────────────────── */

/** A mono uppercase micro-button — the template's action treatment under a message. */
function Micro({ label, onClick, title }: { label: string; onClick: () => void; title?: string }) {
  return (
    <button type="button" className="aic-micro" onClick={onClick} title={title}>{label}</button>
  );
}

/** Copy, with the label saying it worked. Used under the objective and under the answer. */
function CopyMicro({ text, what }: { text: string; what: string }) {
  const [done, setDone] = useState(false);
  const timer = useRef(0);
  useEffect(() => () => window.clearTimeout(timer.current), []);
  return (
    <Micro
      label={done ? 'Copied' : 'Copy'}
      title={`Copy ${what}`}
      onClick={() => {
        void copyText(text).then((ok) => {
          if (!ok) return;
          setDone(true);
          window.clearTimeout(timer.current);
          timer.current = window.setTimeout(() => setDone(false), 1600);
        });
      }}
    />
  );
}

/**
 * One tool call AND its result in ONE card. They used to be two lines with nothing binding them, so a
 * long run read as alternating noise; the arguments are a labelled list and the outcome is a row of
 * its own with a glyph, so "what was asked" and "what came back" are readable at a glance.
 */
/**
 * A NARRATION LINE HAS A SHAPE, and the screen shows it.
 *
 * NARRATE in the system prompt asks for "what the last result established, with its numbers — then
 * what you are doing next". Drawn as one muted paragraph, the finding and the intention read the same
 * and a long run was a column of sentences to parse. Split on the dash (or semicolon) the prompt asks
 * for, the finding is the line that carries weight and the next step is a quieter line under it.
 * A line with no separator is ONE of the two, judged by how it opens — never invented into both.
 * A hyphen between digits is a range ("02:14 - 02:19"), not the separator.
 */
// ...and so is a NEW SENTENCE that opens with an intention ("… no detections. Now I'll read …"):
// models write the two halves as two sentences at least as often as they use the dash.
const NARR_SEP = /\s+[\u2014\u2013]\s+|(?<!\d)\s+-\s+(?!\d)|;\s+|(?<=[.!?])\s+(?=(?:Now|Next|Then|So|Let me|I'll|I will|I need|I'm going)\b)/;
/** where a second half may begin, and what is enough of it to judge: two whole words, or a sentence */
const NARR_BREAK = /\s+[\u2014\u2013-](?:\s+|$)|;(?:\s+|$)|(?<=[.!?])\s+/g;
const NARR_SETTLED = /^\s*\S+\s+\S+\s.*\S|[.!?]\s*$/s;
const NARR_INTENT = /^(?:now|next|then|so|first|before|let me|i'll|i will|i'm|i need|i want|going to|to see|to check)\b|^(?!(?:nothing|something|anything|everything|thing|string|during|morning|evening)\b)[a-z]+ing\b/i;

/** `typing`: the line is still being written, so words that could turn out to open the "Next" half wait
 *  until there are enough of them to tell. Drawn at once, "Startin" was a finding and "Starting" was not,
 *  and " - ask" was typed on the first row and then jumped to the second. */
export function splitNarration(text: string, typing = false): { found: string; next: string } {
  if (typing) {
    const from = [...text.matchAll(NARR_BREAK)].pop();
    const at = from ? from.index! + from[0].length : 0;
    const rest = text.slice(at);
    if (!NARR_SETTLED.test(rest)) text = from ? text.slice(0, from.index! + (/^\s/.test(from[0]) ? 0 : 1)) : '';
  }
  const t = text.replace(/\s+/g, ' ').trim();
  // "Profiling X first - one call gives me..." is an intention with its reason, not a finding:
  // labelling its first half "Found" would claim a result the run has not had yet.
  if (NARR_INTENT.test(t)) return { found: '', next: t };
  // A dash also ELABORATES ("an Amazon CloudFront edge (US) — the domain resolved to it at 15:50"),
  // and splitting there labelled half a finding "Next". So a separator only splits when what follows
  // it reads as an intention; each one is tried in turn, and with none the whole line is the finding.
  const sep = new RegExp(NARR_SEP.source, 'g');
  for (let m = sep.exec(t); m; m = sep.exec(t)) {
    if (m.index < 8 || t.length - (m.index + m[0].length) < 8) continue;
    const rest = t.slice(m.index + m[0].length).trim();
    if (!NARR_INTENT.test(rest)) continue;
    return { found: t.slice(0, m.index).trim(), next: rest.charAt(0).toUpperCase() + rest.slice(1) };
  }
  return { found: t, next: '' };
}

const Narration = memo(function Narration({ text, className, typing }: { text: string; className?: string; typing?: boolean }) {
  const { found, next } = splitNarration(text, typing);
  if (!found && !next) return null;
  return (
    <div className={cx('tnarr', className)}>
      {!!found && (
        <div className="tnarr__row tnarr__row--found">
          <span className="tnarr__k">Found</span>
          <Markdown className="md tnarr__v" text={found} />
        </div>
      )}
      {!!next && (
        <div className="tnarr__row tnarr__row--next">
          <span className="tnarr__k">Next</span>
          <Markdown className="md tnarr__v" text={next} />
        </div>
      )}
    </div>
  );
});

const ToolCall = memo(function ToolCall({ e, live }: { e: AiTranscriptEntry; live: boolean }) {
  const [open, setOpen] = useState(false);
  const rows = argRows(e.args ?? {});
  const shown = open ? rows : rows.slice(0, ARGS_SHOWN);
  const hidden = rows.length - shown.length;
  const Glyph = toolIcon(e.name);
  const bad = e.ok === false;
  return (
    <div className={cx('tcall', e.writes && 'tcall--write', bad && !e.writes && 'tcall--bad')}>
      {/* There is ONE card and ONE head, so `e.writes` is read here and nowhere else — the rule that
          stops one layout drawing a write as a read. Keep it that way if a variant is ever added. */}
      <div className="tcall__card">
      <div className="tcall__head">
        <span className="tcall__glyph" aria-hidden><Glyph /></span>
        <span className="tcall__name">{e.name}</span>
        {e.writes && <span className="tcall__kind" title="this tool changed the case">write</span>}
        {(e.lane ?? 1) > 1 && (
          <span className="tcall__kind tcall__kind--par"
                title={`dispatched at the same time as ${(e.lane ?? 1) - 1} other call${e.lane === 2 ? '' : 's'}`}>
            parallel
          </span>
        )}
        {e.ok === null && live && <span className="spinner" style={{ width: 9, height: 9, borderWidth: 1.5 }} />}
        {e.ok === null && !live && <span className="tcall__unknown" title="the run ended before this call reported back">—</span>}
        {!!e.tookMs && <span className="tcall__ms">{e.tookMs} ms</span>}
      </div>

      {!!shown.length && (
        <dl className="tcall__args">
          {shown.map((r) => (
            <div className={cx('tcall__arg', r.prose && 'tcall__arg--prose')} key={r.k}>
              <dt>{r.k}</dt>
              {r.prose
                ? <dd><Markdown className="md tcall__md" text={r.v} /></dd>
                : <dd title={r.v}>{r.v}</dd>}
            </div>
          ))}
        </dl>
      )}
      {(hidden > 0 || open) && rows.length > ARGS_SHOWN && (
        <button type="button" className="tcall__more" aria-expanded={open} onClick={() => setOpen((v) => !v)}>
          {open ? 'fewer arguments' : `${hidden} more argument${hidden === 1 ? '' : 's'}`}
        </button>
      )}

      <div className={cx('tcall__result', bad && 'tcall__result--bad')}>
        {e.ok === null ? (
          <span className="tcall__pending">{live ? 'waiting for the result…' : 'no result recorded'}</span>
        ) : (
          <>
            {bad ? <Icon.Warn /> : <Icon.Check />}
            <span>{bad ? `refused — ${e.summary}` : (e.summary || 'done')}</span>
          </>
        )}
      </div>
      </div>
    </div>
  );
});

/**
 * A trail node is a NEW object on every render — `trailNodes` rebuilds them from the transcript — so
 * the memos below compare what a node is MADE OF, not the wrapper. The transcript entry itself is
 * stable (it is replaced, never mutated, when its result lands), which is what makes `n.e === m.e` the
 * right test: a card re-renders exactly when its own call changes and at no other time.
 */
function sameNode(a: TrailNode, b: TrailNode): boolean {
  if (a.k !== b.k || a.key !== b.key || a.turn !== b.turn) return false;
  if (a.k === 'tool') return b.k === 'tool' && a.e === b.e && a.lead === b.lead;
  if (a.k === 'note') return b.k === 'note' && a.text === b.text && a.said === b.said;
  return a.text === (b as { text: string }).text;
}

/**
 * THE TRAIL IS GROUPED, because the work is grouped.
 *
 * A flat column of cards cannot show the one thing the analyst asked to be able to see: that several
 * calls are in flight AT THE SAME TIME. `lane` on an entry is the WIDTH of its dispatch group and
 * `laneId` is WHICH group — both persisted — so consecutive cards sharing a laneId are one block with
 * one head ("3 calls at the same time"), drawn inside a bracket. A call that ran alone is unchanged.
 *
 * The other grouping is the AGENT ROSTER. `delegate_investigation` reports per agent as it goes
 * (started / working / finished), which arrived as three or more separate status lines per agent —
 * the transcript noise this panel keeps deleting. Consecutive agent lines become one roster: a row
 * per agent, its latest state, and nothing repeated.
 */
type TrailGroup =
  | { g: 'one'; key: number; node: TrailNode }
  | { g: 'lane'; key: number; nodes: Array<Extract<TrailNode, { k: 'tool' }>>; turn: boolean }
  | { g: 'agents'; key: number; rows: AgentRow[]; turn: boolean };

// The status line the loop writes before a parallel lane ("3 tools running in parallel: …").
const LANE_NOTE = /^[0-9]+ tools running in parallel:/;

function groupTrail(nodes: TrailNode[]): TrailGroup[] {
  const out: TrailGroup[] = [];
  for (const [i, n] of nodes.entries()) {
    const last = out[out.length - 1];
    // The lane's own head already says "N calls at the same time", and the announcement sat BETWEEN
    // the narration and the group it introduces. Dropped only when the lane is actually drawn next.
    if (n.k === 'note' && !n.agent && LANE_NOTE.test(n.text)) {
      const nx = nodes[i + 1];
      if (nx && nx.k === 'tool' && (nx.e.lane ?? 1) > 1 && (nx.e.laneId ?? 0) > 0) continue;
    }
    if (n.k === 'tool' && (n.e.lane ?? 1) > 1 && (n.e.laneId ?? 0) > 0) {
      if (last && last.g === 'lane' && (last.nodes[0]!.e.laneId ?? -1) === n.e.laneId) {
        last.nodes.push(n);
        continue;
      }
      out.push({ g: 'lane', key: n.key, nodes: [n], turn: n.turn });
      continue;
    }
    if (n.k === 'note' && n.agent) {
      const row: AgentRow = { agent: n.agent, phase: n.phase ?? '', text: n.text, task: taskOf(n), said: n.said ?? '' };
      if (last && last.g === 'agents') {
        // one row per agent: the latest line about it wins, so "started" is replaced by "finished"
        // — but its QUESTION is carried across, because only the `start` line ever carries it and
        // a roster of three agents that does not say what any of them was asked is three names.
        // That is most of "I am not seeing multiple agents working".
        const at = last.rows.findIndex((r) => r.agent === row.agent);
        if (at >= 0) last.rows[at] = { ...row, task: row.task || last.rows[at]!.task, said: row.said || last.rows[at]!.said };
        else last.rows.push(row);
        continue;
      }
      out.push({ g: 'agents', key: n.key, rows: [row], turn: n.turn });
      continue;
    }
    // the rolled-up "agents working: A (3 calls), B (2 calls)" tick belongs to the roster above it
    if (n.k === 'note' && n.phase === 'tick' && last && last.g === 'agents') continue;
    out.push({ g: 'one', key: n.key, node: n });
  }
  return out;
}

/** One worker agent in the roster. `task` is its question, which only the `start` line carries. */
type AgentRow = { agent: string; phase: string; text: string; task: string; said: string };

/** The question out of an agent status line: "agent <name> started: <the question>". */
function taskOf(n: Extract<TrailNode, { k: 'note' }>): string {
  // The entry's own `task` field first: the agent's line is PATCHED in place while it works, so by
  // the time anyone reloads the run its text says "finished" and the question is only here.
  if (n.task) return n.task;
  if ((n.phase ?? '') !== 'start') return '';
  const m = /started:\s*([\s\S]+)$/.exec(n.text);
  return (m ? m[1]! : '').trim();
}

/** The counts that head the steps card — one sentence, computed in one place. */
function countsOf(nodes: TrailNode[]): { bits: string[]; pending: boolean; tools: number; inflight: number } {
  const tools = nodes.filter((n): n is Extract<TrailNode, { k: 'tool' }> => n.k === 'tool');
  const writes = tools.filter((t) => t.e.writes).length;
  const failed = tools.filter((t) => t.e.ok === false).length;
  // Cards still waiting for a result. More than one at a time is the whole visible difference the
  // parallel lanes make, and it is what the analyst asked to be able to SEE.
  const inflight = tools.filter((t) => t.e.ok === null).length;
  // WORKER AGENTS COUNT AS WORK DONE. A delegation is one tool call on this card and three agents
  // doing their own research underneath it — so a run that fanned out read "9 tool calls" and said
  // nothing at all about the twenty-seven calls its agents made, which is the collapsed card the
  // analyst sees by default. Distinct names, because a roster reports each agent several times.
  const agents = new Set(nodes.filter((n): n is Extract<TrailNode, { k: 'note' }> => n.k === 'note')
    .map((n) => n.agent ?? '').filter(Boolean)).size;
  const bits: string[] = [];
  if (tools.length) bits.push(`${tools.length} tool call${tools.length === 1 ? '' : 's'}`);
  else if (nodes.length) bits.push(`${nodes.length} note${nodes.length === 1 ? '' : 's'}`);
  if (agents) bits.push(`${agents} agent${agents === 1 ? '' : 's'}`);
  if (writes) bits.push(`${writes} write${writes === 1 ? '' : 's'}`);
  if (failed) bits.push(`${failed} refused`);
  return { bits, pending: inflight > 0, tools: tools.length, inflight };
}

/**
 * THE WORK — what the assistant is doing and what it called, as ONE collapsible section.
 *
 * There were two: a narration log ("What it did") beside a separate "Tool calls" card, which put
 * every step on screen twice and made the analyst line the two lists up by their numbers. Asked
 * for as *"Combine 'What it did' and 'Tool calls' into one. organize it better ... make sure the new
 * combine is able to be collapsed"*. One list of numbered steps now, and each step is:
 *   - what the assistant FOUND and what it does NEXT (its narration, the loud part);
 *   - a line naming the calls and — for one call — what came back, which is also the toggle for the
 *     step's full tool cards (arguments and results), so the evidence is one click away, in place;
 *   - the worker agents it started, each with its own latest line.
 * Milestones (a delegation planned, a nudge, a compaction) sit between the steps. The whole section
 * collapses to its head, which still says how much work there was and what the latest step found.
 * It is open for the turn being read and closed for the earlier turns of a conversation.
 */
type Dispatch = { key: number; calls: AiTranscriptEntry[]; cards: Array<Extract<TrailNode, { k: 'tool' }>> };
type LogItem =
  | { t: 'step'; key: number; n: number; lead: string; dispatches: Dispatch[]; agents: AgentRow[] }
  | { t: 'note'; key: number; text: string }
  | { t: 'say'; key: number; text: string };

/**
 * A STEP IS ONE MODEL TURN. A turn's calls can go out as several dispatches — a write always goes
 * out on its own, so a turn that wrote a note and three indicators is four dispatches — and numbering
 * the dispatches read "16 steps" for a 10-turn run, with most of them saying "part of the same move".
 * A dispatch starts a new step when it opens a model turn or carries narration of its own; otherwise
 * it is one more call line of the step it belongs to.
 */
function logItems(groups: TrailGroup[]): LogItem[] {
  const out: LogItem[] = [];
  let cur: Extract<LogItem, { t: 'step' }> | null = null;
  let n = 0;
  for (const g of groups) {
    const cards = g.g === 'lane' ? g.nodes : g.g === 'one' && g.node.k === 'tool' ? [g.node] : [];
    if (cards.length) {
      const lead = cards.map((x) => x.lead).find((l) => l.trim()) ?? '';
      const turnStart = g.g === 'lane' ? g.turn : cards[0]!.turn;
      const dispatch = { key: g.key, calls: cards.map((x) => x.e), cards };
      if (cur && !lead && !turnStart) {
        cur.dispatches.push(dispatch);
      } else {
        cur = { t: 'step', key: g.key, n: ++n, lead, dispatches: [dispatch], agents: [] };
        out.push(cur);
      }
    } else if (g.g === 'agents') {
      if (cur) cur.agents = [...cur.agents.filter((r) => !g.rows.some((x) => x.agent === r.agent)), ...g.rows];
    } else if (g.g === 'one' && g.node.k === 'note') {
      out.push({ t: 'note', key: g.key, text: g.node.text });
    } else if (g.g === 'one' && g.node.k === 'prose') {
      out.push({ t: 'say', key: g.key, text: g.node.text });
    }
  }
  return out;
}

/** "count_events ×2 · distinct_values" — what a step called, compactly. */
function callNames(calls: AiTranscriptEntry[]): string {
  const counts = new Map<string, number>();
  for (const c of calls) counts.set(c.name, (counts.get(c.name) ?? 0) + 1);
  return [...counts].map(([k, v]) => (v > 1 ? `${k} ×${v}` : k)).join(' · ');
}

const WorkLog = memo(function WorkLog({ nodes, live, startOpen, before = 0, tailPrefix, onPaint }: {
  nodes: TrailNode[]; live: boolean; startOpen: boolean;
  /** steps already shown in the log above this one, so the numbers go on */
  before?: number;
  /** Live only: the committed trailing prose, so the narration line being typed is the log's newest line. */
  tailPrefix?: string; onPaint?: () => void;
}) {
  const [open, setOpen] = useState(startOpen);
  // which steps have their tool cards showing — per step, so reading one call's arguments does not
  // unfold forty others
  const [detail, setDetail] = useState<Set<number>>(() => new Set());
  const toggleDetail = useCallback((n: number) => setDetail((s) => {
    const next = new Set(s);
    if (next.has(n)) next.delete(n); else next.add(n);
    return next;
  }), []);

  const tools = nodes.filter((n) => n.k === 'tool').length;
  // No calls in a finished turn: nothing to organise. The run talking about itself (an opening line,
  // a note) is shown plainly rather than inside a section labelled "0 steps".
  if (!tools && !live) {
    if (!nodes.length) return null;
    return (
      <div className="aic-bare">
        {nodes.map((n) => (n.k === 'prose'
          ? <Markdown key={n.key} className="md aic-prose aic-prose--quiet" text={n.text} />
          // A note is a NOTE BODY: markdown, often a table — every surface that shows one goes
          // through renderMarkdown, or the rows of a table run together into one line of pipes.
          : <Markdown key={n.key} className="md aic-bare__note" text={n.k === 'note' ? n.text : ''} />))}
      </div>
    );
  }

  const items = logItems(groupTrail(nodes));
  const steps = items.filter((i): i is Extract<LogItem, { t: 'step' }> => i.t === 'step');
  const { bits, inflight } = countsOf(nodes);
  const lastLead = [...steps].reverse().find((s) => s.lead.trim());
  const latest = lastLead ? splitNarration(lastLead.lead) : null;

  return (
    <section className={cx('nlog', live && 'nlog--live', !open && 'nlog--closed')} aria-label="The assistant's work">
      <button type="button" className="nlog__head" aria-expanded={open} onClick={() => setOpen((v) => !v)}>
        <span className="nlog__headtext">
          <span className="nlog__title">{live ? 'What it is doing' : 'What it did'}</span>
          <span className="nlog__meta">
            {[...(steps.length || !bits.length ? [`${steps.length} step${steps.length === 1 ? '' : 's'}`] : []), ...bits].join(' · ')}
          </span>
          {live && inflight > 1 && (
            <span className="aic-par" title="independent reads of one turn are dispatched together; writes are not">
              <span className="aic-par__dots" aria-hidden><i /><i /><i /></span>
              {inflight} running in parallel
            </span>
          )}
        </span>
        {live && <span className="spinner" style={{ width: 10, height: 10, borderWidth: 1.5 }} aria-hidden />}
        <span className="nlog__toggle" aria-hidden>{open ? <><Icon.Minus /> Collapse</> : <><Icon.Plus /> Expand</>}</span>
      </button>

      {/* Collapsed, the head still says where the work got to — the latest thing it found (or, if it
          has found nothing yet, what it is doing). */}
      {!open && latest && (
        <div className="nlog__peek">
          <span className="nlog__peekk">{latest.found ? 'Latest' : 'Now'}</span>
          <span className="nlog__peekv">{latest.found || latest.next}</span>
        </div>
      )}

      {open && (
        <ol className="nlog__list">
          {items.map((it, i) => {
            if (it.t === 'note') {
              return <li key={it.key} className="nlog__note"><Markdown className="md" text={it.text} /></li>;
            }
            if (it.t === 'say') {
              return <li key={it.key} className="nlog__say"><Narration text={it.text} /></li>;
            }
            const all = it.dispatches.flatMap((d) => d.calls);
            const refused = all.filter((c) => c.ok === false).length;
            const writes = all.some((c) => c.writes);
            const now = live && i === items.length - 1 && !tailPrefix;
            return (
              <li key={it.key} className={cx('nlog__step', now && 'nlog__step--now', writes && 'nlog__step--write',
                                              refused > 0 && 'nlog__step--bad')}>
                <span className="nlog__n" aria-hidden>{before + it.n}</span>
                <div className="nlog__body">
                  {it.lead.trim()
                    ? <Narration text={it.lead} />
                    : <div className="nlog__silent">No commentary for this step.</div>}
                  {it.dispatches.map((d) => {
                    const running = d.calls.filter((c) => c.ok === null).length;
                    const bad = d.calls.filter((c) => c.ok === false).length;
                    const wrote = d.calls.some((c) => c.writes);
                    const one = d.calls.length === 1 ? d.calls[0]! : null;
                    const shown = detail.has(d.key);
                    return (
                      <div key={d.key} className="nlog__dispatch">
                        <button type="button" className={cx('nlog__calls', bad > 0 && 'nlog__calls--bad')}
                                aria-expanded={shown} onClick={() => toggleDetail(d.key)}
                                title={shown ? 'hide these tool calls' : 'show these tool calls'}>
                          {running > 0 && live
                            ? <span className="spinner" style={{ width: 9, height: 9, borderWidth: 1.5 }} aria-hidden />
                            : bad ? <Icon.Warn /> : <Icon.Check />}
                          <span className="nlog__names">{callNames(d.calls)}</span>
                          {d.calls.length > 1 && <span className="nlog__tag">{d.calls.length} at once</span>}
                          {wrote && <span className="nlog__tag nlog__tag--write">changes the case</span>}
                          {one && one.ok !== null && !!one.summary && (
                            <span className="nlog__got">{one.ok ? '→ ' : 'refused — '}{one.summary}</span>
                          )}
                          {!one && bad > 0 && <span className="nlog__got">{bad} refused</span>}
                          <span className="nlog__more">{shown ? 'hide details' : 'details'}</span>
                        </button>
                        {shown && (
                          <div className="nlog__detail">
                            {d.cards.map((c) => <ToolCall key={c.key} e={c.e} live={live} />)}
                          </div>
                        )}
                      </div>
                    );
                  })}
                  {it.agents.length > 0 && (
                    <ul className="nlog__agents">
                      {it.agents.map((a) => (
                        <li key={a.agent} className={cx('nlog__agent', a.phase === 'end' && 'nlog__agent--done')}>
                          <span className="nlog__who">{a.agent}</span>
                          <span className="nlog__state">{a.phase === 'end' ? 'finished' : 'working'}</span>
                          {live && a.phase !== 'end' && <span className="spinner" style={{ width: 8, height: 8, borderWidth: 1.5 }} aria-hidden />}
                          {a.phase === 'end' && <span className="nlog__agentmeta">{a.text.replace(/^agent \S+ finished\s*[—-]\s*/, '')}</span>}
                          {!!a.task && <div className="nlog__agenttask">{a.task}</div>}
                          {!!a.said && <Narration className="nlog__agentsaid" text={a.said} />}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </li>
            );
          })}
          {live && tailPrefix !== undefined && (
            <LiveTail where="log" prefix={tailPrefix} onPaint={onPaint} className="" />
          )}
          {live && !items.length && !tailPrefix && (
            <li className="nlog__note">Starting the investigation…</li>
          )}
        </ol>
      )}
    </section>
  );
}, (a, b) => (
  a.live === b.live && a.startOpen === b.startOpen && a.tailPrefix === b.tailPrefix && a.onPaint === b.onPaint &&
  a.nodes.length === b.nodes.length && a.nodes.every((n, i) => sameNode(n, b.nodes[i]!))
));

/** An evidence-integrity signal. Never folded, never subdued — see the panel's header comment. */
function Warning({ text }: { text: string }) {
  return (
    <div className="aic-warn" role="alert">
      <Icon.Warn />
      <span>{text}</span>
    </div>
  );
}

/** The clock of a change, for the ledger's time column: `14:02:37` — the date is the run's. */
const clockOf = (iso: string): string => {
  const t = Date.parse(iso);
  return Number.isNaN(t) ? '' : new Date(t).toISOString().slice(11, 19);
};

/** A short noun per change family, for the ledger's kind tag. */
function changeFamily(tool: string): string {
  if (tool.includes('note')) return 'note';
  if (tool.includes('ioc')) return 'indicator';
  if (tool.includes('graph')) return 'graph';
  if (tool.includes('rule')) return 'rule';
  if (tool.includes('exclusion')) return 'exclusion';
  if (tool.includes('annotate')) return 'timeline';
  if (tool.includes('events')) return 'case set';
  if (tool.includes('case')) return 'case';
  return 'change';
}

/** `2 notes · 1 indicator · 1 graph` — the head's one-line breakdown of what is still on the case. */
function changeBreakdown(actions: AiAction[]): string {
  const families = new Map<string, number>();
  for (const a of actions) {
    if (a.undone) continue;
    const f = changeFamily(a.tool);
    families.set(f, (families.get(f) ?? 0) + 1);
  }
  const plural = (f: string, n: number) => (n === 1 ? f : f === 'case set' ? 'case set entries' : `${f}s`);
  return [...families].map(([f, n]) => `${n} ${plural(f, n)}`).join(' · ');
}

/**
 * The template's ARTIFACT CARD, carrying what the run did to the case — second only to the answer,
 * because it is the part that persists. CLOSED by default: the head says how much changed and of
 * what kind, and opening it shows a TIMELINE — the clock down a rail, one node per change, the
 * change itself as the line and the family it belongs to as a tag. Every entry is reversible in one
 * click; a reverted one stays on the rail as a hollow node, struck through, rather than disappearing.
 */
/**
 * The ledger is grouped by WHAT CHANGED, then chronological inside each group.
 *
 * A flat time-ordered list answered "in what order did it write?", which nobody asks. What the
 * analyst asks is "did it write any indicators?" and "what did it put on the timeline?" — and with
 * twenty rows of mixed families that is a scan of every line. Groups are ordered by the family's
 * first appearance, so the list still reads as the run's own sequence rather than as an alphabet.
 */
function byFamily(actions: AiAction[]): Array<[string, AiAction[]]> {
  const groups = new Map<string, AiAction[]>();
  for (const a of actions) {
    const f = changeFamily(a.tool);
    const bucket = groups.get(f);
    if (bucket) bucket.push(a); else groups.set(f, [a]);
  }
  return [...groups];
}

function Changes({ actions, busy, onUndo }: { actions: AiAction[]; busy: boolean; onUndo: () => void }) {
  const [open, setOpen] = useState(false);
  const active = actions.filter((a) => !a.undone).length;
  if (!actions.length) return null;
  const reverted = actions.length - active;
  const meta = (active === 0 ? 'everything reverted' : changeBreakdown(actions))
    + (reverted > 0 && active > 0 ? ` · ${reverted} reverted` : '');
  return (
    <section className={cx('aic-disc', 'aic-art', open && 'aic-disc--open')} aria-label="Changes this run made to the case">
      <div className="aic-disc__head">
        <button type="button" className="aic-disc__toggle" aria-expanded={open} onClick={() => setOpen((v) => !v)}>
          <span className={cx('aic-disc__tile', active === 0 && 'aic-disc__tile--idle')} aria-label={`${active} active changes`}>{active}</span>
          <span className="aic-disc__ident">
            <span className="aic-disc__title">Changes to this case</span>
            <span className="aic-disc__meta">{meta}</span>
          </span>
          <span className="aic-disc__state" aria-hidden>{open ? <><Icon.Minus /> Collapse</> : <><Icon.Plus /> Expand</>}</span>
        </button>
        {active > 0 && (
          <button type="button" className="aic-disc__act" onClick={onUndo} disabled={busy}>
            {busy ? 'Reverting…' : 'Revert all'}
          </button>
        )}
      </div>
      {open && (
        <ol className="aic-tl">
          {byFamily(actions).map(([family, rows]) => (
            <Fragment key={`g-${family}`}>
              <li className="aic-tl__group" aria-hidden>
                <span className="aic-tl__gname">{family}</span>
                <span className="aic-tl__gn">
                  {rows.filter((r) => !r.undone).length || rows.length}
                </span>
              </li>
              {rows.map((a) => {
              const Glyph = toolIcon(a.tool);
              const clock = clockOf(a.at);
              return (
                <li key={a.id} className={cx('aic-tl__item', a.undone && 'aic-tl__item--undone')}>
                  <span className="aic-tl__when">
                    {clock && <time dateTime={a.at} title={UTC(a.at)}>{clock}</time>}
                  </span>
                  <span className="aic-tl__node" aria-hidden><Glyph /></span>
                  <span className="aic-tl__body">
                    <span className="aic-tl__summary">{a.summary}</span>
                    <span className="aic-tl__sub">
                      <span className="aic-tl__kind" title={a.tool}>{changeFamily(a.tool)}</span>
                      <span className="aic-tl__what">{writeLabel(a.tool)}</span>
                      {a.undone && <span className="aic-tl__tag">reverted</span>}
                    </span>
                  </span>
                  </li>
                );
              })}
            </Fragment>
          ))}
        </ol>
      )}
    </section>
  );
}

/**
 * The history is a list of CONVERSATIONS, not of runs: a chat with four follow-ups is one entry, named
 * by the question that started it. Listing every turn separately would bury the conversation the
 * analyst is looking for under its own follow-ups, and opening turn three of a chat as if it were the
 * whole thing is exactly the context loss threads exist to fix.
 *
 * Grouping is by `threadId` over the page the server returned, so a thread whose earliest turns fell
 * off the end of the page is named by the oldest turn still present — degraded, never wrong.
 */
interface Thread { id: string; root: AiRun; latest: AiRun; turns: number; changes: number }

function threadsOf(runs: AiRun[]): Thread[] {
  const byThread = new Map<string, AiRun[]>();
  for (const r of runs) {
    const key = r.threadId || r.id;
    const got = byThread.get(key);
    if (got) got.push(r);
    else byThread.set(key, [r]);
  }
  const out: Thread[] = [];
  for (const [id, rows] of byThread) {
    // the listing is newest first; `startedAt` ties to the second, so `parentId` breaks the tie
    const ordered = [...rows].reverse();
    const root = ordered.find((r) => !r.parentId) ?? ordered[0]!;
    const latest = rows[0]!;
    out.push({
      id, root, latest, turns: rows.length,
      changes: rows.reduce((n, r) => n + r.actions.filter((a) => !a.undone).length, 0),
    });
  }
  return out;
}

/**
 * THE CANVAS PANEL: the template's 470px side panel, on its own darker ground, holding the
 * conversation history. Head (serif name, mono state, a pill-group of tabs, close), a body of
 * numbered mono lines, and a foot carrying a mono summary.
 */
function HistoryCanvas({ runs, busy, full, filter, onFilter, onOpen, onDelete, onClose }: {
  runs: AiRun[]; busy: boolean; full: boolean;
  filter: 'all' | 'changed'; onFilter: (v: 'all' | 'changed') => void;
  onOpen: (id: string) => void; onDelete: (id: string) => void; onClose: () => void;
}) {
  const threads = useMemo(() => threadsOf(runs), [runs]);
  const shown = useMemo(() => (filter === 'changed' ? threads.filter((t) => t.changes > 0) : threads), [threads, filter]);

  return (
    <aside className={cx('aic-canvas', full && 'aic-canvas--full')} aria-label="Past conversations">
      <div className="aic-canvas__head">
        <span className="aic-canvas__name">Conversations</span>
        <span className="aic-canvas__state">{busy && !runs.length ? 'loading' : `${threads.length} kept`}</span>
        <div className="aic-canvas__tabs" role="group" aria-label="Filter conversations">
          <button type="button" className={cx('aic-canvas__tab', filter === 'all' && 'is-on')}
            aria-pressed={filter === 'all'} onClick={() => onFilter('all')}>All</button>
          <button type="button" className={cx('aic-canvas__tab', filter === 'changed' && 'is-on')}
            aria-pressed={filter === 'changed'} onClick={() => onFilter('changed')}>Changed</button>
        </div>
        <button type="button" className="aic-canvas__close" onClick={onClose} aria-label="Close the conversation list">✕</button>
      </div>

      <div className="aic-canvas__body">
        {busy && !runs.length && (
          <div className="aic-hist__empty">
            <div className="aic-busy"><span className="spinner" style={{ width: 12, height: 12 }} />Loading conversations</div>
          </div>
        )}
        {!busy && !threads.length && (
          <div className="aic-hist__empty">
            <div className="aic-hist__empty-title">No conversations yet</div>
            <div className="aic-hist__empty-body">
              Ask the assistant to investigate something. Everything it says, every tool it calls and every change it
              makes to the case is kept here — a refresh, another tab or a server restart will not lose it.
            </div>
          </div>
        )}
        {!!threads.length && !shown.length && (
          <div className="aic-hist__empty">
            <div className="aic-hist__empty-body">
              None of the {threads.length} kept conversation{threads.length === 1 ? '' : 's'} changed the case.
            </div>
          </div>
        )}
        <ul className="aic-hist">
          {shown.map((t, i) => (
            <li key={t.id} className="aic-hist__row">
              <button type="button" className="aic-hist__open" onClick={() => onOpen(t.latest.id)}>
                <span className="aic-hist__n" aria-hidden>{String(i + 1).padStart(2, '0')}</span>
                <span className="aic-hist__text">
                  <span className="aic-hist__prompt">{t.root.prompt || '(no objective)'}</span>
                  <span className="aic-hist__meta">
                    <span className={cx('aic-state', `aic-state--${t.latest.state}`)}>{STATE_LABEL[t.latest.state]}</span>
                    <span title={RELATIVE(t.latest.startedAt)}>{UTC(t.latest.startedAt)}</span>
                    {t.turns > 1 && <span>{t.turns} turns</span>}
                    {t.root.caseName && <span>{t.root.caseName}</span>}
                    {t.changes > 0 && (
                      <span className="aic-hist__writes">
                        {t.changes} change{t.changes === 1 ? '' : 's'}
                      </span>
                    )}
                  </span>
                </span>
              </button>
              <button
                type="button"
                className="aic-hist__del"
                title={t.turns > 1 ? 'Delete the latest turn of this conversation' : 'Delete this conversation'}
                aria-label={`Delete conversation: ${t.root.prompt.slice(0, 60)}`}
                onClick={() => onDelete(t.latest.id)}
              >
                <Icon.Trash />
              </button>
            </li>
          ))}
        </ul>
      </div>

      <div className="aic-canvas__foot">
        <span>
          {shown.length} of {threads.length} shown · kept on the server
        </span>
      </div>
    </aside>
  );
}

/* ─────────────────────────────────── the panel ─────────────────────────────────── */

/**
 * ONE TURN of a conversation: the analyst's question as a bubble, then the assistant's work on it.
 *
 * The same component renders a past turn, the current finished turn and the live one, because they are
 * the same thing at different moments — and because two renderers would drift, which on this screen
 * means one of them eventually shows a write as a read.
 *
 * ORDER. Live, the order IS the point: the steps card sits above the prose (exactly where the template
 * puts it) and fills while the answer streams underneath, so the work can be watched. Finished, the
 * PRIORITY is the point and the documented rule stands — warnings, then the ANSWER, then what it
 * changed in the case, then how it got there, collapsed.
 */
/** A run that ended on something other than its own conclusion — a limit, a provider that would
 *  not parse its calls, a fold that could not fit, an error — can be picked up from where it stopped
 *  with one click. The follow-up is seeded with the turn's record (ai/continuation.py marks a turn
 *  cut short by a limit as such), so it resumes rather than re-answers. */
const CONTINUE_PROMPT = 'Continue the investigation from where it stopped: pick up the lines of enquiry '
  + 'left unfinished, record what you find in the case as you go, then report.';
function canContinue(run: AiRun): boolean {
  if (run.state === 'running') return false;
  if (run.state === 'error' || run.state === 'stopped') return true;
  return !!run.reason && run.reason !== 'complete';
}

function Turn({ run, entries, live, latest = true, undoing, onUndo, onRetry, onContinue, onStreamPaint }: {
  /** false for the earlier turns of a conversation: their work section starts collapsed */
  latest?: boolean;
  run: AiRun; entries: AiTranscriptEntry[]; live: boolean; undoing: boolean;
  onUndo: (id: string) => void; onRetry: (run: AiRun) => void; onContinue: (run: AiRun) => void;
  /** Called after each frame of the live tail paints — the panel pins the scroller with it,
   *  because the panel itself no longer re-renders while the text grows. */
  onStreamPaint?: () => void;
}) {
  const blocks = useMemo(() => toBlocks(entries), [entries]);
  const warnings = useMemo(
    () => blocks.filter((b): b is Extract<Block, { kind: 'warning' }> => b.kind === 'warning'), [blocks]);
  const prose = useMemo(
    () => blocks.filter((b) => b.kind === 'prose').map((b) => (b as { text: string }).text).join('\n').trim(), [blocks]);
  // The stream usually IS the report, so `answer` prefers the persisted one and falls back to the
  // prose a stopped run managed to write. Prose already contained in the answer is not repeated in
  // the steps card; prose that is NOT part of it stays there rather than being silently dropped.
  const answer = ((run.answer ?? '').trim()) || (live ? '' : prose);
  const trailBlocks = useMemo(() => blocks.filter((b) => {
    if (b.kind === 'warning') return false;
    if (b.kind !== 'prose') return true;
    const t = b.text.trim();
    return !(t && answer.includes(t));
  }), [blocks, answer]);
  const ranFor = run.endedAt ? spanOf(run.startedAt, run.endedAt) : '';

  const nodes = useMemo(() => trailNodes(trailBlocks), [trailBlocks]);

  // LIVE: the calls are ONE card, above the prose, not a card per model turn interleaved with it.
  // Threading tool cards through the answer meant the thing being read moved down the page every time
  // a call landed, and the reading column was broken into fragments by cards that are deliberately
  // secondary. Turn breaks are kept, so the sequence is still legible inside the card.
  // ...and the NARRATION RIDES WITH ITS CALLS while the run is live too. It used to be filtered out
  // of the card and printed underneath as a separate column of quiet paragraphs, so the account of
  // the work and the work itself were two lists the analyst had to line up by eye — and only once
  // the run finished did each line move onto its card. Only the TRAILING prose stays outside: until a
  // call arrives after it, it may be the report being written.
  const trailing = blocks.length && blocks[blocks.length - 1]!.kind === 'prose'
    ? blocks[blocks.length - 1] as Extract<Block, { kind: 'prose' }> : null;
  // A report stays where it was typed while a closing check runs, with the work that follows it below.
  // Moved into the log it took a whole page out from under the reader the moment it was finished.
  const liveParts = useMemo(() => {
    const parts: { nodes: TrailNode[]; report: string; before: number }[] = [];
    let before = 0;
    const add = (part: Block[], report: string) => {
      const nodes = trailNodes(part);
      parts.push({ nodes, report, before });
      if (report) before += logItems(groupTrail(nodes)).filter((x) => x.t === 'step').length;
    };
    const upto = trailing ? blocks.length - 1 : blocks.length;
    let from = 0;
    for (let i = 0; i < upto; i++) {
      const b = blocks[i]!;
      if (b.kind !== 'prose' || !reportLike(b.text) || !endedTurn(blocks, i)) continue;
      add(blocks.slice(from, i), b.text);
      from = i + 1;
    }
    add(blocks.slice(from, upto), '');
    return parts;
  }, [blocks, trailing]);

  return (
    /* A TURN IS ONE THING, and it has to look like one. The question and its answer used to be two
       siblings of the thread column on the same 34px rhythm as everything else, so in a conversation
       of three exchanges nothing said where one ended and the next began — a follow-up's bubble sat
       below the previous answer's cards at exactly the gap that separated that answer's own parts.
       The turn is an <article> now: its parts sit closer together than turns sit apart, and a turn
       after the first opens on a hairline. */
    <article className="aic-turn">
      {/* THE OBJECTIVE — the template's right-aligned bubble. */}
      <div className="aic-user">
        <div className="aic-user__bubble">{run.prompt}</div>
        {run.focus && <div className="aic-user__ctx">context: {run.focus}</div>}
        <div className="aic-micros">
          <CopyMicro text={run.prompt} what="the objective" />
          <span className="aic-micro aic-micro--stamp" title={RELATIVE(run.startedAt)}>{UTC(run.startedAt)}</span>
        </div>
      </div>

      {/* THE ASSISTANT — no bubble: steps card, prose, artifact card, actions. */}
      <div className="aic-asst" {...(live ? { 'aria-live': 'polite' as const, 'aria-busy': true } : {})}>
        {/* WHO IS ANSWERING, AND HOW IT WENT — one quiet line, above the answer it belongs to.
            A user message is a bubble and an assistant message is deliberately not one (§9), which
            left the answer with nothing to start it: prose simply began, and what the run cost and
            how it ended was two separate rows of micro-text at the FOOT of the turn — `aic-acts`
            carrying the state and the clock, `aic-meta` carrying the calls, the span and the model.
            Both of those are the turn's identity, not its actions, so they read better as a header
            and leave `aic-acts` to hold only things you can press. */}
        <div className="aic-sig">
          <span className="aic-sig__who">{run.model || 'assistant'}</span>
          <span className="aic-sig__rule" aria-hidden />
          {live ? (
            <span className="aic-sig__live">
              <span className="spinner" style={{ width: 9, height: 9, borderWidth: 1.5 }} />working
            </span>
          ) : (
            <>
              {run.toolCalls > 0 && (
                <span className="aic-sig__fig">{run.toolCalls} call{run.toolCalls === 1 ? '' : 's'}</span>
              )}
              {!!ranFor && <span className="aic-sig__fig">{ranFor}</span>}
              {run.reason && run.reason !== 'complete' && (
                <span className="aic-sig__fig" title="how the run ended">{run.reason.replace(/_/g, ' ')}</span>
              )}
              <span className={cx('aic-state', `aic-state--${run.state}`)}>{STATE_LABEL[run.state]}</span>
            </>
          )}
        </div>
        {live ? (
          <>
            {warnings.map((w) => <Warning key={w.key} text={w.text} />)}
            {/* THE WORK: every step, what it found and did, with its tool calls one click away. */}
            {liveParts.map((p, i) => {
              const last = i === liveParts.length - 1;
              return (
                <Fragment key={i}>
                  <WorkLog nodes={p.nodes} before={p.before} live={last} startOpen onPaint={last ? onStreamPaint : undefined}
                           tailPrefix={last && trailing ? trailing.text : ''} />
                  {!!p.report && <Markdown className="md aic-prose" text={p.report} />}
                </Fragment>
              );
            })}
            {/* The report, once the text being written is shaped like one (see `reportLike`); a
                narration line is typed into the log instead. The last settled block is the prefix so
                a sentence that straddles a commit stays ONE paragraph. See the note on `liveTail`. */}
            <LiveTail onPaint={onStreamPaint} className="md aic-prose" prefix={trailing ? trailing.text : ''} />
            <Changes actions={run.actions} busy={undoing} onUndo={() => onUndo(run.id)} />
          </>
        ) : (
          <>
            {warnings.map((w) => <Warning key={w.key} text={w.text} />)}
            {run.interrupted && <Warning text={run.error || 'The server restarted while this run was going.'} />}
            {!run.interrupted && run.state === 'error' && !!run.error && <Warning text={run.error} />}

            {answer
              ? <Markdown className="md aic-prose" text={answer} />
              : (
                <div className="aic-note">
                  {run.state === 'stopped'
                    ? 'Stopped before the assistant wrote a report. Anything it had already changed is listed below and can be reverted.'
                    : 'This run produced no report.'}
                </div>
              )}

            <Changes actions={run.actions} busy={undoing} onUndo={() => onUndo(run.id)} />
            <WorkLog nodes={nodes} live={false} startOpen={latest || !answer} />

            {run.transcriptTruncated && (
              <div className="aic-note">This transcript was long and its earliest lines were dropped; the report and the change list are complete.</div>
            )}

            <div className="aic-acts">
              {!!answer && <CopyMicro text={answer} what="the answer" />}
              <Micro label="⟳ Retry" title="Ask the same objective again" onClick={() => onRetry(run)} />
              {canContinue(run) && (
                <Micro label="→ Continue" title="Continue the investigation from where this turn stopped"
                  onClick={() => onContinue(run)} />
              )}
              <span className="aic-acts__spacer" />
              {run.endedAt && (
                <span className="aic-acts__time" title={RELATIVE(run.endedAt)}>{UTC(run.endedAt)}</span>
              )}
            </div>

          </>
        )}
      </div>
    </article>
  );
}


/** The report's blocks in the newest turn of `box`. */
const reportBlocks = (box: HTMLElement): HTMLElement[] =>
  [...([...box.querySelectorAll('.aic-turn')].pop()?.querySelectorAll<HTMLElement>('.aic-asst .aic-prose > *') ?? [])];

/** One block of a report, by its words (and which of them, if they are repeated), and where it was drawn. */
interface Place { text: string; nth: number; top: number }

/**
 * The text being read stays where it is when the run ends.
 *
 * Live, the work comes first and the report is typed under it; finished, the report comes first. The
 * swap moved the paragraph being read by the height of the work, 430 to 600 px in one frame.
 */
class KeepPlace extends Component<{
  id: string; live: boolean; box: RefObject<HTMLElement>; following: () => boolean; onKept: () => void; children: ReactNode;
}> {
  getSnapshotBeforeUpdate(prev: Readonly<KeepPlace['props']>): Place | null {
    const box = this.props.box.current;
    if (!box || !prev.live || this.props.live || prev.id !== this.props.id) return null;
    const view = box.getBoundingClientRect();
    const all = reportBlocks(box);
    const seen = all.filter((e) => {
      const r = e.getBoundingClientRect();
      return !!e.textContent && r.bottom > view.top && r.top < view.bottom;
    });
    // following: the line just written; reading further up: the block at the top of the view
    const at = this.props.following() ? seen[seen.length - 1] : seen[0];
    if (!at) return null;
    const text = at.textContent!;
    return { text, nth: all.filter((e) => e.textContent === text).indexOf(at), top: at.getBoundingClientRect().top };
  }

  componentDidUpdate(_p: unknown, _s: unknown, was: Place | null) {
    const box = this.props.box.current;
    if (!was || !box) return;
    // `startsWith`: the last words may land in the same render
    const same = reportBlocks(box).filter((e) => e.textContent!.startsWith(was.text));
    const now = same[Math.min(was.nth, same.length - 1)];
    if (!now) return;
    box.scrollTop += now.getBoundingClientRect().top - was.top;
    this.props.onKept();
  }

  render() { return this.props.children; }
}

/** The question being typed, kept while the panel is closed: Escape is one key away from half a page. */
let draft = '';

export function AiPanel({ target, onClose }: { target: AiTarget; onClose: () => void }) {
  const settings = useSettings();
  const qc = useQueryClient();
  const toast = useToast();
  const provider = settings.data?.ai.provider;

  const [view, setView] = useState<'chat' | 'history'>('history');
  const [histFilter, setHistFilter] = useState<'all' | 'changed'>('all');
  const [prompt, setPrompt] = useState(() => draft);
  useEffect(() => { draft = prompt; }, [prompt]);
  // Which SAVED SYSTEM PROMPT the next run uses (Settings → System prompts). `null` = whatever the
  // settings default is, '' = the built-in prompt alone, an id = that prompt. Remembered per browser,
  // because an analyst who picked a prompt for a case is going to want it on the next question too.
  const systemPrompts = useQuery({ queryKey: qk.aiSystemPrompts, queryFn: api.aiSystemPrompts, staleTime: 60_000 });
  const [spChoice, setSpChoice] = useState<string | null>(() => {
    try { const v = localStorage.getItem(SP_KEY); return v === null ? null : v; } catch { return null; }
  });
  const pickSystemPrompt = useCallback((v: string | null) => {
    setSpChoice(v);
    try { if (v === null) localStorage.removeItem(SP_KEY); else localStorage.setItem(SP_KEY, v); } catch { /* ignore */ }
  }, []);
  const [run, setRun] = useState<AiRun | null>(null);
  // The FINISHED earlier turns of the open conversation, oldest first. `run` is always the latest one.
  const [thread, setThread] = useState<AiRun[]>([]);
  const [entries, setEntries] = useState<AiTranscriptEntry[]>([]);
  const [runs, setRuns] = useState<AiRun[]>([]);
  const [loadingRuns, setLoadingRuns] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [stopping, setStopping] = useState(false);
  const [undoingId, setUndoingId] = useState<string | null>(null);
  // Whether the panel is following the bottom of the transcript. The REF is the one that decides —
  // see the scroll effect below for why state cannot; the state copy only renders "Jump to latest".
  const [atBottom, setAtBottom] = useState(true);
  const atBottomRef = useRef(true);
  const lastTopRef = useRef(0);
  const follow = useCallback((on: boolean) => {
    if (atBottomRef.current === on) return;
    atBottomRef.current = on;
    setAtBottom(on);
  }, []);
  const [detached, setDetached] = useState<boolean>(() => {
    try { return localStorage.getItem(AI_DETACHED_KEY) === '1'; } catch { return false; }
  });
  const setMode = useCallback((v: boolean) => {
    setDetached(v);
    try { localStorage.setItem(AI_DETACHED_KEY, v ? '1' : '0'); } catch { /* private mode: it still works, it just forgets */ }
  }, []);

  const abortRef = useRef<AbortController | null>(null);
  /**
   * WHICH CONVERSATION IS ON SCREEN. Several things write into it as they arrive - the stream of a run
   * this tab started, the polls of one it rejoined, the answer to "open this one", the rejoin on mount -
   * and each may land after the analyst has moved on to another.
   * `askedRef` counts what the analyst asked to see: an answer that is no longer the latest ask is
   * dropped. `shown` moves when the conversation on screen is replaced, and restarts the polling.
   */
  const askedRef = useRef(0);
  const [shown, setShown] = useState(0);
  const shownRef = useRef(0);
  const replaced = useCallback(() => { shownRef.current += 1; setShown(shownRef.current); }, []);
  // The live `tool_call` event does not say whether a tool writes, and a write drawn as a read is the
  // one distinction this screen must not get wrong. Ask the registry once; fall back to the literal.
  const writeToolsRef = useRef<Set<string>>(WRITE_TOOLS);
  // The run THIS tab is reading over SSE. It is STATE, not a ref, because the polling effect below has
  // to re-evaluate the moment the stream ends — a dropped SSE connection must hand over to polling.
  const [streamingId, setStreamingId] = useState<string | null>(null);
  const sseSeqRef = useRef(0);
  const bodyRef = useRef<HTMLDivElement>(null);
  const shellRef = useRef<HTMLDivElement>(null);
  const promptRef = useRef<HTMLTextAreaElement>(null);
  const entriesRef = useRef<AiTranscriptEntry[]>([]);
  entriesRef.current = entries;
  // Read inside startRun to move the turn that is ending onto the thread. State would be stale there:
  // the callback closes over the render that created it, and a follow-up is sent from the NEXT one.
  const runRef = useRef<AiRun | null>(null);
  runRef.current = run;

  const live = run?.state === 'running';

  /** Anything the agent touched invalidates the screens that render it. */
  const refreshWorkspace = useCallback(() => {
    // `case-detail` and `cases` were missing here, so the case screen's own query (header, counts,
    // the graph section) never refetched on a write. The live bus (hooks/useLiveWorkspace.ts) now
    // does this for every tab; this stays as the immediate path for the tab holding the stream.
    for (const key of [['case'], ['cases'], ['case-detail'], ['iocs'], ['timeline'], ['timeline-iocs'], ['graph'], ['case-set'], ['notes'], ['events']]) {
      void qc.invalidateQueries({ queryKey: key });
    }
  }, [qc]);

  const loadHistory = useCallback(async () => {
    try {
      const r = await api.aiRuns(100);
      setRuns(r.runs);
      return r.runs;
    } catch {
      return [] as AiRun[];
    } finally {
      setLoadingRuns(false);
    }
  }, []);

  /** Stop reading the stream this tab holds. The run goes on at the server; opened again, it is polled. */
  const leaveStream = useCallback(() => {
    abortRef.current?.abort();
    abortRef.current = null;
    setStreamingId(null);
    setStopping(false);
  }, []);

  /**
   * Open a stored (or in-flight) CONVERSATION — every turn of it, not just the run that was clicked.
   * Opening one turn of a chat and calling it the conversation is how a follow-up loses the context
   * the analyst can see it should have.
   */
  const openRun = useCallback(async (id: string) => {
    const ask = ++askedRef.current;
    setView('chat');
    setError(null);
    try {
      const t = await api.aiThread(id);
      const rows = t.runs;
      const last = rows[rows.length - 1];
      if (ask !== askedRef.current || !last) return;
      leaveStream();
      replaced();
      setThread(rows.slice(0, -1));
      setRun({ ...last, transcript: [] });
      setEntries(last.transcript);
      follow(true);          // opening a conversation lands at its end
    } catch (e) {
      if (ask === askedRef.current) setError(errMsg(e));
    }
  }, [follow, leaveStream, replaced]);

  /* ── the write surface, straight from the registry ──────────────────────────── */
  useEffect(() => {
    let alive = true;
    void api.aiTools()
      .then((r) => {
        if (!alive) return;
        const s = new Set(r.tools.filter((t) => t.writes).map((t) => t.name));
        if (s.size) writeToolsRef.current = s;
      })
      .catch(() => { /* keep the literal above — it is the same list, just compiled in */ });
    return () => { alive = false; };
  }, []);

  /* ── on mount: rejoin a run in flight, otherwise show the history ───────────── */
  useEffect(() => {
    let cancelled = false;
    void (async () => {
      const rows = await loadHistory();
      if (cancelled || askedRef.current) return;      // already opened, asked or started something
      const inflight = rows.find((r) => r.state === 'running');
      if (inflight) void openRun(inflight.id);
    })();
    return () => { cancelled = true; };
  }, [loadHistory, openRun]);

  /* ── polling: the rejoin path (any tab that is not the one streaming) ───────── */
  useEffect(() => {
    const id = run?.id;
    if (!id || run?.state !== 'running' || streamingId === id) return;
    let stop = false;
    let timer = 0;
    // THE REJOIN PATH TYPES TOO. It used to merge each poll straight into the transcript, so the
    // paragraph being written grew by a whole poll's worth at once — a median jump of 138 characters,
    // every time the panel had been closed and reopened, the page refreshed, or a second tab looked.
    // Now each poll is fed to the same player the SSE path uses: new characters of a text entry are
    // `text`, every other change is an `event`, and the transcript shows only what has been typed.
    //
    // `recv` is what the SERVER has sent (the cursor and the diffs read it); `committed` is how much of
    // each text entry has been typed into the transcript. They differ only while the player is behind.
    const mine = () => runRef.current?.id === id && shownRef.current === shown;
    const recv = new Map<number, AiTranscriptEntry>(entriesRef.current.map((e) => [e.seq, e]));
    const committed = new Map<number, number>();
    const applied = new Set<number>(entriesRef.current.map((e) => e.seq));
    for (const e of entriesRef.current) if (e.kind === 'text') committed.set(e.seq, e.text.length);
    let typingSeq = -1;       // the entry the player is typing into, at PLAY time
    let queuedSeq = -1;       // ...and the one the last queued text belongs to, at QUEUE time
    const player = createPlayer({
      // a poll lands every ~0.5 s, so the window and the lag have to be able to span that
      windowMs: 2500,
      lagMaxMs: 2200,
      commit: (t) => {
        const seq = typingSeq;
        const full = recv.get(seq);
        if (!mine() || !full) return;
        const n = (committed.get(seq) ?? 0) + t.length;
        committed.set(seq, n);
        applied.add(seq);
        const text = full.text.slice(0, n);
        setEntries((prev) => {
          const cur = prev.find((e) => e.seq === seq);
          // something else (Stop's own refresh) may already have put more of it on screen
          if (cur && cur.text.length > text.length && cur.text.startsWith(text)) return prev;
          return mergeEntries(prev, [{ ...full, text }]);
        });
      },
    });
    const place = (e: AiTranscriptEntry) => {
      applied.add(e.seq);
      if (mine()) setEntries((prev) => mergeEntries(prev, [e]));
    };
    const cursor = (): number => {
      let last: AiTranscriptEntry | undefined;
      for (const e of recv.values()) if (!last || e.seq > last.seq) last = e;
      return last ? cursorOf([last], true) : 0;
    };
    const tick = async () => {
      try {
        const r = await api.aiRun(id, cursor());
        if (stop) return;
        for (const e of [...r.transcript].sort((a, b) => a.seq - b.seq)) {
          const before = recv.get(e.seq);
          recv.set(e.seq, e);
          if (e.kind === 'text') {
            const had = before ? before.text : '';
            if (before && !e.text.startsWith(had)) {
              // rewritten rather than extended (a clip): show it as it now is
              const seq = e.seq;
              player.event(() => { committed.set(seq, e.text.length); place(e); });
              continue;
            }
            const add = e.text.slice(had.length);
            if (!add) continue;
            if (queuedSeq !== e.seq) {
              const seq = e.seq;
              queuedSeq = seq;
              player.event(() => { typingSeq = seq; });
            }
            player.text(add);
          } else if (applied.has(e.seq)) {
            // a PATCH to something already on screen (a tool result landing): it takes no new place
            // in the sequence, so it does not wait — a finished card must not keep spinning
            place(e);
          } else {
            player.event(() => place(e));
          }
        }
        const snap: AiRun = { ...r, transcript: [] };
        if (r.state === 'running') {
          setRun((prev) => (prev && prev.id === id ? snap : prev));
          timer = window.setTimeout(tick, POLL_LIVE_MS);
        } else {
          // The run is over, but its last words may still be typing: the state changes (and the
          // finished layout replaces the live one) once they have been.
          player.event(() => setRun((prev) => (prev && prev.id === id ? snap : prev)));
          void player.end().then(() => { refreshWorkspace(); void loadHistory(); });
        }
      } catch (e) {
        if (stop) return;
        if (e instanceof ApiError && e.status === 404) {
          // deleted from another tab, or the history was cleared
          setRun((prev) => (prev && prev.id === id ? { ...prev, state: 'error', error: 'This conversation is no longer on the server.' } : prev));
        } else timer = window.setTimeout(tick, POLL_MS * 3);
      }
    };
    timer = window.setTimeout(tick, POLL_LIVE_MS);
    return () => {
      stop = true;
      window.clearTimeout(timer);
      // Still this run on screen (it ended, or Stop): apply what is queued. Another run: drop it.
      if (mine()) player.flush(); else player.abort();
    };
  }, [run?.id, run?.state, streamingId, shown, refreshWorkspace, loadHistory]);

  /* ── starting a run: SSE for per-token prose in the tab that asked ──────────── */
  const startRun = useCallback((objective: string, continueFrom?: string) => {
    const text = objective.trim();
    if (!text) return;
    // The turn that is ending moves onto the thread with the transcript this tab has, so the chat does
    // not blink back to a single turn while the follow-up starts.
    const previous = continueFrom ? runRef.current : null;
    askedRef.current += 1;
    replaced();
    abortRef.current?.abort();
    const ac = new AbortController();
    abortRef.current = ac;
    const rid = `run-${Date.now().toString(36)}${Math.random().toString(36).slice(2, 8)}`;
    const focus = focusOf(target);

    setStreamingId(rid);
    sseSeqRef.current = 0;
    setView('chat');
    setError(null);
    setStopping(false);
    if (previous) setThread((prev) => [...prev, { ...previous, transcript: entriesRef.current }]);
    else setThread([]);
    setEntries([]);
    // The tail is module state, not React state, so it does NOT go with the transcript: a few
    // characters still playing out from the previous turn would be the first thing on the new one.
    liveTail.set('');
    follow(true);            // a new turn always starts by following it
    setRun({
      id: rid, prompt: text, focus: focus ?? '', model: settings.data?.ai.model ?? '',
      parentId: continueFrom ?? '', threadId: previous?.threadId || rid,
      caseId: '', caseName: '', startedAt: new Date().toISOString(), endedAt: '', updatedAt: '',
      state: 'running', reason: '', steps: 0, toolCalls: 0, answer: '', error: '', interrupted: false,
      actions: [], unverifiedCitations: [], transcript: [], transcriptSeq: 0, transcriptTruncated: false,
    });
    setPrompt('');

    const body: AiInvestigateRequest = { prompt: text, runId: rid };
    if (focus) body.focus = focus;
    if (continueFrom) body.continueFrom = continueFrom;
    // A remembered choice that names a prompt since deleted is dropped here rather than sent: the
    // server would warn and run on the built-in prompt, but the picker should not keep offering it.
    // Until the list has loaded the choice is sent as it is.
    const spKnown = !spChoice || !systemPrompts.data || systemPrompts.data.prompts.some((p) => p.id === spChoice);
    if (spChoice !== null && spKnown) body.systemPromptId = spChoice;

    // Prose arrives one TOKEN at a time, in bursts, interleaved with tool calls and status lines. All
    // of it goes through ONE player (see `createPlayer`): text is typed at a smoothed rate a short lag
    // behind the wire, and every other event is applied the moment the text ahead of it has been typed
    // — so a tool card can never appear ahead of the sentence that introduced it, and nothing is ever
    // dumped to keep that order.
    //
    // `commit` is the expensive step — it moves the typed-out text into the transcript — and the player
    // calls it only before an event is applied and at the end, which is why the ORDER on screen is the
    // stream's. Painting in between touches `liveTail` alone, i.e. one memoised leaf.
    const commit = (t: string) => {
      if (ac.signal.aborted) return;
      setEntries((prev) => {
        const last = prev[prev.length - 1];
        if (last?.kind === 'text') return [...prev.slice(0, -1), { ...last, text: last.text + t }];
        return [...prev, { ...blank(++sseSeqRef.current, 'text'), text: t }];
      });
    };
    const player = createPlayer({ commit });
    // A run replaced by another (`startRun` aborts the old stream) or a panel unmounting: nothing more of
    // this stream may be painted or applied, or the previous run's tail lands on the next conversation.
    ac.signal.addEventListener('abort', () => player.abort());

    const push = (e: Partial<AiTranscriptEntry> & { kind: AiTranscriptEntry['kind'] }) => {
      setEntries((prev) => [...prev, { ...blank(++sseSeqRef.current, e.kind), ...e }]);
    };

    let liveId = rid;                                 // the server's id for this run, once it says so
    let started = false;
    const was = previous && { run: previous, entries: entriesRef.current };
    api
      .aiInvestigate(body, (ev: AiRunEvent) => {
        if (ac.signal.aborted) return;
        if (ev.type === 'delta') player.text(ev.text);
        else player.event(() => apply(ev));
      }, ac.signal)
      // The rest of the text is TYPED OUT, not dumped: `end` resolves once everything queued (the
      // `done` event included) has played.
      .then(() => player.end())
      .catch((e: unknown) => {
        if (ac.signal.aborted) return;
        player.flush();
        setError(errMsg(e));
      })
      .finally(() => {
        // Hand over to the polling path: it reads the PERSISTED record, which is authoritative and is
        // exactly what a refresh would show. A dropped stream no longer means a lost run.
        //
        // The transcript is REPLACED wholesale here, not merged: while streaming, entries carry
        // locally-minted seq numbers (prose is coalesced differently server-side), so merging a server
        // tail onto them would collide on seq and interleave two numbering schemes. Not for a stream
        // that was ABORTED: that means another run replaced this one, and its transcript is on screen.
        if (ac.signal.aborted) return;
        // A dropped stream usually means the server cannot be reached for a moment either. Wait for it:
        // polling must start from the server's own transcript, not from the numbers this stream minted.
        const settled = async (): Promise<AiRun | null> => {
          for (let wait = 500; ; wait = Math.min(8000, wait * 2)) {
            try { return await api.aiRun(liveId); } catch (e) {
              const gone = e instanceof ApiError && e.status >= 400 && e.status < 500;
              if (!started || ac.signal.aborted || gone) throw e;
              await new Promise((res) => window.setTimeout(res, wait));
            }
          }
        };
        void settled()
          .then((r) => {
            if (ac.signal.aborted || !r) return;
            setEntries(r.transcript);
            setRun((prev) => (prev && (prev.id === rid || prev.id === r.id) ? { ...r, transcript: [] } : prev));
            setError(null);          // the record carries its own error; a lost stream is not one
          })
          .catch(() => {
            if (ac.signal.aborted || started) return;     // keep what the stream already showed
            // The question never reached the server. Give it back and step off a turn that does not
            // exist: left "running" it waited for ever, and a follow-up to it had no conversation.
            setRun((prev) => (prev?.id === rid ? was?.run ?? null : prev));
            if (was) setThread((prev) => prev.filter((r) => r.id !== was.run.id));
            setEntries(was?.entries ?? []);
            setPrompt((p) => p || text);
          })
          .finally(() => {
            if (!ac.signal.aborted) setStreamingId(null);
            void loadHistory();
          });
      });

    function apply(ev: AiRunEvent) {
      switch (ev.type) {
        case 'run':
          setRun((r) => (r ? {
            ...r, id: ev.runId, model: ev.model,
            threadId: ev.threadId ?? r.threadId, parentId: ev.parentId ?? r.parentId,
          } : r));
          liveId = ev.runId;
          started = true;
          setStreamingId(ev.runId);
          break;
        case 'status':
          // `agent` / `phase` / `task` MUST ride along. They were dropped here, so while a run was
          // STREAMING the trail could never fold worker-agent lines into the roster (no "3 working"
          // chip, no per-agent rows) — it appeared only after the run ended and the persisted
          // transcript replaced this one. Reported, three times, as "I'm not seeing multiple agents
          // working": they were working, and the one tab watching them live could not show it.
          push({ kind: 'status', text: ev.text, agent: ev.agent, phase: ev.phase, task: ev.task, said: ev.said });
          break;
        case 'step':
          push({ kind: 'step', step: ev.step });
          break;
        case 'delta':
          player.text(ev.text);     // never reached: deltas go straight to the player above
          break;
        case 'tool_call':
          // ...and `laneId`, for the same reason: `groupTrail` brackets calls that share one, so
          // without it the "N calls at the same time" block never formed during a live run.
          push({ kind: 'tool', id: ev.id, name: ev.name, args: ev.arguments, lane: ev.lane ?? 1,
                 laneId: ev.laneId, writes: writeToolsRef.current.has(ev.name) });
          break;
        case 'tool_result':
          // Match on the call id; fall back to the LAST unfinished call of the same name. The card's
          // spinner is what says "this is still running", so a result that matches nothing leaves it
          // spinning for the rest of the run — reported as "the spinner on tool calls does not stop
          // when the call is completed". The server now stamps both events with the same id (a
          // provider that omits one made every card carry `id: null`); this is the belt to that
          // brace, and it also covers a stream that drops a frame.
          setEntries((prev) => {
            let hit = prev.findIndex((e) => e.kind === 'tool' && e.id === ev.id && e.ok === null);
            if (hit < 0) hit = prev.findIndex((e) => e.kind === 'tool' && e.id === ev.id);
            if (hit < 0) {
              for (let i = prev.length - 1; i >= 0; i--) {
                const e = prev[i]!;
                if (e.kind === 'tool' && e.name === ev.name && e.ok === null) { hit = i; break; }
              }
            }
            if (hit < 0) return prev;
            const next = prev.slice();
            next[hit] = { ...next[hit]!, ok: ev.ok, summary: ev.summary, tookMs: ev.tookMs };
            return next;
          });
          break;
        case 'write':
          setRun((r) => (r ? { ...r, actions: [...r.actions, ev.action] } : r));
          refreshWorkspace();
          break;
        case 'warning':
          push({ kind: 'warning', text: ev.message });
          setRun((r) => (r ? { ...r, unverifiedCitations: ev.ids } : r));
          break;
        case 'answer':
          setRun((r) => (r ? { ...r, answer: ev.text } : r));
          break;
        case 'done':
          setRun((r) => (r ? {
            ...r, answer: ev.answer || r.answer, actions: ev.actions ?? r.actions,
            reason: ev.reason, state: (ev.state as AiRun['state']) || 'done', endedAt: new Date().toISOString(),
            steps: ev.steps, toolCalls: ev.toolCalls,
          } : r));
          refreshWorkspace();
          break;
        case 'error':
          setError(ev.message);
          setRun((r) => (r ? { ...r, state: 'error', error: ev.message } : r));
          break;
      }
    }
  }, [target, settings.data?.ai.model, follow, replaced, refreshWorkspace, loadHistory, spChoice, systemPrompts.data]);

  /** Stop the run SERVER-side. Aborting the fetch alone would leave the agent writing to the case.
   *  The stream (or the poll) brings the end of the run; nothing here writes to the transcript. */
  const stop = useCallback(() => {
    const id = run?.id;
    if (!id) return;
    setStopping(true);
    api.aiStopRun(id)
      .catch(() => { /* it may already have finished */ })
      .finally(() => {
        window.setTimeout(() => {
          setStopping(false);
          if (runRef.current?.id === id) promptRef.current?.focus();
          void loadHistory();
        }, 1200);
      });
  }, [run?.id, loadHistory]);

  /** Revert ONE turn. The run is the unit of undo — a whole-conversation revert would take back work
   *  the analyst deliberately kept from an earlier answer. */
  const undoRun = useCallback((id: string) => {
    if (!id) return;
    setUndoingId(id);
    api.aiUndoRun(id)
      .then((r) => {
        setRun((prev) => (prev && prev.id === id ? { ...prev, actions: r.actions } : prev));
        setThread((prev) => prev.map((t) => (t.id === id ? { ...t, actions: r.actions } : t)));
        toast.info('AI changes reverted', `${r.undone} change${r.undone === 1 ? '' : 's'} taken back off the case`);
        refreshWorkspace();
      })
      .catch((e: unknown) => toast.error('Could not revert the changes', e))
      .finally(() => setUndoingId(null));
  }, [refreshWorkspace, toast]);

  const remove = useCallback((id: string) => {
    api.aiDeleteRun(id)
      .then(() => {
        setRuns((prev) => prev.filter((r) => r.id !== id));
        if (runRef.current?.id === id) leaveStream();
        setRun((prev) => (prev?.id === id ? null : prev));
        setThread((prev) => prev.filter((t) => t.id !== id));
      })
      .catch((e: unknown) => toast.error('Could not delete the conversation', e));
  }, [leaveStream, toast]);

  const newConversation = useCallback(() => {
    askedRef.current += 1;
    leaveStream();
    replaced();
    setView('chat');
    setRun(null);
    setThread([]);
    setEntries([]);
    setError(null);
    void loadHistory();
    window.setTimeout(() => promptRef.current?.focus(), 30);
  }, [leaveStream, loadHistory, replaced]);

  /* ── focus, escape, and follow-the-stream scrolling ─────────────────────────── */
  // Also on a dock/detach switch: the two shells are different elements, so the composer is a NEW
  // textarea each time and the caret would otherwise land back on the page.
  useEffect(() => { window.setTimeout(() => promptRef.current?.focus(), 50); }, [detached]);
  useEffect(() => () => abortRef.current?.abort(), []);
  // Escape closes the DOCKED panel, which is modal and covers what is behind it. A detached window is
  // not: it sits beside the work, Escape is being pressed at whatever the analyst is doing on the page
  // underneath, and closing on it would throw away a half-written objective. `FloatingWindow` is told
  // the same thing (closeOnEscape), so neither handler can close it.
  useEscape(!detached, onClose);
  const dockRef = useRef<HTMLElement>(null);
  useFocusTrap(dockRef, !detached);

  /* ── is there room for the template's side canvas? ───────────────────────────
   * Measured, not guessed at with a media query: the panel is a slide-over in one shell and a window
   * the analyst drags in the other, so its width has nothing to do with the viewport's. */
  const [wide, setWide] = useState(false);
  useEffect(() => {
    const el = shellRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver((es) => {
      const w = es[0]?.contentRect.width ?? 0;
      setWide(w >= CANVAS_MIN_CONTENT);
      // the narration log is sticky beside the tool calls and scrolls itself inside this height:
      // no CSS length means "the visible height of my scroll container" in both shells
      el.style.setProperty('--aic-h', `${Math.round(es[0]?.contentRect.height ?? 0)}px`);
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, [detached, provider]);

  /**
   * FOLLOWING THE STREAM, AND LETTING GO OF IT — reported as "the ai chat scroll doesn't allow me to
   * scroll, I have to undock and re-dock for the scroll to become responsive".
   *
   * The panel pins itself to the bottom on every commit while it is following, and whether it is
   * following was React STATE. State is not readable in time: the scroll event sets it, but the very
   * next commit's effect still sees the previous render's value and puts the analyst back at the
   * bottom. During a run that is a reset per commit, so the wheel appeared to do nothing at all —
   * and undocking "fixed" it only because the shell swap remounts the scroller, usually after the run
   * has ended and nothing is pinning any more. The frame-paced stream made it far worse: the fight
   * went from ~11 resets a second to one per frame.
   *
   * So the flag lives in a REF, written synchronously in the scroll handler, and the effect reads
   * that. The state copy exists only to render "Jump to latest".
   *
   * The second half is the threshold. "Near the bottom" was the whole test, so a small upward nudge —
   * a trackpad flick, one line of a wheel — stayed inside 48px, counted as still following, and was
   * pulled straight back. ANY deliberate upward scroll now stops the follow, however small; scrolling
   * back down to the end resumes it. Reading is an explicit act and it wins.
   */
  /** Put the scroller at the bottom, if we are still following. Stable: it reads refs only, so the
   *  live tail can call it every frame without re-rendering anything that holds it. */
  const pinToBottom = useCallback(() => {
    if (!atBottomRef.current) return;
    const el = bodyRef.current;
    if (!el) return;
    el.scrollTop = el.scrollHeight;
    // Remember where WE put it, so the scroll event this causes is not read as the analyst moving up.
    lastTopRef.current = el.scrollTop;
  }, []);

  // A LAYOUT effect, not a passive one: a passive effect runs after the frame has painted, so every
  // commit painted the paragraph one line taller with the container still scrolled to its OLD bottom
  // and pinned it a frame later — a per-frame stutter at exactly the line being read.
  //
  // The streaming text is no longer in `entries` (see `liveTail`), so this no longer fires per frame
  // and must not: `LiveTail` calls `pinToBottom` from its own layout effect instead. This one still
  // covers everything that IS state — a tool card landing, the answer arriving, the shell swapping.
  // `detached` is in here because the two shells hold DIFFERENT scroll containers: docking a window
  // that was following a live run must not silently jump the analyst back to the top of it.
  useLayoutEffect(pinToBottom, [entries, run?.answer, atBottom, detached, pinToBottom]);

  const onScroll = useCallback(() => {
    const el = bodyRef.current;
    if (!el) return;
    const top = el.scrollTop;
    const movedUp = top < lastTopRef.current - 1;
    lastTopRef.current = top;
    if (movedUp) { follow(false); return; }
    follow(el.scrollHeight - top - el.clientHeight < 48);
  }, [follow]);

  const isFollowing = useCallback(() => atBottomRef.current, []);
  const keptPlace = useCallback(() => {
    if (bodyRef.current) lastTopRef.current = bodyRef.current.scrollTop;
    follow(false);           // or the pin below would undo it
  }, [follow]);

  const jumpToLatest = useCallback(() => {
    const el = bodyRef.current;
    if (el) { el.scrollTop = el.scrollHeight; lastTopRef.current = el.scrollTop; }
    follow(true);
  }, [follow]);

  /* ── auto-growing composer (the template's 24px floor / 150px ceiling) ─────── */
  useEffect(() => {
    const el = promptRef.current;
    if (!el) return;
    el.style.height = 'auto';
    el.style.height = `${Math.min(150, Math.max(24, el.scrollHeight))}px`;
  }, [prompt]);

  /* ── what the transcript becomes on screen ─────────────────────────────────── */
  const scopeNote = focusOf(target);
  const threadCount = useMemo(() => new Set(runs.map((r) => r.threadId || r.id)).size, [runs]);
  const canSend = !!prompt.trim() && !live;
  const savedPrompts = useMemo(() => systemPrompts.data?.prompts ?? [], [systemPrompts.data]);
  // a remembered id that no longer exists is not offered; the select falls back to the default row
  useEffect(() => {
    if (systemPrompts.data && spChoice && !savedPrompts.some((p) => p.id === spChoice)) pickSystemPrompt(null);
  }, [systemPrompts.data, savedPrompts, spChoice, pickSystemPrompt]);
  // Typing into an open, finished conversation CONTINUES it. A first turn, or a chat cleared with New,
  // starts a fresh one.
  const continueFrom = run && !live ? run.id : undefined;
  const send = useCallback(() => {
    if (!prompt.trim() || live) return;
    startRun(prompt, run && run.state !== 'running' ? run.id : undefined);
  }, [prompt, live, run, startRun]);
  /** Ask the same objective again, in the same thread it belonged to. */
  const retry = useCallback((r: AiRun) => {
    if (live) return;
    startRun(r.prompt, r.parentId || undefined);
  }, [live, startRun]);
  /** Pick the investigation up from where this turn stopped — a follow-up in the same thread. */
  const continueRun = useCallback((r: AiRun) => {
    if (live) return;
    startRun(CONTINUE_PROMPT, r.id);
  }, [live, startRun]);

  // The conversation's own identity in the header: named by the question that STARTED it, stamped
  // with when the latest turn moved. Relative here (the template's "edited 2m ago"); the absolute UTC
  // time is on every turn and is what a report cites.
  const rootRun = thread[0] ?? run;
  const convoTitle = run ? (rootRun?.prompt || run.prompt || 'Untitled conversation') : 'New conversation';
  const convoStamp = run ? RELATIVE(run.updatedAt || run.endedAt || run.startedAt) : '';

  const configured = !!provider && provider !== 'none';
  // The canvas is only ever on when there IS an assistant: without this, a workspace with no
  // provider at a narrow width rendered NEITHER branch (the history is gated on the provider, the
  // column on the history being off) and the panel came up blank.
  const showCanvas = view === 'history' && configured;

  /* ── one set of controls, one body, two shells ────────────────────────────────
   * Docked and detached must be the SAME panel — a second copy of the transcript, the composer or the
   * write list is a copy that eventually drifts, and on this screen drift means one of them draws a
   * write as a read. Only the frame around them changes.
   */
  const header = (
    <div className="aic__head">
      <div className="aic__brand">
        <span className="aic__wordmark">Assistant</span>
      </div>
      <span className="aic__rule" aria-hidden />
      <div className="aic__ident">
        <span className="aic__title" title={convoTitle}>{convoTitle}</span>
        {!!convoStamp && (
          <span className="aic__stamp" title={UTC(run?.updatedAt || run?.startedAt || '')}>{convoStamp}</span>
        )}
      </div>
      <div className="aic__spacer" />
      <button type="button" className="aic__pill" onClick={newConversation} title="Start a new conversation">New</button>
      <button
        type="button"
        className={cx('aic__pill', showCanvas && 'is-on')}
        aria-pressed={showCanvas}
        onClick={() => setView((v) => (v === 'history' ? 'chat' : 'history'))}
        title="Past conversations"
      >
        History{threadCount ? ` ${threadCount}` : ''}
      </button>
      <button
        type="button"
        className="aic__iconbtn"
        onClick={() => setMode(!detached)}
        title={detached ? 'Dock this back into the side panel' : 'Detach into a window you can move and resize'}
        aria-label={detached ? 'Dock the assistant' : 'Detach the assistant'}
      >
        <Icon.PanelLeft />
      </button>
      <button type="button" className="aic__iconbtn" onClick={onClose} aria-label="Close the assistant">✕</button>
    </div>
  );

  const thread$ = (
    <div className="aic__thread" ref={bodyRef} onScroll={onScroll}>
      {/* HISTORY, where the panel is too narrow for the canvas beside the thread: it takes the
          reading column, and the composer below it stays pinned — Stop has to remain reachable for
          the whole run whatever else is on screen. */}
      {showCanvas && !wide && (
        <HistoryCanvas
          runs={runs} busy={loadingRuns} full filter={histFilter} onFilter={setHistFilter}
          onOpen={openRun} onDelete={remove} onClose={() => setView('chat')}
        />
      )}

      {(!showCanvas || wide) && (
        <div className={cx('aic__column', configured && !run && 'aic__column--hero')}>
          {settings.isLoading && <div className="aic-busy"><span className="spinner" style={{ width: 12, height: 12 }} />Loading assistant settings</div>}
          {settings.isError && <div className="aic-warn" role="alert"><Icon.Warn /><span>{errMsg(settings.error)}</span></div>}

          {provider === 'none' && (
            <div className="ai-cta">
              <div className="ai-cta__title">The assistant is off</div>
              <div className="ai-cta__body">
                Add an OpenAI API key (or point the base URL at any OpenAI-compatible endpoint such as Ollama, LM Studio or vLLM)
                to let the assistant investigate the logs with the app&rsquo;s own search, timeline, graph and case tools. The model
                must support tool calling.
              </div>
              <Link to="/settings#ai" className="aic__pill" onClick={onClose}>Open settings</Link>
            </div>
          )}

          {provider && provider !== 'none' && !run && (
            <div className="aic-hero">
              {scopeNote && (
                <div className="aic-hero__ctx"><b>Context</b>{scopeNote}</div>
              )}
            </div>
          )}

          {provider && provider !== 'none' && run && (
            <>
              {thread.map((t) => (
                <Turn key={t.id} run={t} entries={t.transcript} live={false} latest={false}
                      undoing={undoingId === t.id} onUndo={undoRun} onRetry={retry} onContinue={continueRun} />
              ))}
              <KeepPlace id={run.id} live={live} box={bodyRef} following={isFollowing} onKept={keptPlace}>
                <Turn run={run} entries={entries} live={live} undoing={undoingId === run.id}
                      onUndo={undoRun} onRetry={retry} onContinue={continueRun}
                      onStreamPaint={pinToBottom} />
              </KeepPlace>
            </>
          )}

          {error && <div className="aic-warn" role="alert"><Icon.Warn /><span>{error}</span></div>}
        </div>
      )}

      {/* THE COMPOSER, sticky at the bottom of the scroller — the template's own arrangement, and
          what keeps Stop reachable for the whole duration of a run. */}
      {provider && provider !== 'none' && (
        <div className="aic__dock">
          <div className="aic__dockin">
            {!atBottom && live && (
              <button type="button" className="aic__jump" onClick={jumpToLatest}>Jump to latest</button>
            )}
            <form
              className={cx('aic-comp', live && 'aic-comp--live')}
              onSubmit={(e) => { e.preventDefault(); send(); }}
            >
              <textarea
                ref={promptRef}
                className="aic-comp__input"
                rows={1}
                value={prompt}
                onChange={(e) => setPrompt(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send(); }
                }}
                placeholder={live
                  ? 'The assistant is working — stop it to ask something else'
                  : continueFrom
                    ? 'Ask a follow-up. It keeps everything this conversation established.'
                    : 'Describe the investigation — an entity to trace, a question, a case to build.'}
                aria-label="What should the assistant investigate?"
                disabled={live}
              />
              <div className="aic-comp__bar">
                <PromptPicker
                  prompts={savedPrompts}
                  defaultId={settings.data?.ai.systemPromptId ?? ''}
                  value={spChoice}
                  onChange={pickSystemPrompt}
                  disabled={live}
                  builtinEdited={!!systemPrompts.data?.builtinEdited}
                  onNavigate={onClose}
                />
                <span className="aic-comp__hint" aria-hidden>
                  {live ? 'running' : continueFrom ? 'Enter to continue' : 'Enter to send · Shift+Enter for a line'}
                </span>
                {live ? (
                  <button
                    type="button"
                    className="aic-comp__send"
                    onClick={stop}
                    disabled={stopping}
                    title={stopping ? 'Stopping the run…' : 'Stop the run on the server'}
                    aria-label="Stop the run"
                  >
                    <span className="aic-comp__stop" aria-hidden />
                  </button>
                ) : (
                  <button
                    type="submit"
                    className="aic-comp__send"
                    disabled={!canSend}
                    title={continueFrom ? 'Send the follow-up' : 'Start the investigation'}
                    aria-label={continueFrom ? 'Send the follow-up' : 'Start the investigation'}
                  >
                    <span className="aic-comp__arrow" aria-hidden>↑</span>
                  </button>
                )}
              </div>
            </form>
            <div className="aic-comp__note">
              {live
                ? 'Stop halts the run on the server at its next checkpoint — anything already written stays and can be reverted.'
                : continueFrom
                  ? 'This continues the conversation above — the assistant keeps what it already found and does not start over.'
                  : 'Everything is kept in History and survives a refresh. You can keep asking follow-ups in the same chat.'}
            </div>
          </div>
        </div>
      )}
    </div>
  );

  const body = (
    <div className="aic__shell" ref={shellRef}>
      {thread$}
      {showCanvas && wide && (
        <HistoryCanvas
          runs={runs} busy={loadingRuns} full={false} filter={histFilter} onFilter={setHistFilter}
          onOpen={openRun} onDelete={remove} onClose={() => setView('chat')}
        />
      )}
    </div>
  );

  if (detached) {
    return (
      <FloatingWindow
        storageKey="ai"
        flush
        closeOnEscape={false}
        ariaLabel="AI assistant"
        className="floatwin--aic aic"
        /* The window's title bar IS the template header, so there is never a header above a header
           and the whole 58px bar stays the drag handle. */
        head={header}
        title={<span className="aic-win__title">AI assistant</span>}
        onClose={onClose}
        /* Sized for READING first: the template's column is 792px plus its 26px gutters, so ~880 of
           content shows the answer at its intended measure AND leaves room for the 470px canvas
           beside it. FloatingWindow clamps to the viewport, so a laptop still gets a window that
           fits — it simply falls back to the single-column layout. */
        defaultBox={{ w: Math.min(1180, Math.max(700, window.innerWidth - 160)),
                      h: Math.min(820, window.innerHeight - 100) }}
        minW={420}
        minH={420}
      >
        {body}
      </FloatingWindow>
    );
  }

  return (
    <>
      <div className="overlay" onClick={onClose} />
      <aside ref={dockRef} tabIndex={-1} className="ai-panel aic" role="dialog" aria-modal="true" aria-label="AI assistant">
        {header}
        {body}
      </aside>
    </>
  );
}
