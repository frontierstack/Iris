import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { memo, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent as ReactKeyboardEvent, type PointerEvent as ReactPointerEvent } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { api } from '../api/client';
import { ENTITY_TYPES, RELATIONS, type EntityType, type GraphEdge, type GraphNode, type GraphReviewEvent, type Relation } from '../api/types';
import { useAiPanel } from '../components/AiPanelContext';
import { ScopeToggle } from '../components/CaseSet';
import { DerivedPauseActions } from '../components/Enrichment';
import { Icon } from '../components/icons';
import { BuildingState, EmptyState, ErrorState, Loading } from '../components/ui';
import { qk, useCase, useGraph } from '../hooks/queries';
import { useScope } from '../hooks/useScope';
import { useToast } from '../hooks/useToast';
import { GraphSim } from '../utils/forceLayout';
import { GraphPainter, readPalette, type PaintEdge, type PaintNode, type PaintState } from '../utils/graphPaint';
import { entityTerm } from '../utils/dsl';
import { cx, fmtInt, fmtRelative, fmtTs, sevVar } from '../utils/format';

const MIN_K = 0.15;
const MAX_K = 6;
/** How many nodes carry a permanent label. A label is what makes a node identifiable without hovering,
 *  so on a small graph (which is what a source filter produces) every node gets one; the cap only exists
 *  to stop 2,000 chips from turning the canvas into text soup. */
const GRAPH_SOURCES_KEY = 'iris.graph.sources';
const LABEL_TOP_N = 22;
const LABEL_ALL_BELOW = 70;
/** Default node cap. MUST match `graph.DEFAULT_LIMIT` in the backend (backend/app/graph.py). */
const DEFAULT_LIMIT = 50;
const DEFAULT_MAX_EDGES = 20_000;   // matches routers/graph.DEFAULT_MAX_EDGES
const NEIGHBOURS_MAX = 60;          // GraphBuilder.node_detail returns the strongest 60 relations of a node

/* ── Visual vocabulary for typed nodes ─────────────────────────────────────────
   One short glyph and one hue per entity type, so a glance tells an IP from a user from a file.
   This IS the canvas palette: the hue is the node's ring, its glyph, the swatch on its filter chip
   and the type word in its tooltip, so all four say the same thing about the same entity.

   A theme TOKEN is used wherever one carries the meaning — `var(--accent)` for an address, which is
   what the accent already means everywhere else in the app, and `var(--muted)` for the
   infrastructure types the node ranking already demotes; graphPaint.hue() resolves those per theme.
   The rest are literal, because telling the entity types apart needs a hue each and the palette
   declares five level colours plus one accent: borrowing a level colour would make an untagged
   domain indistinguishable from a node carrying a medium detection, since the ring states severity
   when there is one and type when there is not. They are tuned to the template's own register
   instead — the desaturated, mid-value family the level colours sit in, and no green (§1: there is
   no green in this palette). */
const TYPE_META: Record<EntityType, { glyph: string; label: string; hue: string }> = {
  ip:       { glyph: 'IP', label: 'IP address',  hue: 'var(--accent)' },
  user:     { glyph: 'U',  label: 'account',     hue: '#a58fd8' },
  host:     { glyph: 'H',  label: 'host',        hue: '#6f9fd8' },
  process:  { glyph: 'P',  label: 'process',     hue: '#d8974f' },
  pid:      { glyph: '#',  label: 'process id',  hue: '#c98a5f' },
  file:     { glyph: 'F',  label: 'file',        hue: '#5fb8a8' },
  hash:     { glyph: '⌗',  label: 'hash',        hue: '#5fb8a8' },
  domain:   { glyph: 'D',  label: 'domain',      hue: '#cbb96e' },
  url:      { glyph: 'L',  label: 'url',         hue: '#cbb96e' },
  port:     { glyph: ':',  label: 'port',        hue: 'var(--muted)' },
  email:    { glyph: '@',  label: 'email',       hue: '#a58fd8' },
  key:      { glyph: 'K',  label: 'credential',  hue: '#d8707a' },
  session:  { glyph: 'S',  label: 'session',     hue: 'var(--muted)' },
  pod:      { glyph: 'Po', label: 'pod',         hue: '#6f9fd8' },
  service:  { glyph: 'Sv', label: 'service',     hue: '#6f9fd8' },
  registry: { glyph: 'R',  label: 'registry',    hue: '#5fb8a8' },
  other:    { glyph: '•',  label: 'other',       hue: 'var(--muted)' },
};
const REL_LABEL: Record<Relation, string> = {
  auth_from: 'authenticated from', connected_to: 'connected to', ran: 'ran', spawned: 'spawned', wrote: 'wrote',
  read: 'read', deleted: 'deleted', resolved: 'resolved', requested: 'requested', used_key: 'used key',
  on_host: 'on host', session: 'has', co_occurred: 'seen with',
};

interface View { x: number; y: number; k: number }

/** The part of the address that says what to graph. */
const FILTER_KEYS = ['q', 'types', 'rel', 'min', 'deg', 'limit', 'links', 'hops', 'sources', 'co'];
const filterKey = (sp: URLSearchParams) => FILTER_KEYS.map((k) => sp.get(k) ?? '').join('\u0000');
const list = (sp: URLSearchParams, key: string) => (sp.get(key) ?? '').split(',').filter(Boolean);
const atLeast = (sp: URLSearchParams, key: string, min: number, def: number) => Math.max(min, Number(sp.get(key) ?? def) || def);
function readFilters(sp: URLSearchParams) {
  // The URL wins when it names sources (a shared link must show what it says); otherwise the last
  // selection made on this browser is restored. Without that, every visit came back to "Choose the
  // logs to graph", which read as the graph never populating.
  let sources = list(sp, 'sources');
  if (!sources.length) try { sources = JSON.parse(localStorage.getItem(GRAPH_SOURCES_KEY) ?? '[]') as string[]; } catch { /* private mode */ }
  return {
    q: sp.get('q') ?? '',
    types: list(sp, 'types').filter((t): t is EntityType => (ENTITY_TYPES as string[]).includes(t)),
    rels: list(sp, 'rel').filter((r): r is Relation => (RELATIONS as string[]).includes(r)),
    minCount: atLeast(sp, 'min', 1, 1),
    minDegree: atLeast(sp, 'deg', 1, 1),
    limit: atLeast(sp, 'limit', 10, DEFAULT_LIMIT),
    maxEdges: atLeast(sp, 'links', 100, DEFAULT_MAX_EDGES),
    hops: Math.min(4, atLeast(sp, 'hops', 1, 1)),
    sources,
    co: sp.get('co') === '1',
  };
}
function writeFilters(sp: URLSearchParams, f: ReturnType<typeof readFilters>): URLSearchParams {
  const p = new URLSearchParams(sp);
  const put = (key: string, v: string) => { if (v) p.set(key, v); else p.delete(key); };
  put('q', f.q);
  put('types', f.types.join(','));
  put('rel', f.rels.join(','));
  put('min', f.minCount > 1 ? String(f.minCount) : '');
  put('deg', f.minDegree > 1 ? String(f.minDegree) : '');
  put('limit', f.limit !== DEFAULT_LIMIT ? String(f.limit) : '');
  put('links', f.maxEdges !== DEFAULT_MAX_EDGES ? String(f.maxEdges) : '');
  put('hops', f.hops !== 1 ? String(f.hops) : '');
  put('sources', f.sources.join(','));
  put('co', f.co ? '1' : '');
  return p;
}

/** Human-friendly node names: strip the type prefix, shorten hashes/paths, keep the tail of long values. */
function displayName(n: GraphNode): string {
  const v = n.label || n.value;
  if (n.type === 'hash') return `${v.slice(0, 8)}…${v.slice(-6)}`;
  if (n.type === 'file' && v.length > 34) {
    const parts = v.replace(/\\/g, '/').split('/');
    return parts.length > 2 ? `…/${parts.slice(-2).join('/')}` : v.slice(0, 32) + '…';
  }
  if (n.type === 'url' && v.length > 34) return v.replace(/^https?:\/\//, '').slice(0, 32) + '…';
  return v.length > 34 ? v.slice(0, 32) + '…' : v;
}


/* Off-screen, focusable list of the nodes the canvas draws — a <canvas> is opaque to Tab and to assistive
   tech. memo()'d and fed a value that only changes when the QUERY RESULT changes: a hover or a drag
   re-renders GraphScreen, and reconciling two thousand list items on every mouse move is exactly the kind
   of cost the canvas was supposed to remove. */
interface A11yItem { id: string; text: string }
const GraphA11yList = memo(function GraphA11yList({ nodes, onPick, onPeek, onLeave }: {
  nodes: A11yItem[]; onPick: (id: string) => void; onPeek: (id: string) => void; onLeave: () => void;
}) {
  return (
    <ul className="graph__a11y" aria-label="Entities in the graph">
      {nodes.map((n) => (
        <li key={n.id}>
          <button onClick={() => onPick(n.id)} onFocus={() => onPeek(n.id)} onBlur={onLeave}>{n.text}</button>
        </li>
      ))}
    </ul>
  );
});

/** A bounded number that can be TYPED. Clamping on every keystroke turned "300" into "1000": the first
 *  "3" was already raised to the minimum of 10. The text is the field's own until it is a valid value and
 *  the typing has paused; leaving the field or Enter settles whatever is there. */
function NumField({ value, min, max, step, onCommit, describedBy }: {
  value: number; min: number; max: number; step?: number; onCommit: (n: number) => void; describedBy?: string;
}) {
  const [draft, setDraft] = useState<string | null>(null);
  const settle = (text: string) => {
    const n = Math.round(Number(text));
    if (text.trim() && Number.isFinite(n)) onCommit(Math.min(max, Math.max(min, n)));
    setDraft(null);
  };
  const commit = useRef(onCommit);
  commit.current = onCommit;
  useEffect(() => {
    const n = Number(draft);
    if (!draft?.trim() || !Number.isInteger(n) || n < min || n > max) return;
    const id = window.setTimeout(() => commit.current(n), 500);
    return () => window.clearTimeout(id);
  }, [draft, min, max]);
  return (
    <input type="number" min={min} max={max} step={step} value={draft ?? value} aria-describedby={describedBy}
      onChange={(e) => setDraft(e.target.value)} onBlur={(e) => { if (draft !== null) settle(e.target.value); }}
      onKeyDown={(e) => { if (e.key === 'Enter' && draft !== null) settle(e.currentTarget.value); }} />
  );
}

/* ─────────────────────────────────────────────────────────────────────────── */

export function GraphScreen() {
  const [scope, setScope] = useScope();
  const [sp, setSp] = useSearchParams();
  const nav = useNavigate();
  const ai = useAiPanel();
  const toast = useToast();
  const qc = useQueryClient();
  const activeCase = useCase().data;
  const allSources = useMemo(() => [...(activeCase?.sources ?? []), ...(activeCase?.librarySources ?? [])], [activeCase]);
  const poolSources = useMemo(() => allSources.filter((x) => x.events > 0).sort((a, b) => b.events - a.events), [allSources]);
  const nInCase = activeCase?.caseSet.length ?? 0;
  const noCase = !!activeCase?.pending;

  /* ── query state (URL-backed so a filtered graph is linkable) ── */
  const [first] = useState(() => readFilters(sp));
  const [q, setQ] = useState(first.q);
  const [qDeb, setQDeb] = useState(first.q);
  useEffect(() => {
    const id = window.setTimeout(() => setQDeb(q), 350);
    return () => window.clearTimeout(id);
  }, [q]);
  const [types, setTypes] = useState(first.types);
  const [rels, setRels] = useState(first.rels);
  const [minCount, setMinCount] = useState(first.minCount);
  const [minDegree, setMinDegree] = useState(first.minDegree);
  const [limit, setLimit] = useState(first.limit);
  // The node cap alone let 113,457 edges through for 2,000 nodes: a 37 MB answer drawn at 1 fps. The
  // strongest N edges are kept server-side and the cut is reported next to the count.
  const [maxEdges, setMaxEdges] = useState(first.maxEdges);
  const focus = sp.get('focus');
  const [hops, setHops] = useState(first.hops);
  // Which log files the graph is drawn from. NOTHING is selected by default: a graph of every source at
  // once is a hairball, and the first question about any entity is "in which log did this happen".
  // Empty = draw nothing and ask, which is also why the expensive request is skipped until you choose.
  const [srcSel, setSrcSelState] = useState(first.sources);
  const setSrcSel = useCallback((next: string[] | ((cur: string[]) => string[])) => {
    setSrcSelState((cur) => {
      const v = typeof next === 'function' ? next(cur) : next;
      try { localStorage.setItem(GRAPH_SOURCES_KEY, JSON.stringify(v)); } catch { /* private mode */ }
      return v;
    });
  }, []);
  const [srcOpen, setSrcOpen] = useState(false);
  // `co_occurred` ("seen with") is not a relationship — it is "these two turned up in the same event",
  // which is true of almost every pair in a busy log and produces most of the edges on the canvas. It is
  // hidden by default and one chip away, because a hairball is not a finding.
  const [showCoOccur, setShowCoOccur] = useState(first.co);
  const wanted = sp.get('entity');
  // The one entity the node cap must not drop. Not simply the selection: that re-fetched the whole graph
  // on every click of a node already on screen (see the effect below `selected`).
  const [pin, setPin] = useState<string | null>(wanted);
  const setSelected = useCallback((id: string | null) => {
    const p = new URLSearchParams(sp);
    if (id) p.set('entity', id); else p.delete('entity');
    setSp(p, { replace: true });
  }, [sp, setSp]);
  const setFocus = useCallback((id: string | null) => {
    const p = new URLSearchParams(sp);
    if (id) p.set('focus', id); else p.delete('focus');
    setSp(p, { replace: true });
  }, [sp, setSp]);
  // The filters as last written to (or read from) the address. Anything else in there came from outside:
  // the sidebar link or Back while this screen is open. That is a fresh visit, and it is read like one.
  const inUrl = useRef(filterKey(sp));
  const writeUrl = (f: ReturnType<typeof readFilters>) => {
    const p = writeFilters(sp, f);
    inUrl.current = filterKey(p);
    if (p.toString() !== sp.toString()) setSp(p, { replace: true });
  };
  useEffect(() => {
    writeUrl({ q: qDeb, types, rels, minCount, minDegree, limit, maxEdges, hops, sources: srcSel, co: showCoOccur });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [qDeb, types, rels, minCount, minDegree, limit, maxEdges, hops, srcSel, showCoOccur]);
  useEffect(() => {
    if (filterKey(sp) === inUrl.current) return;
    const f = readFilters(sp);
    setQ(f.q); setQDeb(f.q); setTypes(f.types); setRels(f.rels); setMinCount(f.minCount); setMinDegree(f.minDegree);
    setLimit(f.limit); setMaxEdges(f.maxEdges); setHops(f.hops); setSrcSelState(f.sources); setShowCoOccur(f.co);
    writeUrl(f);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sp]);

  // With no explicit relation filter, ask for everything EXCEPT co-occurrence (unless it is toggled on).
  // The API takes an include-list, so "hide one" is expressed as "include the others".
  const relParam = useMemo<Relation[] | undefined>(() => {
    if (rels.length) return rels;
    return showCoOccur ? undefined : RELATIONS.filter((r) => r !== 'co_occurred');
  }, [rels, showCoOccur]);
  /* A FOCUS is its own answer to "which sources?".
     The screen starts with nothing selected on purpose — a graph over every source at once is a
     hairball and the request is expensive, so with no selection it is skipped entirely. But a link
     that arrives carrying `focus` has already named one node and one hop count: that is a bounded
     request, not the whole graph, and it is how the graph findings on Anomalies open the entity they
     flagged. Gating it on a source selection meant those links landed on an empty canvas asking the
     analyst to pick sources — the finding said "open this" and the screen showed nothing. */
  const g = useGraph({ scope, q: qDeb || undefined, types: types.length ? types : undefined, relations: relParam,
                       minCount, minDegree, limit, focus: focus ?? undefined, hops: focus ? hops : undefined,
                       sources: srcSel, maxEdges, lean: true,
                       // the entity a link asked for must survive the node cap, or the panel answers
                       // "that node is not in the current view" about the thing it was sent to show
                       pin: pin ? [pin] : undefined },
                     srcSel.length > 0 || !!focus);
  // The canvas is only on the page while there is something to graph, so whatever is attached to it is
  // attached again each time it appears. Done once on mounting, choosing the logs drew nothing.
  const drawn = srcSel.length > 0 || !!focus;

  const nodesData = useMemo(() => g.data?.nodes ?? [], [g.data]);
  const edgesData = useMemo(() => g.data?.edges ?? [], [g.data]);
  const byId = useMemo(() => new Map(nodesData.map((n) => [n.id, n])), [nodesData]);
  // An event knows its entities by VALUE ("10.0.0.5"), the graph by typed id ("ip:10.0.0.5"), so a link
  // from an event is matched on the value.
  const selected = useMemo(() => {
    if (!wanted || byId.has(wanted)) return wanted;
    return nodesData.find((n) => n.value === wanted)?.id ?? wanted;
  }, [wanted, byId, nodesData]);
  useEffect(() => {
    if (selected && nodesData.length && !byId.has(selected)) setPin(selected);
  }, [selected, nodesData, byId]);
  /** display names, computed once per fetch instead of once per edge per render */
  const nameById = useMemo(() => new Map(nodesData.map((n) => [n.id, displayName(n)])), [nodesData]);
  const maxCount = useMemo(() => {
    let m = 1;
    for (const e of edgesData) if (e.count > m) m = e.count;
    return m;
  }, [edgesData]);

  /* ── canvas size ── */
  const canvasRef = useRef<HTMLDivElement>(null);
  const [W, setW] = useState(900);
  const [H, setH] = useState(640);
  useEffect(() => {
    const el = canvasRef.current;
    if (!el) return;
    const ro = new ResizeObserver((entries) => {
      const w = entries[0]?.contentRect.width;
      const h = entries[0]?.contentRect.height;
      if (w) setW((cur) => (Math.abs(w - cur) > 4 ? Math.round(w) : cur));
      if (h) setH((cur) => (Math.abs(h - cur) > 4 ? Math.round(h) : cur));
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, [drawn]);

  /* ── simulation ── */
  const simRef = useRef<GraphSim | null>(null);
  if (!simRef.current) simRef.current = new GraphSim();
  const sim = simRef.current;
  useEffect(() => () => sim.destroy(), [sim]);
  // Diagnostics hook: `__iris.graphSim.stats` in the console gives the tick/draw split per frame.
  useEffect(() => {
    const w = window as unknown as { __iris?: Record<string, unknown> };
    w.__iris = { ...(w.__iris ?? {}), graphSim: sim };
    return () => { if (w.__iris) delete w.__iris.graphSim; };
  }, [sim]);

  /* ── canvas painter ──
     One <canvas> replaces ~16 SVG elements per node plus one <path> per edge. Nothing about the graph is
     in the DOM any more, so a hover, a drag or an AI-review chunk cannot cause thousands of style
     recalculations. See utils/graphPaint.ts for the measured reason. */
  const glRef = useRef<HTMLCanvasElement>(null);
  const painterRef = useRef<GraphPainter | null>(null);
  if (!painterRef.current) painterRef.current = new GraphPainter(readPalette(document.documentElement));
  const painter = painterRef.current;
  const tooltipRef = useRef<HTMLDivElement>(null);
  const viewRef = useRef<View>({ x: 0, y: 0, k: 1 });
  const hoverRef = useRef<string | null>(null);
  const [hover, setHover] = useState<string | null>(null);
  const [pinAfterDrag, setPinAfterDrag] = useState(false);
  const pinRef = useRef(false);
  pinRef.current = pinAfterDrag;
  const [pinVersion, setPinVersion] = useState(0);   // drag/pin changes that only affect the pin dot
  const [running, setRunning] = useState(false);

  /* One draw per animation frame, no matter how many ticks / pointer moves / view changes ask for it. */
  const frameRef = useRef(0);
  const scheduleDraw = useCallback(() => {
    if (frameRef.current) return;
    frameRef.current = requestAnimationFrame(() => {
      frameRef.current = 0;
      painter.draw(sim.nodes, sim.links, viewRef.current, sim.running || !!nodeDragRef.current);
      placeTooltipRef.current();
    });
  }, [painter, sim]);
  // The ref MUST be cleared, not just cancelled: `scheduleDraw` uses a non-zero `frameRef` to mean "a
  // frame is already pending", so a cancelled-but-remembered id wedges the renderer shut for good. React
  // 18 StrictMode runs this cleanup on the simulated remount, which is exactly how the canvas came up
  // blank while every other part of the screen worked.
  useEffect(() => () => { cancelAnimationFrame(frameRef.current); frameRef.current = 0; }, []);

  const applyView = useCallback(() => {
    const v = viewRef.current;
    const grid = gridRef.current;
    if (grid) {
      const size = 26 * v.k;
      grid.style.backgroundSize = `${size}px ${size}px`;
      grid.style.backgroundPosition = `${v.x}px ${v.y}px`;
    }
    scheduleDraw();
  }, [scheduleDraw]);

  const gridRef = useRef<HTMLDivElement>(null);
  const placeTooltipRef = useRef<() => void>(() => {});
  const placeTooltip = useCallback(() => {
    const tip = tooltipRef.current;
    if (!tip) return;
    const name = hoverRef.current;
    if (!name) { if (tip.style.opacity !== '0') tip.style.opacity = '0'; return; }  // nothing hovered: no work per tick
    const nd = sim.node(name);
    if (!nd || nd.x === undefined || nd.y === undefined) { tip.style.opacity = '0'; return; }
    const v = viewRef.current;
    const sx = nd.x * v.k + v.x;
    const sy = nd.y * v.k + v.y - nd.r * v.k - 10;
    tip.style.opacity = '1';
    tip.style.transform = `translate(${Math.round(sx)}px, ${Math.round(sy)}px) translate(-50%, -100%)`;
  }, [sim]);

  placeTooltipRef.current = placeTooltip;

  // The camera follows the layout while auto-fit is on. bounds() is one pass over the nodes, next to a
  // tick that is O(n log n) — it does not show up next to the force step.
  const onTick = useCallback(() => {
    if (autoFit.current) fitViewRef.current(false);
    scheduleDraw();
  }, [scheduleDraw]);
  useEffect(() => sim.onTick(onTick), [sim, onTick]);
  useEffect(() => {
    // One last fit when the layout goes cold, then the camera stops for good. Both paths matter: `end`
    // fires when the simulation reaches alphaMin on its own, and the poll catches the case where it was
    // reheated and settled between two `end` events.
    const settle = () => { if (autoFit.current) { autoFit.current = false; fitViewRef.current(false); } };
    const off = () => { setRunning(false); settle(); };
    const offEnd = sim.onEnd(off);
    const id = window.setInterval(() => {
      const hot = sim.running;
      setRunning(hot);
      if (!hot) settle();
    }, 500);
    setRunning(true);
    return () => { offEnd(); window.clearInterval(id); };
  }, [sim]);
  useEffect(() => { sim.setSize(W, H); }, [sim, W, H]);
  /* The simulation is fed DURING render, not from an effect.
     It used to be a useEffect, which meant that for at least one painted frame the JSX below mapped the
     PREVIOUS `sim.links` while `byId` already held the new nodes: nodes missing from the new data returned
     null and vanished, but their edges were still drawn — arrows hanging off nothing. Passive effects are
     scheduled, not synchronous, so on a big graph that desync lasted several frames and looked random.
     Deriving the layout in a memo keyed on the query data makes the two always agree in the same render. */
  const dataVersion = useRef(0);
  const layoutVersion = useMemo(() => {
    if (!g.data) return dataVersion.current;
    // edge weight for the layout: log-scaled event count so a 1,000-event edge doesn't crush the layout
    sim.setData(nodesData.map((n) => ({ id: n.id, count: n.count })),
                edgesData.map((e) => ({ id: e.id, source: e.source, target: e.target, weight: 1 + Math.log10(e.count + 1) })));
    return ++dataVersion.current;
  }, [sim, g.data, nodesData, edgesData]);

  /* ── what the painter draws ──
     Static per fetch (colours, glyphs, widths), so a hover or a drag never rebuilds any of it. */
  const paintNodes = useMemo<PaintNode[]>(() => nodesData.map((n) => {
    const meta = TYPE_META[n.type] ?? TYPE_META.other;
    return {
      id: n.id, hue: meta.hue, glyph: meta.glyph, name: nameById.get(n.id) ?? n.value,
      kind: `${meta.label}${n.detections > 0 ? ` · ${n.detections} detection${n.detections === 1 ? '' : 's'}` : ''}`,
      sev: n.sev, detections: n.detections, inCase: !!n.inCase,
    };
  }), [nodesData, nameById]);
  const paintEdges = useMemo<PaintEdge[]>(() => edgesData.map((e) => {
    const t = Math.log10(e.count + 1) / Math.log10(maxCount + 1);
    return {
      id: e.id, width: 0.9 + t * 2.6, opacity: 0.4 + t * 0.55,
      arrow: e.relation !== 'co_occurred' && e.relation !== 'session',
      bad: e.outcome === 'failure' || e.outcome === 'denied',
      ai: !!e.ai || !!e.manual,
    };
  }), [edgesData, maxCount]);

  const a11yNodes = useMemo<A11yItem[]>(() => nodesData.map((n) => ({
    id: n.id, text: `${TYPE_META[n.type].label} ${n.value}, ${fmtInt(n.count)} events`,
  })), [nodesData]);
  const pickNode = useCallback((id: string) => { setSelected(id); centerOnRef.current(id); }, [setSelected]);
  const peekNode = useCallback((id: string) => { hoverRef.current = id; setHover(id); }, []);

  useLayoutEffect(() => { painter.attach(glRef.current); }, [painter, drawn]);
  useLayoutEffect(() => { painter.setSize(W, H, window.devicePixelRatio || 1); applyView(); }, [painter, W, H, applyView, drawn]);
  useLayoutEffect(() => {
    painter.setData(paintNodes, paintEdges);
    applyView();
  }, [painter, paintNodes, paintEdges, layoutVersion, applyView]);
  /* Themes are CSS variable sets on :root[data-theme=…]; the canvas has to resolve them itself. */
  useEffect(() => {
    const reread = () => { painter.setPalette(readPalette(document.documentElement)); scheduleDraw(); };
    reread();
    const obs = new MutationObserver(reread);
    obs.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
    return () => obs.disconnect();
  }, [painter, scheduleDraw]);

  /* ── labels / neighbours ── */
  const degree = useMemo(() => {
    const d = new Map<string, number>();
    for (const e of edgesData) { d.set(e.source, (d.get(e.source) ?? 0) + 1); d.set(e.target, (d.get(e.target) ?? 0) + 1); }
    return d;
  }, [edgesData]);
  const labelled = useMemo(() => {
    const ranked = [...nodesData].sort((a, b) => (b.detections - a.detections) || ((degree.get(b.id) ?? 0) - (degree.get(a.id) ?? 0)) || (b.count - a.count));
    const n = nodesData.length <= LABEL_ALL_BELOW ? nodesData.length : LABEL_TOP_N;
    return new Set(ranked.slice(0, n).map((x) => x.id));
  }, [nodesData, degree]);
  const neighbors = useMemo(() => {
    const s = new Set<string>();
    if (!selected) return s;
    for (const e of edgesData) { if (e.source === selected) s.add(e.target); if (e.target === selected) s.add(e.source); }
    return s;
  }, [edgesData, selected]);

  /* ── view: pan / zoom / fly (unchanged from v1) ── */
  /** While true the camera keeps the whole graph framed as the layout settles; any deliberate view
   *  change turns it off for good. The reasoning is at `fitView`, where it is set. */
  const autoFit = useRef(false);
  const stopAutoFit = useCallback(() => { autoFit.current = false; }, []);
  /** Same indirection as `centerOnRef` / `placeTooltipRef`: the tick and settle effects are declared
   *  above `fitView` and must not re-subscribe every time the canvas size changes. */
  const fitViewRef = useRef<(animate?: boolean) => void>(() => {});
  const flyRaf = useRef(0);
  const flyTo = useCallback((target: View, ms = 420) => {
    cancelAnimationFrame(flyRaf.current);
    const from = { ...viewRef.current };
    const t0 = performance.now();
    const step = (t: number) => {
      const p = Math.min(1, (t - t0) / ms);
      const e = 1 - Math.pow(1 - p, 3);
      viewRef.current = { x: from.x + (target.x - from.x) * e, y: from.y + (target.y - from.y) * e, k: from.k + (target.k - from.k) * e };
      applyView(); placeTooltip();
      if (p < 1) flyRaf.current = requestAnimationFrame(step);
    };
    flyRaf.current = requestAnimationFrame(step);
  }, [applyView, placeTooltip]);
  useEffect(() => () => cancelAnimationFrame(flyRaf.current), []);
  const zoomAt = useCallback((factor: number, sx: number, sy: number, animate = false) => {
    stopAutoFit();
    const v = viewRef.current;
    const k = Math.max(MIN_K, Math.min(MAX_K, v.k * factor));
    const x = sx - ((sx - v.x) * k) / v.k;
    const y = sy - ((sy - v.y) * k) / v.k;
    if (animate) flyTo({ x, y, k }, 180); else { viewRef.current = { x, y, k }; applyView(); placeTooltip(); }
  }, [applyView, flyTo, placeTooltip, stopAutoFit]);
  const centerOnRef = useRef<(id: string) => void>(() => {});
  const centerOn = useCallback((id: string) => {
    stopAutoFit();
    const nd = sim.node(id);
    if (!nd || nd.x === undefined || nd.y === undefined) return;
    const k = Math.max(viewRef.current.k, 1.15);
    flyTo({ k, x: W / 2 - nd.x * k, y: H / 2 - nd.y * k });
  }, [sim, flyTo, W, H, stopAutoFit]);
  centerOnRef.current = centerOn;
  /** `animate: false` sets the view THIS frame — for the auto-fit below, which runs per tick and would
   *  otherwise be chasing its own 420 ms animation and never catch the layout. */
  const fitView = useCallback((animate = true) => {
    const b = sim.bounds();
    const put = (v: View) => {
      if (animate) { flyTo(v); return; }
      cancelAnimationFrame(flyRaf.current);   // an in-flight fly would overwrite this on the next frame
      viewRef.current = v;
      applyView();
      placeTooltip();
    };
    if (!b) { put({ x: 0, y: 0, k: 1 }); return; }
    const pad = 48;
    const bw = Math.max(1, b.maxX - b.minX);
    const bh = Math.max(1, b.maxY - b.minY);
    const k = Math.max(MIN_K, Math.min(MAX_K, Math.min((W - pad * 2) / bw, (H - pad * 2) / bh)));
    put({ k, x: (W - bw * k) / 2 - b.minX * k, y: (H - bh * k) / 2 - b.minY * k });
  }, [sim, flyTo, W, H, applyView, placeTooltip]);
  fitViewRef.current = fitView;

  /* ── the graph must FRAME ITSELF while it settles ────────────────────────────
   * Reported as "the data loads, but the graph doesn't generate unless I refresh the page".
   * Nothing was wrong with the query or the paint: `setData` restarts the simulation at alpha 1, which
   * takes ~300 ticks (about five seconds) to settle, and the fit ran ONCE on a 400 ms timer — tick ~24
   * of 300. At that moment every node is still inside its spawn ring, a cloud a couple of hundred pixels
   * across, so fitting it computed a huge zoom (clamped at MAX_K). The layout then expanded for another
   * five seconds underneath a camera that never moved again, and the whole graph drifted off the edge of
   * the canvas: a blank screen with correct node counts beside it. Pressing 0 or Fit fixed it, and so did
   * a reload — which is what made it look like a loading bug rather than a camera one.
   * So the camera keeps the graph framed until the layout goes cold, and any interaction hands control
   * back to the analyst for good — re-fitting under someone who has panned somewhere deliberately is the
   * bug this must not become.
   */
  /* Nodes are FITTED into view whenever the graph on screen is a DIFFERENT graph — a first load, a build
     that lands while the analyst watches, and every deliberate re-query: a source selection, a scope
     switch, a focus, a filter. Fitting only on the 0 -> N transition (what this did before) was too
     narrow and produced exactly the same symptom it was written to fix: picking sources in the dropdown
     replaces the whole node set, the simulation lays the new one out in fresh coordinates, and the
     camera stayed parked where the PREVIOUS layout had been — a blank canvas beside a correct node
     count, until someone pressed 0, hit Fit, or reloaded the page. Reported twice; the reload is what
     made it read as a loading bug rather than a camera one.

     What must NOT re-fit is a poll of the SAME query landing under someone who has panned somewhere
     deliberately — that is the bug this must not become. So the trigger is the QUERY IDENTITY, not the
     data: `fittedKey` is only stamped once a fit has actually happened with nodes on screen, so a
     0-node answer never claims the key and the fit still runs when the build finally lands. */
  const graphKey = useMemo(() => JSON.stringify([scope, srcSel, qDeb, types, relParam, minCount, minDegree,
                                                 limit, maxEdges, focus, focus ? hops : 0]),
                           [scope, srcSel, qDeb, types, relParam, minCount, minDegree, limit, maxEdges, focus, hops]);
  const fittedKey = useRef<string | null>(null);
  useEffect(() => {
    if (!nodesData.length) return;          // nothing to frame yet: leave the key unclaimed
    if (fittedKey.current === graphKey) return;
    fittedKey.current = graphKey;
    autoFit.current = true;
    fitView(false);   // at once, so the graph is on screen from the first frame it exists
  }, [nodesData, graphKey, fitView]);

  const panBy = useCallback((dx: number, dy: number) => { stopAutoFit(); const v = viewRef.current; flyTo({ x: v.x + dx, y: v.y + dy, k: v.k }, 120); }, [flyTo, stopAutoFit]);
  const onCanvasKeyDown = (e: ReactKeyboardEvent) => {
    if ((e.target as Element).closest('.node, input, button')) return;
    const step = e.shiftKey ? 160 : 60;
    switch (e.key) {
      case 'ArrowLeft': panBy(step, 0); break;
      case 'ArrowRight': panBy(-step, 0); break;
      case 'ArrowUp': panBy(0, step); break;
      case 'ArrowDown': panBy(0, -step); break;
      case '+': case '=': zoomAt(1.2, W / 2, H / 2, true); break;
      case '-': case '_': zoomAt(1 / 1.2, W / 2, H / 2, true); break;
      case '0': fitView(); break;
      case 'Escape': setSelected(null); break;
      default: return;
    }
    e.preventDefault();
  };
  useEffect(() => {
    const el = canvasRef.current;
    if (!el) return;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      const rect = el.getBoundingClientRect();
      zoomAt(e.deltaY < 0 ? 1.12 : 1 / 1.12, e.clientX - rect.left, e.clientY - rect.top);
    };
    el.addEventListener('wheel', onWheel, { passive: false });
    return () => el.removeEventListener('wheel', onWheel);
  }, [zoomAt, drawn]);

  /* ── pointer: pan canvas / drag nodes (unchanged from v1) ── */
  const [dragging, setDragging] = useState(false);
  const panRef = useRef<{ id: number; sx: number; sy: number; ox: number; oy: number; moved: boolean } | null>(null);
  const nodeDragRef = useRef<{ id: number; name: string; sx: number; sy: number; moved: boolean } | null>(null);
  const toWorld = (clientX: number, clientY: number) => {
    const rect = canvasRef.current!.getBoundingClientRect();
    const v = viewRef.current;
    return { x: (clientX - rect.left - v.x) / v.k, y: (clientY - rect.top - v.y) / v.k };
  };
  /** Canvas hit test — the replacement for "the pointer event landed on this node's <g>". */
  const hitAt = (clientX: number, clientY: number): string | null => {
    const w = toWorld(clientX, clientY);
    return painter.hitTest(sim.nodes, w.x, w.y);
  };
  const onCanvasPointerDown = (e: ReactPointerEvent) => {
    if (e.button !== 0) return;
    if ((e.target as Element).closest('.graph__tools, .graph__side-tools, .graph__querybar')) return;
    // Touching the canvas at all — panning it, or picking up a node — is the analyst taking the camera.
    stopAutoFit();
    const hit = hitAt(e.clientX, e.clientY);
    if (hit) { onNodePointerDown(e, hit); return; }
    const v = viewRef.current;
    panRef.current = { id: e.pointerId, sx: e.clientX, sy: e.clientY, ox: v.x, oy: v.y, moved: false };
    (e.currentTarget as HTMLElement).setPointerCapture(e.pointerId);
    setDragging(true);
  };
  const onCanvasPointerMove = (e: ReactPointerEvent) => {
    const p = panRef.current;
    if (p && p.id === e.pointerId) {
      const dx = e.clientX - p.sx; const dy = e.clientY - p.sy;
      if (Math.abs(dx) + Math.abs(dy) > 3) p.moved = true;
      viewRef.current = { ...viewRef.current, x: p.ox + dx, y: p.oy + dy };
      applyView(); placeTooltip();
      return;
    }
    const d = nodeDragRef.current;
    if (d && d.id === e.pointerId) {
      if (!d.moved) {
        if (Math.abs(e.clientX - d.sx) + Math.abs(e.clientY - d.sy) <= 3) return;
        d.moved = true;
        sim.dragStart(d.name);
      }
      const w = toWorld(e.clientX, e.clientY);
      sim.drag(d.name, w.x, w.y);
      return;
    }
    // hover: one O(nodes) hit test per pointer move, and React state only when the node under the
    // cursor actually changes — the canvas has no pointerenter/leave per node to lean on.
    const id = hitAt(e.clientX, e.clientY);
    if (id !== hoverRef.current) {
      hoverRef.current = id;
      setHover(id);
      scheduleDraw();
    }
    placeTooltip();
  };
  const onCanvasPointerUp = (e: ReactPointerEvent) => {
    const p = panRef.current;
    if (p && p.id === e.pointerId) { panRef.current = null; setDragging(false); if (!p.moved) setSelected(null); return; }
    const d = nodeDragRef.current;
    if (d && d.id === e.pointerId) {
      nodeDragRef.current = null;
      setDragging(false);
      if (!d.moved) { setSelected(d.name); return; }
      sim.dragEnd(d.name, pinRef.current);
      setPinVersion((v) => v + 1);
    }
  };
  const onNodePointerDown = useCallback((e: ReactPointerEvent, name: string) => {
    if (e.button !== 0) return;
    nodeDragRef.current = { id: e.pointerId, name, sx: e.clientX, sy: e.clientY, moved: false };
    canvasRef.current?.setPointerCapture(e.pointerId);
    // The layout is not touched until the pointer moves: picking a node up on the press made a plain
    // click shift the graph, and release the node if it was pinned.
    setDragging(true);
  }, []);
  const enterHover = useCallback((name: string) => { hoverRef.current = name; setHover(name); placeTooltip(); }, [placeTooltip]);
  const leaveHover = useCallback(() => { hoverRef.current = null; setHover(null); placeTooltip(); }, [placeTooltip]);

  /* ── selected node detail (server-side: full neighbours + timeline) ── */
  const detail = useQuery({ queryKey: ['graph-node', selected, scope], queryFn: () => api.graphNode(selected!, scope), enabled: !!selected });
  const [showDets, setShowDets] = useState(false);
  useEffect(() => { setShowDets(false); }, [selected]);
  const sel = selected ? byId.get(selected) ?? null : null;
  const hov = hover ? byId.get(hover) ?? null : null;

  /* ── path finder ── */
  const [pathFrom, setPathFrom] = useState<string | null>(null);
  const pathQ = useQuery({
    queryKey: ['graph-path', pathFrom, selected, scope, srcSel],
    queryFn: () => api.graphPath(pathFrom!, selected!, scope, srcSel),
    enabled: !!pathFrom && !!selected && pathFrom !== selected,
  });
  const foundIds = useMemo(() => new Set(pathQ.data?.found ? pathQ.data.path.map((n) => n.id) : []), [pathQ.data]);
  const foundEdgeIds = useMemo(() => new Set(pathQ.data?.found ? pathQ.data.edges.map((e) => e.id) : []), [pathQ.data]);

  /* ── the relation a link arrived asking for ──
     A graph finding opens as focus=<node>&entity=<the flagged peer>. Getting both nodes on screen was
     only half the job: the focus node here has 49 neighbours, so the flagged relation was ONE line in
     a 49-spoke star drawn exactly like the other 48 — "I select graph and it's not linking those
     events". The canvas already knows how to make a chain unmistakable (that is what the path finder
     draws), so the pair is handed to it as a one-edge path. Derived, never stored: select another
     node and it is gone, because it is no longer the relation being asked about. An explicit path
     search wins — that is a question the analyst asked just now, over one the link asked on arrival. */
  const flagged = useMemo(() => {
    if (!focus || !selected || focus === selected || pathQ.data?.found) return null;
    const edge = edgesData.find((e) => (e.source === focus && e.target === selected)
      || (e.source === selected && e.target === focus));
    return edge ? { nodes: [focus, selected], edge: edge.id } : null;
  }, [focus, selected, edgesData, pathQ.data]);
  const pathIds = useMemo(() => (flagged ? new Set(flagged.nodes) : foundIds), [flagged, foundIds]);
  const pathEdgeIds = useMemo(() => (flagged ? new Set([flagged.edge]) : foundEdgeIds), [flagged, foundEdgeIds]);

  /* ── AI review ── */
  const [reviewing, setReviewing] = useState(false);
  const [thinking, setThinking] = useState<string[]>([]);
  const [proposed, setProposed] = useState<GraphEdge[]>([]);
  const [aliases, setAliases] = useState<{ a: string; b: string; reason: string }[]>([]);
  const [narrative, setNarrative] = useState('');
  const [reviewErr, setReviewErr] = useState<string | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const runReview = () => {
    abortRef.current?.abort();
    const ac = new AbortController();
    abortRef.current = ac;
    setReviewing(true); setThinking([]); setProposed([]); setAliases([]); setNarrative(''); setReviewErr(null);
    void api.graphAiReview({ scope, focus: focus ?? selected ?? undefined }, (ev: GraphReviewEvent) => {
      if (ev.type === 'thinking') setThinking((t) => [...t.slice(-6), ev.text]);
      else if (ev.type === 'link') setProposed((p) => (p.some((x) => x.id === ev.edge.id) ? p : [...p, ev.edge]));
      else if (ev.type === 'alias') setAliases((a) => [...a, { a: ev.a, b: ev.b, reason: ev.reason }]);
      else if (ev.type === 'narrative') setNarrative((n) => n + ev.text);
      else if (ev.type === 'error') setReviewErr(ev.message);
      else if (ev.type === 'done') setReviewing(false);
    }, ac.signal).catch((e) => setReviewErr(e instanceof Error ? e.message : String(e))).finally(() => setReviewing(false));
  };
  useEffect(() => () => abortRef.current?.abort(), []);
  const linksChanged = () => {
    void qc.invalidateQueries({ queryKey: qk.graph });
    void qc.invalidateQueries({ queryKey: ['graph-node'] });
  };
  const accept = useMutation({
    mutationFn: (e: GraphEdge) => api.addGraphLink({ source: e.source, target: e.target, relation: e.relation, why: e.why, confidence: e.confidence ?? undefined, ai: true }),
    onSuccess: (_r, e) => {
      setProposed((p) => p.filter((x) => x.id !== e.id));
      toast.success('Link accepted', `${displayName(byId.get(e.source) ?? ({ value: e.source, type: 'other' } as GraphNode))} → ${displayName(byId.get(e.target) ?? ({ value: e.target, type: 'other' } as GraphNode))}`);
      linksChanged();
    },
    onError: (err) => toast.error('Could not save the link', err),
  });
  const removeLink = useMutation({
    mutationFn: (id: string) => api.deleteGraphLink(id),
    onSuccess: linksChanged,
    onError: (err) => toast.error('Could not remove the link', err),
  });
  /** Node ids drawn with the dashed ring: the ends of a PROPOSED link, and any node the analyst or the
   *  agent AUTHORED (`manual`) rather than extraction finding it. Both are conclusions rather than
   *  readings, which is exactly what that ring means; precomputed so the painter takes a set, not a scan. */
  const proposedNodeIds = useMemo(() => {
    const s = new Set<string>();
    for (const e of proposed) { s.add(e.source); s.add(e.target); }
    for (const n of nodesData) if (n.manual) s.add(n.id);
    return s;
  }, [proposed, nodesData]);
  const proposedForNode = useMemo(() => proposed.filter((e) => selected && (e.source === selected || e.target === selected)), [proposed, selected]);

  /** Everything in the node's relation list. Links someone drew are laid over the graph per response and
   *  are not in the node's own detail, so they come from the graph on screen: without them an accepted
   *  link could not be read, or removed, anywhere. */
  const relations = useMemo(() => {
    if (!selected) return [];
    const drawnByHand = edgesData.filter((e) => (e.ai || e.manual) && (e.source === selected || e.target === selected));
    const ids = new Set(drawnByHand.map((e) => e.id));
    return [...proposedForNode.map((e) => ({ e, proposed: true })),
      ...[...drawnByHand, ...(detail.data?.neighbours ?? []).filter((e) => !ids.has(e.id))].map((e) => ({ e, proposed: false }))];
  }, [selected, edgesData, proposedForNode, detail.data]);

  /* Interaction state for the painter. Rebuilt only when one of these sets changes — a simulation tick
     never touches it, and the painter reads it straight off the object on the next frame. */
  useLayoutEffect(() => {
    painter.isPinned = (id: string) => sim.isPinned(id);
    const st: PaintState = {
      selected, hover, neighbours: neighbors, pathNodes: pathIds, pathEdges: pathEdgeIds,
      proposed: proposedNodeIds, labelled,
    };
    painter.setState(st);
    scheduleDraw();
  }, [painter, sim, selected, hover, neighbors, pathIds, pathEdgeIds, proposedNodeIds, labelled, pinVersion, scheduleDraw]);

  /* ── filter helpers ── */
  const toggleType = (t: EntityType) => setTypes((cur) => (cur.includes(t) ? cur.filter((x) => x !== t) : [...cur, t]));
  const toggleRel = (r: Relation) => setRels((cur) => (cur.includes(r) ? cur.filter((x) => x !== r) : [...cur, r]));
  const clearFilters = () => { setQ(''); setTypes([]); setRels([]); setMinCount(1); setMinDegree(1); setFocus(null); };
  const activeFilters = (q ? 1 : 0) + types.length + rels.length + (minCount > 1 ? 1 : 0) + (minDegree > 1 ? 1 : 0) + (focus ? 1 : 0);
  // drop remembered ids that no longer exist in the pool (a deleted source), or the filter silently
  // narrows to nothing forever
  const poolLoading = !!activeCase?.poolLoading;
  useEffect(() => {
    // a log that has not loaded yet is not a deleted one
    if (poolLoading || !allSources.length || !srcSel.length) return;
    const live = new Set(allSources.map((x) => x.id));
    if (srcSel.some((id) => !live.has(id))) setSrcSel(srcSel.filter((id) => live.has(id)));
  }, [poolLoading, allSources, srcSel, setSrcSel]);
  const selectedNames = useMemo(() => {
    if (!srcSel.length) return 'the workspace';
    const names = poolSources.filter((x) => srcSel.includes(x.id)).map((x) => x.file);
    if (!names.length) return 'the selected sources';
    return names.length <= 2 ? names.join(' and ') : `${names[0]} and ${names.length - 1} more`;
  }, [srcSel, poolSources]);
  const stats = g.data?.stats;
  const buildingGraph = stats?.status?.state === 'building';
  // While the server is building, the canvas is showing the PREVIOUS graph under an overlay — and the
  // force simulation was still ticking it at 60 fps, on the same tab that is polling a server busy
  // packing millions of events. Stop the layout for the duration; it reheats when the new graph lands.
  useEffect(() => {
    if (buildingGraph) sim.pause();
    else sim.resume();
  }, [sim, buildingGraph]);

  /* ── render ──
     Nothing about the graph itself is in this tree any more: the <canvas> is painted imperatively by
     GraphPainter, so a re-render here costs the chrome around it and nothing else. */

  return (
    <div className="page graph">
      {/* ── query / filter bar ── */}
      <div className="graph__querybar">
        <div className="graph__q">
          <Icon.Search />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter the graph — an IP, a user, a file, a hash… (matches node values; neighbours stay visible)"
            aria-label="Filter graph nodes" spellCheck={false} />
          {q && <button className="graph__q-clear" onClick={() => setQ('')} aria-label="Clear">×</button>}
        </div>
        {/* Which logs the graph is drawn from. Nothing is selected until the analyst says so. */}
        <div className="graph__srcpick">
          <button className={cx('btn btn--sm', srcSel.length ? 'btn--accent' : '', srcOpen && 'on')}
            onClick={() => setSrcOpen((v) => !v)} aria-expanded={srcOpen}
            title="Choose which log files this graph is built from">
            <Icon.Sources />
            {srcSel.length ? `${srcSel.length} source${srcSel.length === 1 ? '' : 's'}` : 'Choose sources'}
            <Icon.Chevron className="srccase__caret" />
          </button>
          {srcOpen && (
            <>
              <div className="srccase__scrim" onClick={() => setSrcOpen(false)} aria-hidden />
              <div className="graph__srcmenu" role="menu">
                {/* The case set is the other thing worth graphing: the events the analyst chose. It is a
                    SCOPE server-side, not a file, so picking it clears the file selection rather than
                    mixing two different notions of "what is in this graph". */}
                <div className="graph__srccase">
                  <button className={cx('graph__srcrow', scope === 'case' && 'on')}
                    disabled={noCase || nInCase === 0}
                    title={noCase ? 'No active case yet'
                      : nInCase === 0 ? 'Nothing is on the case timeline yet — add events from Search'
                      : 'Graph only the events curated into the active case'}
                    onClick={() => { setScope('case'); setSrcSel(poolSources.map((x) => x.id)); setSrcOpen(false); }}>
                    <Icon.Cases />
                    <span className="ellipsis">Case set — {activeCase?.name ?? 'active case'}</span>
                    <span className="cell-mono cell-dim">{fmtInt(nInCase)}</span>
                  </button>
                  {scope === 'case' && (
                    <button className="btn btn--sm btn--ghost" onClick={() => setScope('all')}>back to the whole pool</button>
                  )}
                </div>
                <div className="graph__srcmenu-head">
                  <span className="eyebrow">Sources in the graph</span>
                  <span className="graph__srcmenu-acts">
                    <button className="btn btn--sm btn--ghost" onClick={() => setSrcSel(poolSources.map((x) => x.id))}>all</button>
                    <button className="btn btn--sm btn--ghost" onClick={() => setSrcSel([])}>none</button>
                  </span>
                </div>
                <div className="graph__srclist">
                  {poolSources.length === 0 && <div className="muted" style={{ padding: '6px 8px' }}>Nothing ingested yet.</div>}
                  {poolSources.map((src) => {
                    const on = srcSel.includes(src.id);
                    return (
                      <label key={src.id} className={cx('graph__srcrow', on && 'on')}>
                        <input type="checkbox" checked={on}
                          onChange={() => setSrcSel((cur) => (on ? cur.filter((x) => x !== src.id) : [...cur, src.id]))} />
                        <span className="ellipsis" title={src.file}>{src.file}</span>
                        <span className="cell-mono cell-dim">{fmtInt(src.events)}</span>
                      </label>
                    );
                  })}
                </div>
              </div>
            </>
          )}
        </div>
        <ScopeToggle scope={scope} onChange={setScope} count={nInCase} noCase={noCase} />
        {/* The graph builds from the sources that are READY and says what is still to come, instead
            of waiting for the whole queue: an analyst reading it must know it is over part of the
            workspace. Hidden when nothing is pending — a "0 pending" chip is noise. */}
        {!!stats?.sourcesPending && (
          <span className="pill pill--warn" title="These sources are still being interpreted; each joins the graph the moment it finishes.">
            {fmtInt(stats.sourcesPending)} source{stats.sourcesPending === 1 ? '' : 's'} still interpreting — graph covers {fmtInt(stats.sourcesIncluded ?? 0)}
          </span>
        )}
        <span className="graph__count">
          {g.isFetching && !g.data ? <span className="spinner" style={{ width: 10, height: 10, display: 'inline-block' }} /> : null}
          {stats ? <>{fmtInt(stats.nodes)} of {fmtInt(stats.totalNodes ?? stats.nodes)} nodes · {fmtInt(stats.edges)} links{stats.truncated ? ' · capped' : ''}
            {stats.hiddenEdges ? <span className="graph__hidden" title="Raise “max links” to draw more of them. The strongest links by event count are the ones kept."> · {fmtInt(stats.hiddenEdges)} weaker links not drawn</span> : null}
            {stats.hiddenCaseLinks ? <span className="graph__hidden" title="Links drawn on the case by the analyst or the assistant are shown only when the case set is what is graphed, or when no source selection is active — they are conclusions, not lines in the selected files."> · {fmtInt(stats.hiddenCaseLinks)} case-drawn link{stats.hiddenCaseLinks === 1 ? '' : 's'} not shown (pick the case set)</span> : null}</> : ''}
        </span>
        {activeFilters > 0 && <button className="btn btn--sm btn--ghost" onClick={clearFilters}>clear {activeFilters} filter{activeFilters === 1 ? '' : 's'}</button>}
        <button className={cx('btn btn--sm', reviewing && 'btn--accent')} onClick={runReview} disabled={reviewing || !g.data?.nodes.length}
          title="Ask the AI to review the logs and propose links the extractor could not see, plus an attack-path narrative">
          {reviewing ? <span className="btn__spinner" /> : <Icon.Sparkle />}{reviewing ? 'Reviewing…' : 'AI review'}
        </button>
      </div>
      <div className="graph__filters">
        <span className="chip-row__label">Types</span>
        {ENTITY_TYPES.filter((t) => (stats?.byType?.[t] ?? 0) > 0 || types.includes(t)).map((t) => (
          <button key={t} className={cx('chip chip--type', types.includes(t) && 'on')} onClick={() => toggleType(t)} aria-pressed={types.includes(t)}
            style={{ ['--type-hue' as string]: TYPE_META[t].hue }}>
            <i className="chip__swatch" />{TYPE_META[t].label}<span className="chip__count">{stats?.byType?.[t] ?? 0}</span>
          </button>
        ))}
        <span className="graph__filters-sep" />
        <span className="chip-row__label">Relations</span>
        {RELATIONS.filter((r) => (stats?.byRelation?.[r] ?? 0) > 0 || rels.includes(r)).map((r) => (
          <button key={r} className={cx('chip', rels.includes(r) && 'on')} onClick={() => toggleRel(r)} aria-pressed={rels.includes(r)}>
            {REL_LABEL[r]}<span className="chip__count">{stats?.byRelation?.[r] ?? 0}</span>
          </button>
        ))}
        <button className={cx('chip', showCoOccur && 'on')} onClick={() => setShowCoOccur((v) => !v)}
          aria-pressed={showCoOccur}
          title="'Seen with' means two entities appeared in the same event. It is true of nearly every pair in a busy log, so it is hidden by default.">
          seen with{stats?.byRelation?.co_occurred ? <span className="chip__count">{fmtInt(stats.byRelation.co_occurred)}</span> : null}
        </button>
        <span className="graph__filters-sep" />
        <label className="graph__num" title="Relationship strength. Hides every link supported by fewer than this many events, and any node left with no links. It does not filter how many events mention an entity.">
          min link events <NumField min={1} max={1_000_000_000} value={minCount} onCommit={setMinCount} describedBy="graph-mincount-help" />
        </label>
        <span id="graph-mincount-help" className="graph__hint">links seen ≥ N times</span>
        <span className="graph__filters-sep" />
        <label className="graph__num" title="How CONNECTED an entity is. Hides every node with fewer than this many links in the graph being shown — the lone leaves hanging off a busy host. A different question from min link events: an IP seen once, linked to one busy host, survives any link-event threshold but not this one.">
          min connections <NumField min={1} max={100} value={minDegree} onCommit={setMinDegree} describedBy="graph-mindeg-help" />
        </label>
        <span id="graph-mindeg-help" className="graph__hint">
          nodes with ≥ N links{minDegree > 1 && stats?.hiddenByDegree ? ` · ${fmtInt(stats.hiddenByDegree)} hidden` : ''}
        </span>
        <span className="graph__filters-sep" />
        <label className="graph__num" title="Caps how many nodes are drawn, ranked by detections, then links, then events.">max nodes <NumField min={10} max={2000} step={50} value={limit} onCommit={setLimit} /></label>
        <span className="graph__filters-sep" />
        <label className="graph__num" title="Keeps the strongest N links by event count; analyst and AI links are never dropped. Fewer links draw faster.">max links <NumField min={100} max={200_000} step={1000} value={maxEdges} onCommit={setMaxEdges} /></label>
        {focus && (
          <span className="graph__focus">
            {/* Naming only the focus was the whole of what this said, so a link that arrived about a
                RELATION reported half of itself: "it put focused on ip:10.0.0.104" and nothing about
                the other end. When a flagged pair is on screen the chip states the pair. */}
            focused on <b>{displayName(byId.get(focus) ?? ({ value: focus, type: 'other' } as GraphNode))}</b>
            {flagged && selected && (
              <> <span className="graph__focus-arrow">→</span> <b>{displayName(byId.get(selected) ?? ({ value: selected, type: 'other' } as GraphNode))}</b></>
            )}
            {' · '}
            <label className="graph__num" style={{ marginLeft: 6 }}>hops <NumField min={1} max={4} value={hops} onCommit={setHops} /></label>
            <button className="btn btn--sm btn--ghost" onClick={() => setFocus(null)}>whole graph</button>
          </span>
        )}
      </div>

      {/* The graph is built from what enrichment extracted. A source that has not been interpreted
          contributes nothing to it, and an entity that is missing for that reason is indistinguishable
          from an entity that is not in the evidence — so say which it is, above the canvas. */}

      {/* `focus` is the exception, for the same reason the request above is: the link that carried it
          already named the entity to draw, so asking "which logs?" first answers a question the
          analyst did not ask and hides the thing they clicked. Everything else still asks. */}
      {srcSel.length === 0 && !focus ? (
        <div className="graph__pick">
          <Icon.Graph />
          <div>
            <div className="graph__pick-title">Choose the logs to graph</div>
            <div className="graph__pick-body">
              An entity graph over every source at once is a hairball. Pick the files this investigation is
              about — the graph is then exactly the entities and relations those logs contain, and you can
              add or drop a source at any time.
            </div>
            <div className="graph__pick-acts">
              <button className="btn btn--accent btn--sm" onClick={() => setSrcOpen(true)}><Icon.Sources />Choose sources</button>
              {poolSources.length > 0 && poolSources.length <= 12 && (
                <button className="btn btn--sm" onClick={() => setSrcSel(poolSources.map((x) => x.id))}>
                  Use all {poolSources.length}
                </button>
              )}
            </div>
          </div>
        </div>
      ) : (
      <div className="graph__body">
      <div
        ref={canvasRef}
        className={cx('graph__canvas', dragging && 'dragging')}
        onPointerDown={onCanvasPointerDown} onPointerMove={onCanvasPointerMove} onPointerUp={onCanvasPointerUp} onPointerCancel={onCanvasPointerUp}
        onKeyDown={onCanvasKeyDown}
        onDoubleClick={(e) => { const id = hitAt(e.clientX, e.clientY); if (id) setFocus(id); else fitView(); }}
        role="application"
        aria-label="Entity graph. Drag nodes to move them, drag empty space to pan, scroll to zoom, arrows pan, +/- zoom, 0 fits, click a node to select, Escape clears."
        tabIndex={0}
        style={{ outline: 'none', touchAction: 'none' }}
      >
        <div ref={gridRef} className="graph__grid" />
        {g.isLoading && <div className="graph__overlay"><Loading inline label="Building the typed graph…" /></div>}
        {g.isError && <div className="graph__overlay"><ErrorState title="Graph unavailable" error={g.error} onRetry={() => void g.refetch()} /></div>}
        {/* The graph is built once per pool version in a BACKGROUND thread; until it lands the payload is
            empty on purpose. Showing the normal "no entities extracted" empty state here would tell the
            analyst the pool has no entities in it, which is the opposite of what is happening. */}
        {buildingGraph && <div className="graph__overlay"><BuildingState what="entity graph" status={stats?.status} action={<DerivedPauseActions />} /></div>}
        {/* A source filter that returns nothing, or entities with no relations between them, is a real
            and common answer — a package log or a proxy CSV has plenty of entities and no typed
            relations at all. Saying "no entities extracted" there is wrong, and an empty canvas is
            worse: it reads as a broken graph. Name the selection and say which half is missing. */}
        {!buildingGraph && g.data && nodesData.length === 0 && (
          <div className="graph__overlay">
            <EmptyState icon={<Icon.Graph />}
              title={srcSel.length ? 'Nothing in the selected logs' : activeFilters ? 'Nothing matches these filters' : 'No entities extracted yet'}
              body={srcSel.length
                ? `${selectedNames} produced no entities that pass the current filters. Add another source, or clear the type/relation filters.`
                : activeFilters ? 'Loosen the query, type or relation filters.'
                : 'IPs, accounts, hosts, processes, files, hashes and domains appear once sources are parsed and linked by what happened between them.'}
              actions={<>
                {srcSel.length > 0 && <button className="btn btn--accent" onClick={() => setSrcOpen(true)}><Icon.Sources />Change sources</button>}
                {activeFilters > 0 && <button className="btn" onClick={clearFilters}>Clear filters</button>}
                {!srcSel.length && !activeFilters && <button className="btn btn--accent" onClick={() => nav('/ingest')}>Go to Sources</button>}
              </>} />
          </div>
        )}
        {!buildingGraph && g.data && nodesData.length > 0 && edgesData.length === 0 && (
          <div className="graph__note">
            <Icon.Warn />
            <span>
              <b>{fmtInt(nodesData.length)}</b> entit{nodesData.length === 1 ? 'y' : 'ies'} in {selectedNames}, and no
              relations between them — that log records things, not interactions between them. Select a log that does
              (auth, network, process or audit records) to see connections.
            </span>
          </div>
        )}
        <canvas ref={glRef} className="graph__gl" aria-hidden />
        <GraphA11yList nodes={a11yNodes} onPick={pickNode} onPeek={peekNode} onLeave={leaveHover} />

        <div ref={tooltipRef} className="graph__tip" style={{ opacity: 0 }} aria-hidden>
          {hov && (
            <>
              <div className="graph__tip-name"><span className="graph__tip-type" style={{ color: TYPE_META[hov.type].hue }}>{TYPE_META[hov.type].label}</span>{hov.value}</div>
              <div className="graph__tip-row"><span>events</span><b>{fmtInt(hov.count)}</b></div>
              <div className="graph__tip-row"><span>links</span><b>{degree.get(hov.id) ?? 0}</b></div>
              {hov.detections > 0 && <div className="graph__tip-row"><span>detections</span><b style={{ color: sevVar(hov.sev) }}>{hov.detections} · {hov.sev}</b></div>}
              <div className="graph__tip-row"><span>first</span><b>{fmtTs(hov.first)}</b></div>
              <div className="graph__tip-row"><span>last</span><b>{fmtTs(hov.last)}</b></div>
              <div className="graph__tip-hint">click · select &nbsp; double-click · focus</div>
            </>
          )}
        </div>

        <div className="graph__legend">
          <span className="graph__legend-chip"><i className="graph__legend-dot" style={{ background: 'var(--node-ring)' }} /> size = events</span>
          <span className="graph__legend-chip"><i className="graph__legend-line" /> line = relation</span>
          <span className="graph__legend-chip"><i className="graph__legend-line graph__legend-line--bad" /> failed / denied</span>
          <span className="graph__legend-chip"><i className="graph__legend-line graph__legend-line--ai" /> AI / analyst link</span>
          <span className="graph__legend-chip"><i className="graph__legend-dot graph__legend-dot--sev" /> ring = detection severity</span>
          <span className={cx('graph__legend-chip', running && 'graph__legend-chip--live')}><i className="graph__legend-dot" style={{ background: running ? 'var(--accent)' : 'var(--muted-3)' }} /> {running ? 'settling' : 'settled'}</span>
        </div>

        <div className="graph__tools">
          <button className="btn btn--sm btn--icon" onClick={() => zoomAt(1.25, W / 2, H / 2, true)} aria-label="Zoom in" title="Zoom in"><Icon.Plus /></button>
          <button className="btn btn--sm btn--icon" onClick={() => zoomAt(1 / 1.25, W / 2, H / 2, true)} aria-label="Zoom out" title="Zoom out"><Icon.Minus /></button>
          <button className="btn btn--sm btn--icon" onClick={() => fitView()} aria-label="Fit to view" title="Fit all nodes (double-click canvas · key 0)"><Icon.Fit /></button>
          <span className="graph__tools-sep" />
          <button className="btn btn--sm" onClick={() => { sim.relayout(); }} title="Scatter and re-run the layout"><Icon.Refresh />Re-layout</button>
          <button className={cx('btn btn--sm', pinAfterDrag && 'btn--accent')} onClick={() => setPinAfterDrag((p) => !p)} aria-pressed={pinAfterDrag} title="Keep nodes where you drop them"><Icon.Pin />Pin after drag</button>
          {sim.nodes.some((n) => sim.isPinned(n.name)) && (
            <button className="btn btn--sm btn--ghost" onClick={() => { sim.unpinAll(); setPinVersion((v) => v + 1); }} title="Release all pinned nodes">Unpin all</button>
          )}
        </div>
      </div>

      {/* ── side panel ── */}
      <div className="graph__side">
        {/* AI review results, when running or present */}
        {(reviewing || proposed.length > 0 || narrative || aliases.length > 0 || reviewErr) && (
          <div className="panel panel--tight graph__ai">
            <div className="sec" style={{ marginBottom: 6 }}>
              <div className="eyebrow">AI review</div>
              {reviewing && <span className="sec__hint">working…</span>}
              {!reviewing && (proposed.length > 0 || narrative) && <button className="btn btn--sm btn--ghost" onClick={() => { setProposed([]); setNarrative(''); setAliases([]); setThinking([]); }}>dismiss</button>}
            </div>
            {reviewErr && <div className="graph__ai-err">{reviewErr}</div>}
            {reviewing && thinking.length > 0 && <div className="graph__ai-think">{thinking[thinking.length - 1]}</div>}
            {narrative && <div className="graph__ai-narr">{narrative}</div>}
            {proposed.length > 0 && (
              <>
                <div className="eyebrow" style={{ marginTop: 10 }}>Proposed links · {proposed.length}</div>
                <div className="graph__ai-hint">Dashed on the canvas until you accept them. Accepted links persist with the case.</div>
                <div className="link-list">
                  {proposed.slice(0, 40).map((e) => {
                    const a = byId.get(e.source); const b = byId.get(e.target);
                    return (
                      <div key={e.id} className="link-item link-item--proposed">
                        <div className="link-item__row">
                          <button className="link-item__name" onClick={() => { setSelected(e.source); centerOn(e.source); }}>{a ? displayName(a) : e.source}</button>
                          <span className="link-item__rel">{REL_LABEL[e.relation]}</span>
                          <button className="link-item__name" onClick={() => { setSelected(e.target); centerOn(e.target); }}>{b ? displayName(b) : e.target}</button>
                        </div>
                        <div className="link-item__via">{e.why}{e.confidence != null ? ` · ${Math.round(e.confidence * 100)}% confident` : ''}</div>
                        <div className="link-item__actions">
                          <button className="btn btn--sm btn--accent" onClick={() => accept.mutate(e)} disabled={accept.isPending}>Accept</button>
                          <button className="btn btn--sm btn--ghost" onClick={() => setProposed((p) => p.filter((x) => x.id !== e.id))}>Dismiss</button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </>
            )}
            {aliases.length > 0 && (
              <>
                <div className="eyebrow" style={{ marginTop: 10 }}>Probable aliases · {aliases.length}</div>
                <div className="link-list">
                  {aliases.map((al, i) => (
                    <div key={i} className="link-item">
                      <div className="link-item__row"><span className="link-item__name">{displayName(byId.get(al.a) ?? ({ value: al.a, type: 'other' } as GraphNode))}</span><span className="link-item__rel">≡</span><span className="link-item__name">{displayName(byId.get(al.b) ?? ({ value: al.b, type: 'other' } as GraphNode))}</span></div>
                      <div className="link-item__via">{al.reason}</div>
                    </div>
                  ))}
                </div>
              </>
            )}
          </div>
        )}

        <div className="panel panel--tight">
          <div className="eyebrow">Selected entity</div>
          {!sel && <div className="muted" style={{ marginTop: 8, fontSize: 'var(--fs-base)' }}>{selected ? 'That node is not in the current view.' : 'Click a node to inspect it. Double-click to focus on its neighbourhood. Drag to rearrange.'}</div>}
          {sel && (
            <>
              <div className="graph__ent-head">
                <span className="graph__ent-glyph" style={{ color: TYPE_META[sel.type].hue, borderColor: TYPE_META[sel.type].hue }}>{TYPE_META[sel.type].glyph}</span>
                <div style={{ minWidth: 0 }}>
                  <div className="graph__ent-name" title={sel.value}>{sel.value}</div>
                  <div className="graph__ent-kind">{TYPE_META[sel.type].label} · {fmtInt(sel.count)} events · first {fmtRelative(sel.first)}</div>
                </div>
              </div>
              {sel.detections > 0 && (
                <>
                  {/* "473 detections · max high" on its own says nothing about WHAT fired. The badge
                      opens the per-rule breakdown (exact, from the node detail), and every rule is a
                      search over exactly these events. */}
                  <button type="button" className={cx('graph__ent-det', 'graph__ent-det--btn', showDets && 'on')}
                    style={{ borderColor: sevVar(sel.sev), color: sevVar(sel.sev) }}
                    aria-expanded={showDets} onClick={() => setShowDets((v) => !v)}
                    title="Which rules fired on this entity's events">
                    {sel.detections} detection{sel.detections === 1 ? '' : 's'} · max {sel.sev} <span aria-hidden="true">{showDets ? '▾' : '▸'}</span>
                  </button>
                  {showDets && (
                    <div className="graph__det-list">
                      {detail.isLoading && <div className="muted" style={{ fontSize: 'var(--fs-sm)' }}><span className="spinner" style={{ width: 10, height: 10, display: 'inline-block', marginRight: 6 }} />counting by rule…</div>}
                      {detail.data && (detail.data.detectionRules ?? []).length === 0 && <div className="muted" style={{ fontSize: 'var(--fs-sm)' }}>No rule breakdown available for this node.</div>}
                      {(detail.data?.detectionRules ?? []).map((r) => {
                        const q = `${detail.data?.query ?? entityTerm(sel.value)} detection:"${r.id}"`;
                        return (
                          <button key={r.id} type="button" className="graph__det-row" title={`${r.id} — open these ${fmtInt(r.count)} events in Search`}
                            onClick={() => nav(`/search?q=${encodeURIComponent(q)}${srcSel.length ? `&sources=${encodeURIComponent(srcSel.join(','))}` : ''}`)}>
                            <span className="graph__det-dot" style={{ background: sevVar(r.sev) }} aria-label={r.sev} />
                            <span className="graph__det-name">{r.name}</span>
                            <span className="graph__det-id">{r.id}</span>
                            <span className="graph__det-n">{fmtInt(r.count)}×</span>
                          </button>
                        );
                      })}
                    </div>
                  )}
                </>
              )}
              <div className="kv-list" style={{ marginTop: 12 }}>
                {sel.facts.filter(([k]) => !['type', 'events', 'first seen', 'last seen'].includes(k.toLowerCase())).map(([k, v], i) => (
                  <div key={`${k}-${i}`} className="kv"><span className="kv__k">{k}</span><span className="kv__v">{v}</span></div>
                ))}
              </div>
              <div className="graph__ent-actions">
                <button className="btn btn--sm" onClick={() => setFocus(sel.id)} title="Show only this node's neighbourhood"><Icon.Fit />Focus</button>
                {/* The graph owns the rule for "these are my events" (entity extraction), so it hands the
                    UI the query — free text matched msg/raw/fields by SUBSTRING, so searching node
                    10.0.0.1 also returned 10.0.0.100 and every line that merely mentioned it. */}
                <button className="btn btn--sm" title={`Search the ${fmtInt(sel.count)} events this entity appears in`}
                  onClick={() => nav(`/search?q=${encodeURIComponent(detail.data?.query ?? entityTerm(sel.value))}${srcSel.length ? `&sources=${encodeURIComponent(srcSel.join(','))}` : ''}`)}>
                  <Icon.Search />Search its {fmtInt(sel.count)} events
                </button>
                <button className={cx('btn btn--sm', pathFrom === sel.id && 'btn--accent')} onClick={() => setPathFrom(pathFrom === sel.id ? null : sel.id)} title="Then select another node to find the shortest chain between them">
                  {pathFrom === sel.id ? 'Path from here ✓' : 'Path from here'}
                </button>
                <button className="btn btn--sm btn--ghost" onClick={() => ai.open({ scope: 'selection', id: sel.value, label: sel.value })}><Icon.Sparkle />Ask AI</button>
              </div>
              {pathFrom && pathFrom !== sel.id && (
                <div className="graph__path">
                  {pathQ.isLoading && <span className="muted">finding a path…</span>}
                  {pathQ.isError && <span className="muted">could not look for a path: {pathQ.error instanceof Error ? pathQ.error.message : 'request failed'}</span>}
                  {pathQ.data && !pathQ.data.found && <span className="muted">no chain within 4 hops between those two.</span>}
                  {pathQ.data?.found && (
                    <>
                      <div className="eyebrow">Path · {pathQ.data.path.length - 1} hop{pathQ.data.path.length === 2 ? '' : 's'}</div>
                      <div className="graph__path-chain">
                        {pathQ.data.path.map((n, i) => (
                          <span key={n.id}>
                            <button className="graph__path-node" onClick={() => { setSelected(n.id); centerOn(n.id); }}>{displayName(n)}</button>
                            {i < pathQ.data!.edges.length && <span className="graph__path-rel"> —{REL_LABEL[pathQ.data!.edges[i]!.relation]}→ </span>}
                          </span>
                        ))}
                      </div>
                    </>
                  )}
                  <button className="btn btn--sm btn--ghost" onClick={() => setPathFrom(null)} style={{ marginTop: 6 }}>clear path</button>
                </div>
              )}
            </>
          )}
        </div>

        <div className="panel panel--tight">
          <div className="sec" style={{ marginBottom: 0 }}>
            <div className="eyebrow">Relations</div>
            {detail.data && (
              <span className="sec__hint">
                {detail.data.neighbours.length < NEIGHBOURS_MAX ? relations.length : `strongest ${NEIGHBOURS_MAX}`}
              </span>
            )}
          </div>
          <div className="link-list">
            {!sel && <div className="muted" style={{ fontSize: 'var(--fs-base)' }}>—</div>}
            {sel && detail.isLoading && <Loading inline />}
            {sel && detail.data && relations.length === 0 && <div className="muted" style={{ fontSize: 'var(--fs-base)' }}>No relations extracted for this node.</div>}
            {sel && relations.map(({ e, proposed: isProp }) => {
              const other = e.source === sel.id ? e.target : e.source;
              const outgoing = e.source === sel.id;
              const on = byId.get(other);
              return (
                <button key={e.id} className={cx('link-item', isProp && 'link-item--proposed', (e.ai || e.manual) && 'link-item--ai')} onClick={() => { setSelected(other); centerOn(other); }} onMouseEnter={() => enterHover(other)} onMouseLeave={leaveHover}>
                  <div className="link-item__row">
                    <span className="link-item__rel">{outgoing ? '→' : '←'} {REL_LABEL[e.relation]}</span>
                    <span className="link-item__name">{on ? displayName(on) : other.split(':').slice(1).join(':')}</span>
                    <span className="link-item__n">{isProp ? 'proposed' : e.count ? `${fmtInt(e.count)}×` : 'drawn'}{e.outcome ? ` · ${e.outcome}` : ''}</span>
                  </div>
                  <div className="link-item__via">{e.why}{e.ai ? ' · AI, accepted' : e.manual ? ' · analyst' : ''}
                    {(e.ai || e.manual) && !isProp && <span role="button" className="link-item__remove" onClick={(ev) => { ev.stopPropagation(); removeLink.mutate(e.id); }} title="Remove this link">remove</span>}
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        {sel && detail.data && detail.data.timeline.length > 0 && (
          <div className="panel panel--tight">
            <div className="sec" style={{ marginBottom: 4 }}><div className="eyebrow">Recent events</div><span className="sec__hint">{detail.data.timeline.length > 12 ? 'latest 12' : detail.data.timeline.length}</span></div>
            <div className="graph__tl">
              {detail.data.timeline.slice(-12).reverse().map((t) => (
                <button key={t.eventId} className="graph__tl-row" onClick={() => nav(`/events/${encodeURIComponent(t.eventId)}`)}>
                  <span className="cell-mono cell-dim">{fmtTs(t.ts).slice(11, 19)}</span>
                  <span className="graph__tl-msg" style={{ borderColor: sevVar(t.sev) }}>{t.msg}</span>
                </button>
              ))}
            </div>
          </div>
        )}
      </div>
      </div>
      )}
    </div>
  );
}
