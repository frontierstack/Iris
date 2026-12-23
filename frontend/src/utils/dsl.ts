/* The search DSL, client side: tokens, building one term, and adding or removing a term.
   Mirrors backend/app/query.py. No imports, so tests/test_search_dsl_client.py can run it under Node
   and check every result against the backend's own parser. */

/** A field name the backend's tokenizer accepts in front of a quoted value. */
const SAFE_FIELD = /^[\w.][\w.\-]*$/;
/** Tokens the same way the backend does: parens, field:"quoted", "quoted", bare words with escapes. */
const TOKEN_RX = /\(|\)|[\p{L}\p{N}_.\-]+:"(?:[^"\\]|\\.)*"|"(?:[^"\\]|\\.)*"|(?:\\.|[^\s()])+/gu;
const OPERATOR = /^(?:AND|OR|NOT)$/i;

export function tokens(q: string): string[] {
  return q.match(TOKEN_RX) ?? [];
}

function escapeWord(s: string): string {
  return s.replace(/([\\:\s()"])/g, '\\$1').replace(/^-/, '\\-');
}

/** One `field:value` term the DSL parses back to exactly this field and value. Backslashes are doubled
 *  inside the quotes too: the backend unescapes a field's value whether or not it was quoted. */
export function fieldTerm(field: string, value: string): string {
  if (SAFE_FIELD.test(field) && /[\s:()"]/.test(value)) {
    return `${field}:"${value.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
  }
  return `${escapeWord(field)}:${escapeWord(value)}`;
}

/** Text searched for literally, wherever it occurs in the line. A quoted phrase keeps its backslashes as
 *  they are, so it cannot hold `\"` or end in a backslash; those are written as an escaped bare word. */
export function freeTerm(text: string): string {
  if (!/[\\:\s()"]/.test(text) && !text.startsWith('-') && !OPERATOR.test(text)) return text;
  if (/\\$|\\"/.test(text)) return escapeWord(text);
  return `"${text.replace(/"/g, '\\"')}"`;
}

/** Exactly the events that mention this entity (`entity:` is the one field matched whole). */
export function entityTerm(value: string): string {
  return `entity:"${value.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

/** One filter in the query: its tokens span [from, to), any NOTs in front of it included. */
interface Atom { from: number; to: number; text: string; not: boolean }

function atoms(toks: string[]): Atom[] {
  const out: Atom[] = [];
  let nots = 0;
  toks.forEach((t, i) => {
    if (/^NOT$/i.test(t)) { nots++; return; }
    if (t !== '(' && t !== ')' && !OPERATOR.test(t)) {
      const dash = t.length > 1 && t.startsWith('-');
      out.push({ from: i - nots, to: i + 1, text: dash ? t.slice(1) : t, not: (nots + (dash ? 1 : 0)) % 2 === 1 });
    }
    nots = 0;
  });
  return out;
}

const parseTerm = (term: string) => atoms(tokens(term))[0];

/** Is this filter in the query, with the same sense? `user:x` is NOT in `NOT user:x`. */
export function hasTerm(q: string, term: string): boolean {
  const want = parseTerm(term);
  return !!want && atoms(tokens(q)).some((a) => a.text === want.text && a.not === want.not);
}

/** The `field:value` filters in the query, each written the way it applies (`NOT user:x`). */
export function fieldTerms(q: string): string[] {
  const seen = atoms(tokens(q))
    .filter((a) => !a.text.startsWith('"') && /^(?:\\.|[^:\\])+:/.test(a.text))
    .map((a) => (a.not ? `NOT ${a.text}` : a.text));
  return [...new Set(seen)];
}

/** The text each filter looks for, unescaped, for marking matches. Negated filters are left out: what they
 *  name is what the rows do not have. */
export function literals(q: string): string[] {
  return atoms(tokens(q)).filter((a) => !a.not).map((a) => {
    if (a.text.startsWith('"')) return a.text.slice(1, -1).replace(/\\"/g, '"');
    const value = a.text.replace(/^(?:\\.|[^:\\])+:(?=.)/, '');
    return value.replace(/^"([^]*)"$/, '$1').replace(/^[><=]+/, '').replace(/\\([^])/g, '$1');
  });
}

function join(toks: string[]): string {
  return toks.reduce((s, t, i) => s + (i && toks[i - 1] !== '(' && t !== ')' ? ' ' : '') + t, '');
}

/** Drop operators and parentheses that no longer hold anything. A dangling OR matters most: the backend
 *  reads `a OR` as "everything". */
function tidy(toks: string[]): string[] {
  const t = [...toks];
  for (let changed = true; changed;) {
    changed = false;
    for (let i = 0; i < t.length; i++) {
      const left = t[i - 1];
      const right = t[i + 1];
      const noRight = right === undefined || right === ')';
      const empty = (t[i] === '(' && right === ')') ? 2
        : (/^NOT$/i.test(t[i]!) && (noRight || /^(?:AND|OR)$/i.test(right!))) ? 1
        : (/^(?:AND|OR)$/i.test(t[i]!) && (noRight || left === undefined || left === '(' || /^(?:AND|OR)$/i.test(left))) ? 1 : 0;
      if (empty) {
        // the NOTs in front of emptied brackets go with them, or they would negate the next filter
        let from = i;
        while (empty === 2 && /^NOT$/i.test(t[from - 1] ?? '')) from--;
        t.splice(from, i - from + empty); changed = true; break;
      }
      if (t[i] === '(' && t[i + 2] === ')' && right !== '(' && !OPERATOR.test(right!) && !/^NOT$/i.test(left ?? '')) {
        t.splice(i, 3, right!); changed = true; break;
      }
    }
  }
  return t;
}

/** Take one filter out, whichever way it was written, and leave the rest meaning what it meant. */
export function removeTerm(q: string, term: string): string {
  const want = parseTerm(term);
  const toks = tokens(q);
  if (!want) return q;
  const keep = toks.map(() => true);
  for (const a of atoms(toks)) {
    if (a.text === want.text && a.not === want.not) keep.fill(false, a.from, a.to);
  }
  return keep.every(Boolean) ? q : join(tidy(toks.filter((_, i) => keep[i])));
}

/** Narrow the whole query by one filter. Its opposite is replaced (`user:x NOT user:x` matches nothing),
 *  and a query with an OR at its top level is wrapped, because AND binds tighter: without the brackets
 *  `a OR b c` only narrows `b`. */
export function appendTerm(q: string, term: string): string {
  if (hasTerm(q, term)) return q;
  const want = parseTerm(term);
  let base = (want ? removeTerm(q, want.not ? want.text : `NOT ${want.text}`) : q).trim();
  const toks = tokens(base);
  if (!toks.length) return term;
  if (OPERATOR.test(toks[toks.length - 1]!)) return `${base} ${term}`;
  let depth = 0;
  const topOr = toks.some((t) => {
    if (t === '(') depth++; else if (t === ')') depth--;
    return depth === 0 && /^OR$/i.test(t);
  });
  if (depth > 0) base += ')'.repeat(depth);
  return topOr ? `(${base}) ${term}` : `${base} ${term}`;
}
