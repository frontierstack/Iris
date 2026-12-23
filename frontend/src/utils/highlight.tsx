import type { ReactNode } from 'react';
import { literals } from './dsl';

/** The text a query looks for, so results can mark what matched. A one-character fragment or a bare
 *  wildcard would mark half the row, so those are left out. */
export function queryTerms(q: string): string[] {
  const out = literals(q).map((v) => v.replace(/\*/g, '').trim()).filter((v) => v.length > 1);
  // longest first so "failed password" wins over "failed" when both are present
  return [...new Set(out)].sort((a, b) => b.length - a.length);
}

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** Wrap every occurrence of `terms` in <mark>. Case-insensitive; returns the plain string when nothing matches. */
export function highlight(text: string, terms: string[]): ReactNode {
  if (!text || !terms.length) return text;
  let re: RegExp;
  try {
    re = new RegExp(`(${terms.map(escapeRe).join('|')})`, 'gi');
  } catch {
    return text;
  }
  const parts = text.split(re);
  if (parts.length === 1) return text;
  const lower = new Set(terms.map((t) => t.toLowerCase()));
  return parts.map((part, i) =>
    lower.has(part.toLowerCase()) ? <mark key={i} className="hl">{part}</mark> : part,
  );
}
