"""Field facets over EVERY match, counted from the search index's columns.

Reading events costs up to a microsecond a field, so a facet over a million matches is counted from the
codes a column keeps per cell (`segment.Column`). A URL or session-id column has none, nor has a value too
rare for the dictionary: those are read from the events, newest first and up to a budget. A field that ran
into the budget is not `exact` - its values are then at least as common as stated, and so is their number.
How many events CARRY a field is always exact.
"""
from __future__ import annotations

import operator
from collections import Counter
from typing import Any, Iterable, Optional, Sequence

import numpy as np

from .search import _SEV_CODE, SearchIndex, View
from .segment import Column

FIXED = ("host", "user", "source", "file", "sev")
_MAY_BE_BLANK = ("host", "user")    # an event with no host does not carry the column
SAMPLES = 5
READ_CELLS = 300_000                # cells read from the events in one answer, cheapest fields first
READ_NEWEST = 20_000                # ...and of a field that does not fit in that


class Facet:
    __slots__ = ("name", "count", "values", "newest", "exact")

    def __init__(self, name: str) -> None:
        self.name = name
        self.count = 0
        self.values: dict[str, int] = {}
        self.newest: dict[str, int] = {}      # a few values -> the newest position each was seen at
        self.exact = True

    def add(self, values: Iterable[str], counts: Iterable[int]) -> None:
        mine = self.values
        for v, c in zip(values, counts):
            mine[v] = mine.get(v, 0) + c

    def seen(self, value: str, at: int) -> None:
        if value and at > self.newest.get(value, -1):
            self.newest[value] = at

    def read(self, values: Sequence[str], at: Sequence[int]) -> None:
        """Values as the events hold them, with their positions, ascending."""
        got = Counter(values)
        self.add(got, got.values())
        have: set[str] = set()
        for v, p in zip(reversed(values), reversed(at)):
            if v and v not in have:
                have.add(v)
                self.seen(v, p)
                if len(have) == SAMPLES:
                    break

    def sample(self) -> list[str]:
        """The first distinct values met going from the newest event back."""
        return sorted(self.newest, key=self.newest.__getitem__, reverse=True)[:SAMPLES]


def _last_seen(codes: np.ndarray, d: int, known: int) -> list[tuple[int, int]]:
    """(code, index of its last cell) of the codes below `d` met first from the end, `known` in all."""
    want = min(known, SAMPLES + 1)            # one more: the blank value is no sample
    size, n = 256, int(codes.shape[0])
    while True:
        lo = max(0, n - size)
        last = np.full(d + 1, -1, dtype=np.int64)
        last[codes[lo:]] = np.arange(lo, n)   # repeated codes: the last one stays
        hit = np.flatnonzero(last[:d] >= 0)
        if hit.shape[0] >= want or lo == 0:
            hit = hit[np.argsort(-last[hit])][:want]
            return list(zip(hit.tolist(), last[hit].tolist()))
        size *= 16


class _Part:
    """The matching rows of one segment."""

    def __init__(self, view: View, rows: np.ndarray) -> None:
        self.view, self.rows = view, rows
        seg = view.seg
        self.all = rows.shape[0] == seg.n
        self.per_schema = (np.asarray([rows.shape[0]]) if seg.schema_of is None else
                           np.bincount(seg.schema_of[rows], minlength=len(seg.schemas)))
        self.key = {name: k for k, name in enumerate(seg.keys)}
        self._cells: tuple[bytes, Any] = (b"", None)    # the last answer of `cells`: neighbours often share it

    def carrying(self, kid: int) -> int:
        return int(self.per_schema[self.view.seg.schemas_with()[kid]].sum())

    def cells(self, kid: int) -> tuple[Optional[np.ndarray], np.ndarray]:
        """(which cells of the column the matching rows hold, None for all of them, and those rows)."""
        ids = self.view.seg.schemas_with()[kid]
        was, got = self._cells
        if got is None or was != ids.tobytes():
            present = self.view.seg.schema_rows(ids)
            if present is None:
                got = (None if self.all else self.rows, self.rows)
            else:
                rows = self.rows[present[self.rows]]
                got = (None if self.all else (np.cumsum(present) - 1)[rows], rows)
            self._cells = (ids.tobytes(), got)
        return got


def _column(f: Facet, view: View, col: Column, cells: Optional[np.ndarray], rows: np.ndarray) -> np.ndarray:
    """Count one column into `f`. Returns the rows whose value only the event can tell."""
    none = rows[:0]
    if not col.coded:
        return rows
    if not rows.shape[0]:
        return none
    vals = col.values()
    if col.codes is None:
        if not col.d:
            return rows
        f.add(vals, [int(rows.shape[0])])
        f.seen(vals[0], int(view.positions(rows[-1:])[0]))
        return none
    codes = col.codes if cells is None else col.codes[cells]
    counts = col.cell_counts() if cells is None else np.bincount(codes, minlength=col.d + 1)[:col.d]
    held = np.flatnonzero(counts)
    if held.shape[0] == col.d:
        f.add(vals, counts.tolist())
    else:
        f.add([vals[i] for i in held.tolist()], counts[held].tolist())
    for code, i in _last_seen(codes, col.d, int(held.shape[0])):
        f.seen(vals[code], int(view.positions(rows[i:i + 1])[0]))
    return rows[codes == col.d] if col.rare else none


def _values(events: Sequence[Any], name: str, at: list[int]) -> list[str]:
    if name in FIXED:
        return list(map(operator.attrgetter(name), map(events.__getitem__, at)))
    return [events[p].fields.get(name, "") for p in at]


def count(events: Sequence[Any], pos: np.ndarray, idx: SearchIndex, limit: int) -> tuple[list[Facet], int]:
    """The `limit` most carried fields of the events at `pos` (ascending), and how many fields there are."""
    parts: list[_Part] = []
    loose = [pos[np.searchsorted(pos, idx.n):]]         # events the index does not describe (any more)
    mark: Optional[np.ndarray] = None
    for view in idx.views:
        if view.pos is None:
            a, b = np.searchsorted(pos, (view.start, view.start + view.seg.n))
            rows = pos[a:b] - view.start
        else:
            if mark is None:
                mark = np.zeros(idx.n, dtype=bool)
                mark[pos[:np.searchsorted(pos, idx.n)]] = True
            rows = np.flatnonzero(mark[view.pos])
        if view.patch_rows is not None:
            old = np.isin(rows, view.patch_rows)
            loose.append(view.positions(rows[old]).astype(np.int64))
            rows = rows[~old]
        if rows.shape[0]:
            parts.append(_Part(view, rows))

    facets: dict[str, Facet] = {name: Facet(name) for name in FIXED}
    held: dict[str, tuple[list[str], list[int]]] = {}
    for p in np.sort(np.concatenate(loose)).tolist():
        for k, v in events[p].fields.items():
            vals, at = held.setdefault(k, ([], []))
            vals.append(v)
            at.append(p)
    for k, (vals, at) in held.items():
        if k not in FIXED:                              # a parser field named like a fixed column is that column
            facets[k] = f = Facet(k)
            f.count = len(vals)
            f.read(vals, at)
    for part in parts:
        for name, kid in part.key.items():
            n = part.carrying(kid)
            if n and name not in FIXED:
                facets.setdefault(name, Facet(name)).count += n

    unread: dict[str, list[np.ndarray]] = {}

    def settle(room: Optional[int]) -> None:
        """Read the cells that have no code; `room` of them, or all when that is None."""
        todo = [(name, [a for a in at if a.shape[0]]) for name, at in unread.items()]
        for name, chunks in sorted(todo, key=lambda t: sum(a.shape[0] for a in t[1])):
            if not chunks:
                continue
            f = facets[name]
            at = np.sort(np.concatenate(chunks)) if len(chunks) > 1 else chunks[0]
            if room is not None:
                if at.shape[0] > max(room, READ_NEWEST):
                    at, f.exact = at[-READ_NEWEST:], False
                room -= at.shape[0]
            where = at.tolist()
            f.read(_values(events, name, where), where)
        unread.clear()

    outside = np.sort(np.concatenate(loose))
    for name in FIXED[:-1]:
        f = facets[name]
        f.count = int(pos.shape[0])
        unread[name] = [outside] + [p.view.positions(_column(f, p.view, p.view.seg.attrs[name],
                                                             None if p.all else p.rows, p.rows)) for p in parts]
    sev = facets["sev"]
    sev.count = int(pos.shape[0])
    inside = pos[:np.searchsorted(pos, idx.n)]
    names, codes = list(_SEV_CODE), idx.sev[inside]
    known = np.bincount(codes, minlength=len(names) + 1)[:len(names)]
    sev.add(names, known.tolist())
    sev.values = {v: c for v, c in sev.values.items() if c}
    for code, i in _last_seen(np.minimum(codes, len(names)), len(names), int(np.count_nonzero(known))):
        sev.seen(names[code], int(inside[i]))
    unread["sev"] = [inside[codes >= len(names)], pos[inside.shape[0]:]]
    settle(None)                                         # attributes: cheap to read, and the blanks must be known
    for name in _MAY_BE_BLANK:
        facets[name].count -= facets[name].values.get("", 0)

    found = sorted((f for f in facets.values() if f.count), key=lambda f: (-f.count, f.name))
    for f in found[:limit]:
        for p in parts if f.name not in FIXED else ():
            kid = p.key.get(f.name)
            if kid is not None:
                cells, rows = p.cells(kid)
                unread.setdefault(f.name, []).append(
                    p.view.positions(_column(f, p.view, p.view.seg.cols[kid], cells, rows)))
    settle(READ_CELLS)
    for f in found[:limit]:
        f.values.pop("", None)
    return found[:limit], len(found)
