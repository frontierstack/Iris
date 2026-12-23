"""One source's events, packed for search. `search.py` combines segments; this module builds them.

A segment is columnar. Text already in the raw line is not stored a second time:

* `raw` is every line, folded (`query.fold`), NUL-separated.
* A field, host, user, entity... becomes a DICTIONARY plus one small code per cell. A `field:value`
  query runs the real comparison once per distinct value and looks the answer up per row, so it is
  exact without reading a single event.
* A column with too many distinct values (URLs, session ids) keeps no codes; those cells are found
  through the text and confirmed against the event.
* `extra` holds the few cells whose text is NOT in their raw line and that no dictionary covers.
  Without it, free text would miss them.

What a segment holds never changes after it is built. Severity and detections are not in it: they
move with every detection pass, so the search index keeps them beside it, per row.
"""
from __future__ import annotations

import operator
import threading
import unicodedata
import zlib
from collections import defaultdict
from itertools import chain, compress, count, islice, repeat
from typing import Any, Callable, Iterable, Optional, Sequence

import numpy as np

from . import cold
from .models import _MSG_DERIVE_LEN
from .query import fold

CHUNK_ROWS = 8_192              # rows packed at a time, sized so their strings stay in cache
_CHUNK_BYTES = 64 << 20         # ...unless the lines are huge, when a chunk is cut smaller
_ZIP_MIN = 48                   # rows sharing a key set before transposing them beats going row by row
_ENC = "surrogatepass"          # a lone surrogate must not become "?": that would match a real "?"

# When a column is worth coding. Its dictionary costs the text of every distinct value and each cell
# costs a code, so a value seen once saves nothing. Budgets are bytes of dictionary per CELL.
_DICT_BUDGET = 2.0
_ENT_DICT_BUDGET = 4.0
_DICT_FREE = 4_096              # a dictionary smaller than this (bytes) is always worth it
_RARE_MAX = 0.2                 # share of cells that may stay uncoded before the codes are dropped
_NEW_MAX = 131_072              # new values collected before the ones seen once are let go again
_KNOWN_MAX = 1_000_000          # values a column may remember at all while it is being built
_MOSTLY_NEW = 0.5               # a column whose first cells are mostly distinct is not coded

ATTRS = ("source", "file", "host", "user", "msg")
_AT = {"raw": 0, "msg": 1, "host": 2, "user": 3, "source": 4, "file": 5, "id": 6, "fields": 7, "entities": 8}


def _uint(n: int) -> Any:
    """The smallest unsigned dtype holding 0..n."""
    return np.uint8 if n < 256 else np.uint16 if n < 65_536 else np.uint32


def flagged(codes: np.ndarray, flags: np.ndarray) -> np.ndarray:
    """`flags[codes]` for a bool per code. Comparing against a few codes is ~10x faster than a gather."""
    hits = np.flatnonzero(flags)
    if hits.shape[0] > 6:
        return flags[codes]
    out = np.zeros(codes.shape[0], dtype=bool)
    for h in hits.tolist():
        out |= codes == codes.dtype.type(h)
    return out


# ------------------------------------------------------------------------------------------- text
class Text:
    """Folded strings in blocks. Entry `i` belongs to row `rows[i]`, or to row `i` when that is None."""

    __slots__ = ("bufs", "offs", "first", "n", "rows", "hist", "dev")

    def __init__(self, bufs: list, offs: list, rows: Optional[np.ndarray] = None) -> None:
        self.bufs: list[np.ndarray] = bufs
        self.offs: list[np.ndarray] = offs            # uint32, one more than the block's entries
        counts = [int(o.shape[0]) - 1 for o in offs]
        self.first = [0] + np.cumsum(counts, dtype=np.int64).tolist() if counts else [0]
        self.n = int(self.first[-1])
        self.rows = rows
        self.dev: Any = None                          # (text, offsets) on the GPU, set by search.py
        # Which byte is rarest decides where a scan starts. A sample is enough: it only affects speed.
        self.hist = np.ones(256, dtype=np.int64)
        for b in bufs:
            self.hist += np.bincount(b[::16], minlength=256)

    @property
    def ascii(self) -> bool:
        return all(int(b.max(initial=0)) < 128 for b in self.bufs)

    @property
    def text_bytes(self) -> int:
        return sum(int(b.nbytes) for b in self.bufs)

    @property
    def nbytes(self) -> int:
        return (self.text_bytes + sum(int(o.nbytes) for o in self.offs)
                + (0 if self.rows is None else int(self.rows.nbytes)))


def _fold_block(rows: Sequence[str]) -> tuple[np.ndarray, np.ndarray]:
    """(bytes, offsets) of `fold(row)` for every row, each followed by a NUL."""
    n = len(rows)
    offs = np.zeros(n + 1, dtype=np.int64)
    joined = "\x00".join(rows) + "\x00"
    if joined.isascii():
        lens = np.fromiter(map(len, rows), dtype=np.int64, count=n)
        blob = joined.lower().encode("ascii")
    else:
        # row by row: lower() and NFC both look at neighbouring characters
        enc = [fold(r).encode("utf-8", _ENC) for r in rows]
        lens = np.fromiter(map(len, enc), dtype=np.int64, count=n)
        blob = b"\x00".join(enc) + b"\x00"
    np.cumsum(lens + 1, out=offs[1:])
    return np.frombuffer(blob, dtype=np.uint8), offs.astype(np.uint32)


# ---------------------------------------------------------------------------------------- columns
class Column:
    """The values of one field (or attribute, or the entity list), one code per cell in row order.

    `codes[i]` indexes the dictionary; `d` (one past the end) marks a RARE cell whose value is not in
    it. `codes` is None when every cell holds the same single value, and also when `coded` is False,
    i.e. the column keeps no dictionary at all.
    """

    __slots__ = ("d", "blob", "codes", "cells", "rare", "coded", "in_text", "ascii", "counts", "distinct",
                 "_low")

    def __init__(self, d: int, blob: bytes, codes: Optional[np.ndarray], cells: int, rare: int,
                 coded: bool, in_text: bool, distinct: int) -> None:
        self.d = d
        self.blob = blob
        self.codes = codes
        self.cells = cells
        self.rare = rare
        self.coded = coded
        self.in_text = in_text        # free text finds every one of these cells without the dictionary
        self.ascii = blob.isascii()
        self.distinct = distinct      # -1: not known (some values were let go while it was built)
        self.counts: Optional[np.ndarray] = None
        self._low: Optional[list[str]] = None

    @property
    def nbytes(self) -> int:
        return len(self.blob) + (0 if self.codes is None else int(self.codes.nbytes))

    def values(self) -> list[str]:
        """The dictionary, original spelling. No value in it holds a NUL (see `_Builder.finish`)."""
        return self.blob.decode("utf-8", _ENC).split("\x00") if self.d else []

    def folded(self) -> list[str]:
        if self._low is not None:
            return self._low
        if self.ascii:
            low = self.blob.lower().decode("ascii").split("\x00") if self.d else []
        else:
            low = [fold(v) for v in self.values()]
        if self.d <= 2048:
            self._low = low
        return low

    def cell_counts(self) -> np.ndarray:
        """How many cells hold each dictionary value."""
        if self.counts is None:
            if self.codes is None:
                self.counts = np.asarray([self.cells] if self.d else [], dtype=np.int64)
            else:
                self.counts = np.bincount(self.codes, minlength=self.d + 1)[:self.d]
        return self.counts


class _Builder:
    """Codes a column chunk by chunk. Code 0 is a RARE cell; the dictionary's values start at 1.

    Memory is bounded: once `_NEW_MAX` new values have been met, those seen only once are forgotten
    and their cells become rare.
    """

    __slots__ = ("d", "parts", "cells", "coded", "bad", "keep_rare", "base", "recent")

    def __init__(self, keep_rare: bool = False) -> None:
        self.d: dict[str, int] = defaultdict(count(1).__next__)
        self.parts: list[np.ndarray] = []
        self.cells = 0
        self.coded = True
        self.bad: list[int] = []      # chunks with a cell that is not literally inside its raw line
        self.keep_rare = keep_rare    # keep the codes however many cells are rare
        self.base = 0                 # values up to here survived a `_forget`
        self.recent = 0               # parts before this one hold no newer value

    def add(self, vals: Sequence[str], order: Optional[np.ndarray] = None) -> None:
        n = len(vals)
        self.cells += n
        if not self.coded or not n:
            return
        codes = np.fromiter(map(self.d.__getitem__, vals), dtype=np.uint32, count=n)
        self.parts.append(codes if order is None else codes[order])
        new = len(self.d) - self.base
        if new > _NEW_MAX:
            self._forget()
        elif not self.keep_rare and self.cells <= 4 * CHUNK_ROWS and new > 2048 and new > n * _MOSTLY_NEW:
            if new > self.cells * _MOSTLY_NEW:
                self._drop()

    def _drop(self) -> None:
        self.coded, self.d, self.parts = False, {}, []

    def _forget(self) -> None:
        codes = np.concatenate(self.parts[self.recent:])
        seen = np.bincount(codes, minlength=len(self.d) + 1)
        keep = seen > 1
        keep[:self.base + 1] = True
        if int(keep.sum()) > _KNOWN_MAX:
            keep[self.base + 1:] = False
        lut = np.where(keep, np.cumsum(keep) - 1, 0).astype(np.uint32)
        self.parts[self.recent:] = [lut[codes]]
        kept = {v: int(c) for v, c in zip(self.d, lut[1:].tolist()) if c}
        self.d = defaultdict(count(len(kept) + 1).__next__, kept)
        self.base, self.recent = len(kept), len(self.parts)
        if not self.keep_rare:
            rare = sum(int(p.shape[0]) - int(np.count_nonzero(p)) for p in self.parts)
            if rare > 2 * _RARE_MAX * self.cells:
                self._drop()

    def finish(self, budget: float = _DICT_BUDGET) -> Column:
        gone = Column(0, b"", None, self.cells, self.cells, False, not self.bad, -1)
        if not self.coded:
            return gone
        vals = list(self.d)
        exact = self.base == 0        # nothing was forgotten, so the number of values is known
        self.d = {}
        codes = np.concatenate(self.parts) if self.parts else np.zeros(0, dtype=np.uint32)
        self.parts = []
        total = len(vals)
        counts = np.bincount(codes, minlength=total + 1)
        repeats = counts > 1
        repeats[0] = False
        room = max(_DICT_FREE, int(self.cells * budget))
        gone.distinct = total if exact else -1
        size = sum(map(len, vals)) + total
        if size > room and not self.keep_rare and int(counts[repeats].sum()) < (1 - _RARE_MAX) * self.cells:
            return gone
        # NUL separates the dictionary's values, so one that holds a NUL cannot go in it.
        keep = np.ones(total + 1, dtype=bool)
        keep[0] = False
        if "\x00" in "".join(vals):
            keep[1:] = np.fromiter(("\x00" not in v for v in vals), dtype=bool, count=total)
        if size > room:
            # Keep the values that repeat, most frequent first, as far as the budget goes.
            lens = np.zeros(total + 1, dtype=np.int64)
            lens[1:] = np.fromiter(map(len, vals), dtype=np.int64, count=total) + 1
            order = np.argsort(-counts, kind="stable")
            order = order[keep[order] & repeats[order]]
            order = order[np.cumsum(lens[order]) <= room]
            keep[:] = False
            keep[order] = True
        kept = int(keep.sum())
        rare = self.cells - int(counts[keep].sum())
        if rare > self.cells * _RARE_MAX and not self.keep_rare:
            return gone
        blob = "\x00".join([v for v, k in zip(vals, keep[1:].tolist()) if k]).encode("utf-8", _ENC)
        out = None
        if self.cells and not (kept == 1 and not rare):
            lut = np.full(total + 1, kept, dtype=_uint(kept))
            lut[keep] = np.arange(kept)
            out = lut[codes]
        return Column(kept, blob, out, self.cells, rare, True, not self.bad, gone.distinct)


# ---------------------------------------------------------------------------------------- segment
_uids = count(1)


class Segment:
    """Everything a query needs to know about one source's events except severity and detections."""

    def __init__(self, sid: str, n: int) -> None:
        self.uid = next(_uids)                        # never reused: what cached row masks are keyed by
        self.sid = sid
        self.n = n
        self.raw: Text = Text([], [])
        self.extra: Optional[Text] = None
        self.id_prefix = ""
        self.id_num: Optional[np.ndarray] = None      # ids are `prefix + hex(number)`; None = in `extra`
        self.keys: list[str] = []                     # every field name, original spelling
        self.schemas: list[tuple[int, ...]] = []      # key ids in the event's own order
        self.schema_of: Optional[np.ndarray] = None   # per row; None when there is one schema
        self.cols: list[Column] = []                  # parallel to `keys`
        self.attrs: dict[str, Column] = {}
        self.has_msg: Optional[np.ndarray] = None     # rows whose msg is their own; None = all or none
        self.ents: Column = Column(0, b"", None, 0, 0, True, True, 0)
        self.ent_off: Optional[np.ndarray] = None     # row -> first entity; None when all have `ent_k`
        self.ent_k = 0
        self.ascii = True                             # every string in it is plain ASCII
        self.short = True                             # no line is longer than the message cut from it
        self.sums: Optional[np.ndarray] = None        # per-row content checksum, only while saving
        self._with: Optional[list[np.ndarray]] = None
        self._lock = threading.Lock()

    @property
    def nbytes(self) -> int:
        total = self.raw.nbytes + (self.extra.nbytes if self.extra else 0)
        for a in (self.id_num, self.schema_of, self.has_msg, self.ent_off):
            total += 0 if a is None else int(a.nbytes)
        total += sum(c.nbytes for c in self.cols) + sum(c.nbytes for c in self.attrs.values())
        return total + self.ents.nbytes

    # ---- which rows carry a key
    def schemas_with(self) -> list[np.ndarray]:
        """Schema ids per key id."""
        with self._lock:
            if self._with is None:
                got: list[list[int]] = [[] for _ in self.keys]
                for s, ks in enumerate(self.schemas):
                    for k in ks:
                        got[k].append(s)
                self._with = [np.asarray(g, dtype=np.int64) for g in got]
            return self._with

    def schema_rows(self, ids: np.ndarray) -> Optional[np.ndarray]:
        """Mask of the rows whose schema is one of `ids`, or None when that is every row."""
        if ids.shape[0] == len(self.schemas):
            return None
        if self.schema_of is None:
            return np.zeros(self.n, dtype=bool)
        lut = np.zeros(len(self.schemas), dtype=bool)
        lut[ids] = True
        return flagged(self.schema_of, lut)

    # ---- a column's answers, per row
    def cell_mask(self, col: Column, hits: np.ndarray, present: Optional[np.ndarray]) -> np.ndarray:
        """Rows whose cell of `col` holds a value flagged in `hits` (one flag per code, rare last).
        `present` is the rows that have a cell at all, None for every row."""
        cells = np.full(col.cells, bool(hits[0])) if col.codes is None else flagged(col.codes, hits)
        if present is None:
            return cells
        out = np.zeros(self.n, dtype=bool)
        out[present] = cells
        return out

    def ent_rows(self, hits: np.ndarray) -> np.ndarray:
        """Rows with at least one entity whose code is flagged in `hits`."""
        c = self.ents
        if not c.cells:
            return np.zeros(self.n, dtype=bool)
        cells = np.full(c.cells, bool(hits[0])) if c.codes is None else flagged(c.codes, hits)
        if self.ent_off is None:
            return cells.reshape(self.n, self.ent_k).any(axis=1)
        out = np.zeros(self.n, dtype=bool)
        at = np.flatnonzero(cells)
        if at.shape[0]:
            out[np.searchsorted(self.ent_off, at.astype(self.ent_off.dtype), side="right") - 1] = True
        return out


def _ids(ids: Sequence[str], sid: str) -> tuple[str, Optional[np.ndarray]]:
    """Ids of the form `prefix + hex` as (prefix, numbers), or ("", None) when any is something else.

    Store ids are `e<hex>` or `l<source><hex>`: as numbers they cost 4 bytes instead of up to 15.
    """
    for pre in ("l" + sid, "e"):
        if ids and ids[0].startswith(pre):
            cut = len(pre)
            try:
                nums = [int(x[cut:], 16) for x in ids]
            except ValueError:
                continue
            # int() also reads 'FF', '0f' and '1_0', so only an exact round trip counts
            if max(nums) < 1 << 32 and [f"{pre}{v:x}" for v in nums] == list(ids):
                return pre, np.asarray(nums, dtype=np.uint32)
    return "", None


def _checksums(raws: Sequence[str], fields: Sequence[dict], ents: Sequence[list], attrs: Iterable[tuple],
               keysum: np.ndarray) -> np.ndarray:
    """A CRC per row over everything the segment holds about it (see `index_store`)."""
    n = len(raws)

    def enc(strings: Iterable[str]) -> Iterable[bytes]:
        return map(str.encode, strings, repeat("utf-8"), repeat(_ENC))

    c: Iterable[int] = map(zlib.crc32, enc(raws))
    c = map(zlib.crc32, enc(map("\x1f".join, map(dict.values, fields))), c)
    c = map(zlib.crc32, enc(map("\x1f".join, ents)), c)
    c = map(zlib.crc32, enc(map("\x1f".join, attrs)), c)
    return np.fromiter(c, dtype=np.uint32, count=n) ^ keysum


def _chunks(events: Sequence[Any], n: int) -> Iterable[tuple[int, int, list[list]]]:
    """(first row, rows, one list per name in `_AT`), cut smaller where the lines are huge."""
    for at in range(0, n, CHUNK_ROWS):
        got = cold.columns(events[at:min(n, at + CHUNK_ROWS)])
        k = len(got[0])
        if sum(map(len, got[0])) <= _CHUNK_BYTES:
            yield at, k, got
            continue
        size = np.cumsum(np.fromiter(map(len, got[0]), dtype=np.int64, count=k))
        start = 0
        while start < k:
            base = int(size[start - 1]) if start else 0
            stop = max(start + 1, int(np.searchsorted(size, base + _CHUNK_BYTES, side="right")))
            yield at + start, stop - start, [g[start:stop] for g in got]
            start = stop


def pack(events: Sequence[Any], sid: str, tick: Optional[Callable[[int], None]] = None,
         sums: bool = False) -> Segment:
    """Pack one source's events, in the order given.

    `sums=True` also leaves a content checksum per row on `Segment.sums`, which the saved copy needs.
    """
    n = len(events)
    seg = Segment(sid, n)
    contains = operator.contains
    bufs: list[np.ndarray] = []
    offs: list[np.ndarray] = []
    key_id: dict[str, int] = {}
    schema_id: dict[tuple, int] = defaultdict(count().__next__)
    key_sums: list[int] = []
    schema_parts: list[np.ndarray] = []
    fields_of: list[_Builder] = []
    attrs = {a: _Builder() for a in ATTRS}
    ents = _Builder(keep_rare=True)
    ent_counts: list[np.ndarray] = []
    msg_parts: list[np.ndarray] = []
    ids: list[str] = []
    sum_parts: list[np.ndarray] = []
    odd: list[int] = []               # chunks with a line that is not ASCII

    for at, k, (raws, msgs, hosts, users, sources, files, eids, fields, entities) in _chunks(events, n):
        buf, off = _fold_block(raws)
        bufs.append(buf)
        offs.append(off)
        # "the value is in the line" only implies "the folded value is in the folded line" for ASCII
        plain = int(buf.max(initial=0)) < 128
        if not plain:
            odd.append(at)
        if seg.short and max(map(len, raws)) > _MSG_DERIVE_LEN:
            seg.short = False
        ids.extend(eids)

        # --- fields, grouped by key set
        codes = np.fromiter(map(schema_id.__getitem__, map(tuple, fields)), dtype=np.uint32, count=k)
        for ks in islice(schema_id, len(seg.schemas), None):
            for name in ks:
                if name not in key_id:
                    key_id[name] = len(key_id)
                    fields_of.append(_Builder())
            seg.schemas.append(tuple(key_id[name] for name in ks))
            key_sums.append(zlib.crc32("\x1f".join(ks).encode("utf-8", _ENC)))
        schema_parts.append(codes)
        cells: dict[int, tuple[list, list]] = {}      # key id -> (row numbers, values)
        order = np.argsort(codes, kind="stable")
        ranked = codes[order]
        cuts = [0, *(np.flatnonzero(ranked[1:] != ranked[:-1]) + 1).tolist(), k]
        for a, z in zip(cuts, cuts[1:]):
            kids = seg.schemas[int(ranked[a])]
            if not kids:
                continue
            if z - a == k:
                rows, lines, some = range(k), raws, fields
            else:
                rows = order[a:z].tolist()
                lines, some = [raws[i] for i in rows], [fields[i] for i in rows]
            if z - a < _ZIP_MIN:
                for i, line, f in zip(rows, lines, some):
                    for kid, v in zip(kids, f.values()):
                        rr, vv = cells.setdefault(kid, ([], []))
                        rr.append(i)
                        vv.append(v)
                        if not (plain and v in line):
                            _mark(fields_of[kid], at)
                continue
            # A delimited row usually holds its cells side by side, so one test covers all of them.
            whole = plain and _side_by_side(lines, some)
            for kid, vals in zip(kids, zip(*map(dict.values, some))):
                rr, vv = cells.setdefault(kid, ([], []))
                rr.extend(rows)
                vv.extend(vals)
                if not whole and not (plain and all(map(contains, lines, vals))):
                    _mark(fields_of[kid], at)
        for kid, (rr, vv) in cells.items():
            fields_of[kid].add(vv, None if len(cuts) == 2 else np.argsort(np.asarray(rr), kind="stable"))
        cells = {}

        # --- attributes and entities
        own = np.fromiter((m is not None for m in msgs), dtype=bool, count=k)
        msg_parts.append(own)
        said = own.tolist()
        for name, vals, lines in (("source", sources, raws), ("file", files, raws), ("host", hosts, raws),
                                  ("user", users, raws), ("msg", list(compress(msgs, said)),
                                                          list(compress(raws, said)))):
            attrs[name].add(vals)
            if not (plain and all(map(contains, lines, vals))):
                _mark(attrs[name], at)
        counts = np.fromiter(map(len, entities), dtype=np.uint32, count=k)
        ent_counts.append(counts)
        flat = list(chain.from_iterable(entities))
        ents.add(flat)
        if flat and not (plain and all(map(contains, chain.from_iterable(map(repeat, raws, counts.tolist())),
                                           flat))):
            _mark(ents, at)

        if sums:
            rest = zip(hosts, users, sources, files, eids, ["\x00" if m is None else m for m in msgs])
            sum_parts.append(_checksums(raws, fields, entities, rest,
                                        np.asarray(key_sums, dtype=np.uint32)[codes]))
        if tick is not None:
            tick(at + k)

    seg.raw = Text(bufs, offs)
    seg.keys = list(key_id)
    schema_of = np.concatenate(schema_parts) if schema_parts else np.zeros(0, dtype=np.uint32)
    if len(seg.schemas) > 1:
        seg.schema_of = schema_of.astype(_uint(len(seg.schemas)))
    # Cells that are neither in their raw line nor named by a dictionary go to `extra`.
    spill: dict[Any, list[int]] = {}

    def done(b: _Builder, name: Any, **kw: Any) -> Column:
        col = b.finish(**kw)
        if b.bad and (not col.coded or col.rare):
            spill[name] = b.bad
            col.in_text = True
        return col

    seg.cols = [done(b, kid) for kid, b in enumerate(fields_of)]
    seg.attrs = {name: done(b, name) for name, b in attrs.items()}
    seg.ents = done(ents, "entities", budget=_ENT_DICT_BUDGET)
    own = np.concatenate(msg_parts) if msg_parts else np.zeros(0, dtype=bool)
    if own.any() and not own.all():
        seg.has_msg = own
    counts = np.concatenate(ent_counts) if ent_counts else np.zeros(0, dtype=np.uint32)
    if not n or int(counts.min()) == int(counts.max()):
        seg.ent_k = int(counts[0]) if n else 0
    else:
        total = np.zeros(n + 1, dtype=np.int64)
        np.cumsum(counts, out=total[1:])
        seg.ent_off = total.astype(np.uint32) if total[-1] < 1 << 32 else total
    known = cold.numbers(events)
    if known is not None and int(known[1].max()) < 1 << 32:
        seg.id_prefix, seg.id_num = known[0], known[1].astype(np.uint32)
    else:
        seg.id_prefix, seg.id_num = _ids(ids, sid)
    if n and seg.id_num is None:
        spill["id"] = []
    if odd and not own.all():
        spill["derived"] = odd
    if spill:
        seg.extra = _extra(seg, events, spill)
    seg.ascii = not odd and (seg.extra is None or seg.extra.ascii)
    if sums:
        seg.sums = np.concatenate(sum_parts) if sum_parts else np.zeros(0, dtype=np.uint32)
    return seg


def _mark(b: _Builder, chunk: int) -> None:
    if not b.bad or b.bad[-1] != chunk:
        b.bad.append(chunk)


def _side_by_side(lines: Sequence[str], fields: Sequence[dict]) -> bool:
    """Every row's values, joined with one separator, are literally in its line."""
    first = list(fields[0].values())
    for sep in (",", "\t", ";", "|", " "):
        if sep.join(first) in lines[0]:
            return all(map(operator.contains, lines, map(sep.join, map(dict.values, fields))))
    return False


def _folded(texts: Sequence[str]) -> list[str]:
    """`fold` of each."""
    low = list(map(str.lower, texts))
    if "".join(low).isascii():
        return low
    return [s if s.isascii() else unicodedata.normalize("NFC", s) for s in low]


def _extra(seg: Segment, events: Sequence[Any], spill: dict[Any, list[int]]) -> Optional[Text]:
    """The text of the cells `spill` names (column -> the chunks to look at), one entry per row."""
    todo = {at for chunks in spill.values() for at in chunks}
    everywhere = "id" in spill
    kids = {k for k in spill if isinstance(k, int)}
    named = [_AT[k] for k in ("source", "file", "host", "user", "msg") if k in spill]
    bufs: list[np.ndarray] = []
    offs: list[np.ndarray] = []
    rows: list[int] = []
    slots = {}                       # schema -> where the wanted fields sit in it
    for ks in seg.schemas if kids else ():
        slots[tuple(seg.keys[k] for k in ks)] = [i for i, k in enumerate(ks) if k in kids]
    for at, folded, off in zip(seg.raw.first, seg.raw.bufs, seg.raw.offs):
        if not everywhere and at not in todo:
            continue
        k = int(off.shape[0]) - 1
        lines = folded.tobytes().decode("utf-8", _ENC).split("\x00")
        lines.pop()
        whole = len(lines) == k                                # else a line has a NUL in it
        got = cold.columns(events[at:at + k], raw="derived" in spill or not whole, ids=everywhere,
                           rest=not spill.keys().isdisjoint(("msg", "entities", "derived")))
        if not whole:
            lines = _folded(got[0])
        out: dict[int, Any] = {}                               # row -> its text, or a list of them

        def missing(where: Sequence[int], vals: list[str]) -> tuple[list[int], list[str]]:
            held = lines if type(where) is range else map(lines.__getitem__, where)
            gone = [not x for x in map(operator.contains, held, vals)]
            return list(compress(where, gone)), list(compress(vals, gone))

        def add(where: Sequence[int], vals: list[str]) -> None:
            each = type(where) is range
            where, vals = missing(where, vals)                 # what a folded line holds is folded itself
            where, vals = missing(where, _folded(vals))
            if each and not out:
                out.update(zip(where, vals))
                return
            for i, v in zip(where, vals):
                have = out.get(i)
                if have is None:
                    out[i] = v
                elif type(have) is str:
                    if v != have:
                        out[i] = [have, v]
                elif v not in have:
                    have.append(v)

        for j in named:
            add(range(k), [v or "" for v in got[j]])
        if kids:
            want = list(map(slots.__getitem__, map(tuple, got[7])))
            where, vals = [], []
            for i, w, f in zip(count(), want, got[7]):
                if w:
                    where += [i] * len(w)
                    vals += map(list(f.values()).__getitem__, w)
            add(where, vals)
        if "entities" in spill:
            add(list(chain.from_iterable(map(repeat, range(k), map(len, got[8])))), list(chain.from_iterable(got[8])))
        if "derived" in spill:                       # what `Event.msg` answers: the cut can change the fold
            some = [i for i, m, line in zip(count(), got[1], got[0]) if m is None and not line.isascii()]
            add(some, [got[0][i][:_MSG_DERIVE_LEN] for i in some])
        if everywhere:
            for i, eid in enumerate(_folded(got[6])):
                have = out.get(i)
                out[i] = eid if have is None else [have, eid] if type(have) is str else [*have, eid]
        if out:
            has = sorted(out)
            rows.extend(at + i for i in has)
            b, o = _fold_block([v if type(v) is str else "\x1e".join(v) for v in map(out.__getitem__, has)])
            bufs.append(b)
            offs.append(o)
    if not rows:
        return None
    return Text(bufs, offs, None if len(rows) == len(events) else np.asarray(rows, dtype=np.uint32))


def checksums(events: Sequence[Any]) -> np.ndarray:
    """`Segment.sums` for events that are not being packed: does a saved segment still describe them?"""
    out: list[np.ndarray] = []
    known: dict[tuple, int] = defaultdict(count().__next__)
    key_sums: list[int] = []
    for _at, k, (raws, msgs, hosts, users, sources, files, eids, fields, entities) in _chunks(events, len(events)):
        codes = np.fromiter(map(known.__getitem__, map(tuple, fields)), dtype=np.uint32, count=k)
        key_sums.extend(zlib.crc32("\x1f".join(ks).encode("utf-8", _ENC))
                        for ks in islice(known, len(key_sums), None))
        rest = zip(hosts, users, sources, files, eids, ["\x00" if m is None else m for m in msgs])
        out.append(_checksums(raws, fields, entities, rest, np.asarray(key_sums, dtype=np.uint32)[codes]))
    return np.concatenate(out) if out else np.zeros(0, dtype=np.uint32)
