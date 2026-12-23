"""The event pool's parallel structures, and the only operations that change them.

The pool is a list of events in `sort_events` order, a float64 array of their epochs, and an id -> position
index. All three are REPLACED by a change, never mutated: readers hold them without a lock.

A merge or a removal costs what arrived or left plus a memory copy of the rest - a list of pointers and two
flat arrays - never a Python-level walk of the events that did not move.
"""
from __future__ import annotations

import operator
from bisect import bisect_left, bisect_right
from calendar import timegm
from collections.abc import Mapping
from datetime import datetime, timezone
from itertools import compress, repeat
from typing import Any, Iterable, Iterator, Optional

import numpy as np

_TS = operator.attrgetter("ts")
_ID = operator.attrgetter("id")
_SID = operator.attrgetter("sourceId")
_DETECTIONS = operator.attrgetter("detections")


# ---------------------------------------------------------------------- order and time
def sort_events(events: list) -> list:
    """The pool's order: by timestamp STRING, unstamped events last, ties in arrival order.

    Exactly `sorted(events, key=ts_key)`. Order decides ids on every path that assigns them, so it may not
    change; strings and not epochs because a pool that mixes precisions would otherwise be reordered.
    """
    stamped = [e for e in events if e.ts]
    if len(stamped) != len(events):
        blank = [e for e in events if not e.ts]
        stamped.sort(key=_TS)
        stamped.extend(blank)
        return stamped
    stamped.sort(key=_TS)
    return stamped


def iso_to_epoch(s: str) -> float:
    """Epoch seconds from the one format Iris stores (`to_iso`). Sliced by hand: strptime is ~5x slower."""
    if not s:
        return float("inf")   # unknown: sorts last, matches no window
    try:
        return float(timegm((int(s[0:4]), int(s[5:7]), int(s[8:10]),
                             int(s[11:13]), int(s[14:16]), int(s[17:19]), 0, 0, 0)))
    except (ValueError, IndexError):
        try:
            return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            return float("inf")


def epochs(events: list) -> np.ndarray:
    """Epoch array for a sorted event list. Neighbours mostly share a second, so one conversion serves a run."""
    out = np.empty(len(events), dtype=np.float64)
    prev_s: Optional[str] = None
    prev_v = 0.0
    for i, s in enumerate(map(_TS, events)):
        if s != prev_s:
            prev_v = iso_to_epoch(s)
            prev_s = s
        out[i] = prev_v
    return out


def stamped_count(events: list) -> int:
    """How many events of a SORTED list carry a timestamp - the unstamped ones are its tail."""
    return bisect_left(events, True, key=lambda e: not e.ts)


def fired(events: list) -> int:
    """Detections on these events, counted without a Python frame per event."""
    return sum(map(len, map(_DETECTIONS, events)))


# ---------------------------------------------------------------------- the id index
def _split_id(eid: str) -> int:
    """Length of an id's prefix: `l` + 8 hex for a library source, `e` for a case source, 0 for anything else."""
    if eid[:1] == "l" and len(eid) > 9:
        return 9
    return 1 if eid[:1] == "e" and len(eid) > 1 else 0


def id_numbers(ids: list[str]) -> Optional[tuple[str, np.ndarray]]:
    """(prefix, number of each id) when every id is `prefix + hex(n)` spelled canonically, else None.

    "Canonically" is what lets a number stand for the string: `e01`, `e1_0`, `E1` and `e0x1` all parse to a
    number some other id owns. A parsed tail as long as its value has hex digits cannot hold any of those
    except upper case, which the joined comparison rules out.
    """
    plen = _split_id(ids[0])
    if not plen:
        return None
    prefix = ids[0][:plen]
    if not all(map(str.startswith, ids, repeat(prefix))):
        return None
    tails = [i[plen:] for i in ids]
    try:
        nums = np.fromiter(map(int, tails, repeat(16)), dtype=np.int64, count=len(tails))
    except (ValueError, OverflowError):
        return None
    lens = np.fromiter(map(len, tails), dtype=np.int64, count=len(tails))
    if nums.size and (nums.min() < 0 or nums.max() >= 1 << 48):
        return None
    # digits(v) = 1 + floor(log16 v); frexp's exponent is exact below 2**53, where log2 is not
    digits = np.maximum(1, (np.frexp(nums.astype(np.float64))[1] + 3) // 4)
    if not np.array_equal(digits, lens):
        return None
    joined = "".join(tails)
    return (prefix, nums) if joined == joined.lower() else None


class _Seg:
    """One source's ids: `pos[n - first]` is where the event numbered n sits, -1 where there is none."""
    __slots__ = ("prefix", "first", "pos", "count")

    def __init__(self, prefix: str, first: int, pos: np.ndarray, count: int) -> None:
        self.prefix, self.first, self.pos, self.count = prefix, first, pos, count


def _seg(prefix: str, nums: np.ndarray, at: np.ndarray) -> Optional[_Seg]:
    """`at` holds positions ascending, so for a repeated id the last - highest - one wins, as in a dict."""
    first = int(nums.min())
    span = int(nums.max()) - first + 1
    if span > 4 * nums.size + 1024:
        return None                      # mostly holes: a dict is smaller
    pos = np.full(span, -1, dtype=np.int32)
    pos[nums - first] = at
    return _Seg(prefix, first, pos, int(np.count_nonzero(pos >= 0)))


class IdIndex(Mapping):
    """event id -> position in the pool, read like the dict it replaces.

    Ids are `prefix + hex(n)` with n running over one source's records, so a source needs one int32 array
    and not a string-keyed hash table: 4 bytes an event against ~100. Ids of any other shape are kept in
    `_extra`. `codes` is the source of every position (an index into `sids`), which is what makes "drop
    this source" and "group by source" array operations.
    """
    __slots__ = ("n", "sids", "codes", "_code", "_segs", "_extra", "_by_prefix", "_case", "_case_first", "_overlap")

    def __init__(self) -> None:
        self.n = 0
        self.sids: list[str] = []
        self.codes = np.zeros(0, dtype=np.int32)
        self._code: dict[str, int] = {}
        self._segs: dict[int, _Seg] = {}
        self._extra: dict[str, int] = {}
        self._finish()

    # ------------------------------------------------------------- building
    @classmethod
    def build(cls, events: list) -> "IdIndex":
        return cls().merged(events, np.zeros(len(events), dtype=np.int64), None)

    def _finish(self) -> None:
        """The lookup tables over the segments: library sources by prefix, case sources by number range."""
        self._by_prefix: dict[str, list[_Seg]] = {}
        case = []
        for s in self._segs.values():
            if s.prefix == "e":
                case.append(s)
            else:
                self._by_prefix.setdefault(s.prefix, []).append(s)
        case.sort(key=lambda s: s.first)
        self._case = case
        self._case_first = [s.first for s in case]
        self._overlap = any(a.first + a.pos.size > b.first for a, b in zip(case, case[1:]))

    def merged(self, new: list, at: np.ndarray, moved: Optional[np.ndarray]) -> "IdIndex":
        """The index after `new` (in pool order) went in, each in front of old position `at[i]`.

        `moved[p]` is how far old position p shifted, or None when nothing did.
        """
        out = IdIndex()
        m = len(new)
        out.n = self.n + m
        out.sids, out._code = list(self.sids), dict(self._code)
        landed = np.asarray(at, dtype=np.int64) + np.arange(m, dtype=np.int64)     # position of each newcomer
        # ---- the source of every newcomer
        code_of = out._code
        names = list(map(_SID, new))
        for sid in dict.fromkeys(names):
            if sid not in code_of:
                code_of[sid] = len(out.sids)
                out.sids.append(sid)
        codes = np.fromiter(map(code_of.__getitem__, names), dtype=np.int32, count=m)
        out.codes = splice(self.codes, codes, at, landed)
        # ---- the positions of what was here before
        if moved is None:
            out._segs = dict(self._segs)
            out._extra = dict(self._extra)
        else:
            first_moved = int(at[0]) if m else self.n
            for c, s in self._segs.items():
                if int(s.pos.max(initial=-1)) < first_moved:
                    out._segs[c] = s
                    continue
                pos = s.pos + moved[s.pos]          # -1 reads moved[-1]; put back below
                pos[s.pos < 0] = -1
                out._segs[c] = _Seg(s.prefix, s.first, pos.astype(np.int32, copy=False), s.count)
            out._extra = {k: p + int(moved[p]) for k, p in self._extra.items()}
        # ---- the positions of the newcomers, one source at a time
        for c in np.unique(codes).tolist():
            rows = np.flatnonzero(codes == c)
            ids = [new[i].id for i in rows.tolist()] if rows.size != m else list(map(_ID, new))
            out._add(c, ids, landed[rows])
        out._finish()
        return out

    def _add(self, code: int, ids: list[str], at: np.ndarray) -> None:
        got = id_numbers(ids)
        old = self._segs.pop(code, None)
        if got is not None and (old is None or old.prefix == got[0]):
            prefix, nums = got
            where = at
            if old is not None:              # this source already has events here: index both lots together
                had = np.flatnonzero(old.pos >= 0)
                nums = np.concatenate([had + old.first, nums])
                where = np.concatenate([old.pos[had].astype(np.int64), at])
                order = np.argsort(where, kind="stable")
                nums, where = nums[order], where[order]
            seg = _seg(prefix, nums, where)
            if seg is not None:
                self._segs[code] = seg
                return
        # ids of another shape, or numbers too scattered for an array: the whole source goes to the dict
        rows = list(zip(at.tolist(), ids))
        if old is not None:
            rows += [(int(old.pos[k]), f"{old.prefix}{old.first + k:x}") for k in np.flatnonzero(old.pos >= 0).tolist()]
        for p, eid in sorted(rows):
            self._extra[eid] = max(p, self._extra.get(eid, -1))

    def without(self, gone: np.ndarray) -> "IdIndex":
        """The index after the positions marked in the boolean `gone` left."""
        out = IdIndex()
        keep = ~gone
        out.codes = self.codes[keep]
        out.n = int(out.codes.size)
        out.sids, out._code = list(self.sids), dict(self._code)
        new_at = np.cumsum(keep, dtype=np.int64) - 1            # where a surviving position lands
        for c, s in self._segs.items():
            live = s.pos >= 0
            live[live] = keep[s.pos[live]]
            n = int(np.count_nonzero(live))
            if not n:
                continue
            pos = np.full(s.pos.size, -1, dtype=np.int32)
            pos[live] = new_at[s.pos[live]]
            out._segs[c] = _Seg(s.prefix, s.first, pos, n)
        out._extra = {k: int(new_at[p]) for k, p in self._extra.items() if keep[p]}
        out._finish()
        return out

    # ------------------------------------------------------------- reading
    def rows(self, sids: Iterable[str]) -> np.ndarray:
        """The positions of these sources' events, ascending."""
        codes = [self._code[s] for s in sids if s in self._code]
        if len(codes) == 1:
            return np.flatnonzero(self.codes == codes[0])
        return np.flatnonzero(np.isin(self.codes, np.asarray(codes, dtype=np.int32)))

    def get(self, eid: str, default: Any = None) -> Any:
        if not isinstance(eid, str):
            return default
        best = self._extra.get(eid, -1) if self._extra else -1
        plen = _split_id(eid)
        if plen:
            tail = eid[plen:]
            try:
                num = int(tail, 16)
            except ValueError:
                return best if best >= 0 else default
            if plen == 9:
                segs = self._by_prefix.get(eid[:9], ())
            elif self._overlap:
                segs = self._case
            else:
                k = bisect_right(self._case_first, num) - 1
                segs = self._case[k:k + 1] if k >= 0 else ()
            for s in segs:
                k = num - s.first
                if 0 <= k < s.pos.size and s.pos.item(k) > best and f"{num:x}" == tail:
                    best = s.pos.item(k)
        return best if best >= 0 else default

    def __getitem__(self, eid: str) -> int:
        p = self.get(eid)
        if p is None:
            raise KeyError(eid)
        return p

    def __contains__(self, eid: object) -> bool:
        return self.get(eid) is not None                                          # type: ignore[arg-type]

    def __len__(self) -> int:
        return sum(s.count for s in self._segs.values()) + len(self._extra)

    def __iter__(self) -> Iterator[str]:
        """Ids in pool order, as the dict had them."""
        rows = [(p, i) for i, p in self._extra.items()]
        for s in self._segs.values():
            rows.extend((int(s.pos[k]), f"{s.prefix}{s.first + k:x}") for k in np.flatnonzero(s.pos >= 0).tolist())
        rows.sort()
        return iter([i for _, i in rows])

    def __repr__(self) -> str:
        return f"IdIndex({len(self)} ids, {len(self.sids)} sources)"


# ---------------------------------------------------------------------- merge and remove
def splice(old: np.ndarray, new: np.ndarray, at: np.ndarray, landed: np.ndarray) -> np.ndarray:
    """`old` with `new[i]` put in front of old position `at[i]`; `landed` is where each one ends up."""
    m = len(new)
    if not m:
        return old
    if int(at[0]) >= len(old):
        return np.concatenate([old, new]).astype(old.dtype, copy=False)
    out = np.empty(len(old) + m, dtype=old.dtype)
    out[landed] = new
    mask = np.ones(out.size, dtype=bool)
    mask[landed] = False
    out[mask] = old
    return out


def _insert_at(base: list, base_ts: np.ndarray, new: list, new_ts: np.ndarray) -> np.ndarray:
    """For each event of the sorted `new`, the position in the sorted `base` it goes in front of.

    After every base event with the same or an earlier timestamp STRING (a stable sort of base + new keeps
    base first on a tie), and before base's unstamped tail; unstamped newcomers go to the very end.
    """
    n, m = len(base), len(new)
    at = np.full(m, n, dtype=np.int64)
    s, k = stamped_count(base), stamped_count(new)
    if not s or not k:
        at[:k] = s
        return at
    if base[s - 1].ts <= new[0].ts:
        at[:k] = s
        return at
    # Epochs give the answer in one vector step where they order as the strings do; both lists are sorted
    # by string, so checking the two neighbours of each cut proves the whole placement.
    guess = np.searchsorted(base_ts[:s], new_ts[:k], side="right")
    starts = np.flatnonzero(np.diff(guess, prepend=-1))
    ends = np.append(starts[1:], k)
    ok = bool(np.all(np.diff(guess) >= 0))
    if ok:
        for c, i, j in zip(guess[starts].tolist(), starts.tolist(), ends.tolist()):
            if (c and base[c - 1].ts > new[i].ts) or (c < s and base[c].ts <= new[j - 1].ts):
                ok = False
                break
    if ok:
        at[:k] = guess
        return at
    lo = i = 0
    while i < k:
        lo = bisect_right(base, new[i].ts, lo, s, key=_TS)
        j = k if lo == s else bisect_left(new, base[lo].ts, i, k, key=_TS)
        at[i:j] = lo
        i = j
    return at


def merge(base: list, base_ts: np.ndarray, index: IdIndex, new: Iterable) -> tuple[list, np.ndarray, IdIndex, bool]:
    """(events, epochs, index, pure): the pool after `new` arrived, equal to `sort_events(base + new)`.

    `pure` says every event of `base` kept its position, which is what lets the search index be extended
    instead of rebuilt (`search.note_append`).
    """
    new = sort_events(list(new))
    if not new:
        return base, base_ts, index, True
    new_ts = epochs(new)
    at = _insert_at(base, base_ts, new, new_ts)
    n, m = len(base), len(new)
    landed = at + np.arange(m, dtype=np.int64)
    pure = int(at[0]) >= n
    if pure:
        events, moved = base + new, None
    else:
        events = []
        a = 0
        starts = np.flatnonzero(np.diff(at, prepend=-1))
        ends = np.append(starts[1:], m)
        for c, i, j in zip(at[starts].tolist(), starts.tolist(), ends.tolist()):
            events.extend(base[a:c])
            events.extend(new[i:j])
            a = c
        events.extend(base[a:])
        shift = np.zeros(n + 1, dtype=np.int32)
        shift[at[starts]] = ends - starts
        moved = np.cumsum(shift, dtype=np.int32)
    return events, splice(base_ts, new_ts, at, landed), index.merged(new, at, moved), pure


def remove(base: list, base_ts: np.ndarray, index: IdIndex,
           sids: set) -> tuple[list, np.ndarray, IdIndex, np.ndarray]:
    """(events, epochs, index, gone): the pool without these sources; `gone` marks the positions that left."""
    codes = [index._code[s] for s in sids if s in index._code]
    gone = np.isin(index.codes, np.asarray(codes, dtype=np.int32)) if codes else np.zeros(len(base), dtype=bool)
    if not gone.any():
        return base, base_ts, index, gone
    keep = ~gone
    return list(compress(base, keep.tolist())), base_ts[keep], index.without(gone), gone


def index_of(events: list, index: Any) -> IdIndex:
    """`index` when it is this pool's own IdIndex, else one built from the events (a plain dict, a stale one)."""
    if isinstance(index, IdIndex) and index.n == len(events):
        return index
    return IdIndex.build(events)
