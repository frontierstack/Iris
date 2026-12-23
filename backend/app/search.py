"""Search over the whole workspace pool, answered from a per-source index.

The index is a list of SEGMENTS (`segment.py`), one per source, plus three things that belong to the
pool rather than to a source: where each row sits in the pool, its severity, and its detections. Those
three move all the time - a new file shifts positions, a detection pass re-stamps rows - and are read
off the events again on every refresh. The segments are the expensive part and are only packed when
their source is new or its events were replaced; `_same_events` is what proves they were not.

A query is lowered to TWO masks per segment: rows that certainly match and rows that might. A
`field:value` over a dictionary, a severity or a detection is certain. A value found only by its text
is a "might", and those rows - never the certain ones - go through the exact predicate from
`query.py`. NOT swaps the two, so a guess can never hide a match.

Nothing on a request path builds anything: without a current index a search walks the events with the
same predicate, and a background refresh is started. The GPU, when there is one, only scans text;
every other step is the same code on the same host arrays, so its answers cannot differ.
"""
from __future__ import annotations

import hashlib
import operator
import os
import threading
import time
from collections import OrderedDict, defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from itertools import count
from typing import Any, Callable, Iterable, NamedTuple, Optional, Sequence

import numpy as np

from . import compute, index_store, models
from .models import Event
from .query import (HOST_KEYS, IP_KEYS, SPECIAL_FIELDS, USER_KEYS, Node, _SEV_SET, field_atom, fold,
                    match_folded, node_pred, parse_query, unescape, value_regex)
from .segment import _ENC, Column, Segment, Text, checksums, flagged, pack

_SEV_CODE = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_SEV_OTHER = 5          # a severity that is none of them: no `sev:` query may match it
# One window of text per comparison pass on the DEVICE: an unchunked compare allocates a bool the
# size of the whole buffer beside the index it is scanning.
_SCAN_CHUNK = 1 << 26
# ...and on the HOST, where the window is sized for the L2 cache: each pass writes a bool the size of
# the window into a buffer allocated once, and the passes after it read that back from cache. 256 KiB
# and 1 MiB measured the same, 2 MiB ~25 % slower. Speed only; `test_search_scan.py` shrinks it.
_HOST_SCAN_CHUNK = 512 << 10
# How many of the needle's rarest bytes are compared before candidate positions are gathered: at least
# `_ANCHORS`, and one more while the byte histogram projects over one candidate in `_ANCHOR_DENSITY`
# positions, up to `_ANCHORS_MAX`. One byte alone leaves a needle of digits with millions of them.
_ANCHORS = 2
_ANCHORS_MAX = 4
_ANCHOR_DENSITY = 64
# Text above this is scanned by several threads (numpy releases the GIL inside each window).
_THREADED_MIN = 8 << 20
# Masks already computed, over all segments. One byte a row, so the bound is in bytes; at least
# `_MASK_CACHE_MIN` stay, or a pool larger than the bound would remember nothing at all.
_MASK_CACHE_BYTES = int(os.environ.get("IRIS_MASK_CACHE_MB", "128")) << 20
_MASK_CACHE_MIN = 8
# How far past the requested page a walk keeps counting before it reports a floor instead of a total:
# enough for "10,000+" to be useful, small enough that a query without an index answers in a second.
_SCAN_COUNT_AHEAD = 10_000
_CONFIRM_CHUNK = 8192
# Rows the index is not sure about are ALL checked up to this many, so the total stays exact; a check
# is one predicate call, ~1 us.
_CONFIRM_FREE = 50_000
# How many events the pool may have grown by before the index is refreshed rather than kept: a search
# walks those itself, at ~2 us an event. See `note_append`.
_TAIL_MAX = 50_000
# How many matches a walk over the events collects for `positions=True` before the answer is partial.
_POSITIONS_CAP = 400_000
# A segment with more changed rows than this is packed again instead of carrying them on the side.
_PATCH_MAX_SHARE = 0.05
_PATCH_FREE = 512

# Share of FREE device memory the index plus its working room may claim, and the most one scan needs
# beside it: a bool per byte of the window, and the positions if every one of them matched.
_GPU_BUDGET = 0.85
_SCAN_HEADROOM = _SCAN_CHUNK * (1 + 8 + 8) + (256 << 20)
# Smaller texts stay on the host: launching a kernel costs more than scanning them.
_GPU_TEXT_MIN = 4 << 20

_MIN_VECTOR = 2000  # below this many events the plain Python path is faster than building masks


GPU_CAP_AUTO = -1


def _gpu_index_cap() -> int:
    """Largest index (bytes) allowed on the GPU: `IRIS_GPU_INDEX_MAX`, 0 = keep it off the GPU.

    Unset means AUTO, i.e. whatever fits in the device's free memory. Any fixed default is wrong on
    some card: 512 MB once kept a 1.16 GB index off a 12 GB one.
    """
    raw = os.environ.get("IRIS_GPU_INDEX_MAX", "")
    if not raw.strip():
        return GPU_CAP_AUTO
    try:
        return int(raw)
    except ValueError:
        return GPU_CAP_AUTO


_gpu_note: str = ""      # last reason the GPU upload was skipped — logged once per reason, not per build


# ------------------------------------------------------------------------------------ the index
@dataclass
class View:
    """One segment as it sits in the pool right now."""
    seg: Segment
    start: int                          # pool position of the first row, when the rows are consecutive
    pos: Optional[np.ndarray]           # ...otherwise the pool position of every row, ascending
    sev: np.ndarray                     # `_SEV_CODE` per row
    det: Optional[np.ndarray]           # code into `SearchIndex.combos` per row; None = no detections
    # Rows whose event was written to after it was packed (a burst count, a rewritten message), and a
    # small segment of just those events that answers for them.
    patch_rows: Optional[np.ndarray] = None
    patch: Optional[Segment] = None

    def positions(self, rows: np.ndarray) -> np.ndarray:
        return rows + self.start if self.pos is None else self.pos[rows]

    def rows_between(self, lo: int, hi: int) -> tuple[int, int]:
        """The rows whose pool position is in `lo`..`hi`, as a range."""
        if self.pos is None:
            return min(self.seg.n, max(0, lo - self.start)), max(0, min(self.seg.n, hi - self.start))
        return int(np.searchsorted(self.pos, lo)), int(np.searchsorted(self.pos, hi))

    @property
    def nbytes(self) -> int:
        """What this view holds, itself included."""
        return (self.seg.nbytes + (self.patch.nbytes if self.patch is not None else 0)
                + (0 if self.det is None else int(self.det.nbytes))
                # with consecutive rows the severities are a window on the pool's own array
                + (0 if self.pos is None else int(self.pos.nbytes) + int(self.sev.nbytes)))


@dataclass
class SearchIndex:
    version: int
    n: int
    views: list[View] = field(default_factory=list)
    sev: np.ndarray = field(default_factory=lambda: np.zeros(0, dtype=np.int8))   # per pool position
    # Every distinct set of detections an event carries, as ((rule id, name), ...).
    combos: list[tuple] = field(default_factory=list)
    on_gpu: bool = False
    # Whether a GPU backend was ACTIVE when this was built, not whether the upload worked: comparing
    # `on_gpu` made an index that did not fit look stale on every request.
    gpu_backend: bool = False
    bytes: int = 0
    build_ms: float = 0.0
    packed: int = 0                     # events that had to be packed for this refresh


class _Masks:
    """Row masks already computed, least recently used first out. Every array in it is read-only:
    combine masks into new arrays, never edit one."""

    def __init__(self) -> None:
        self._d: "OrderedDict[tuple, tuple[np.ndarray, np.ndarray]]" = OrderedDict()
        self._lock = threading.Lock()
        self.bytes = 0

    def __len__(self) -> int:
        return len(self._d)

    @staticmethod
    def _size(pair: tuple) -> int:
        return int(pair[0].nbytes) + (0 if pair[1] is pair[0] else int(pair[1].nbytes))

    def get(self, key: tuple) -> Optional[tuple[np.ndarray, np.ndarray]]:
        with self._lock:
            hit = self._d.get(key)
            if hit is not None:
                self._d.move_to_end(key)
            return hit

    def put(self, key: tuple, pair: tuple[np.ndarray, np.ndarray]) -> None:
        for a in pair:
            a.flags.writeable = False
        with self._lock:
            old = self._d.pop(key, None)
            if old is not None:
                self.bytes -= self._size(old)
            self._d[key] = pair
            self.bytes += self._size(pair)
            while self.bytes > _MASK_CACHE_BYTES and len(self._d) > _MASK_CACHE_MIN:
                _k, gone = self._d.popitem(last=False)
                self.bytes -= self._size(gone)

    def keep(self, uids: set[int]) -> None:
        """Drop the masks of every other segment."""
        with self._lock:
            for k in [k for k in self._d if k[0] not in uids]:
                self.bytes -= self._size(self._d.pop(k))


_masks = _Masks()


# --------------------------------------------------------------------------------- the text scan
def _anchors(nd: np.ndarray, hist: np.ndarray) -> tuple[list[int], list[int]]:
    """(byte offsets of the needle to compare first, the rest), rarest first."""
    m = int(nd.shape[0])
    total = float(hist.sum())
    order = sorted(range(m), key=lambda k: hist[int(nd[k])])
    take = min(m, max(1, int(_ANCHORS)))
    left = 1.0                                       # share of positions the anchors so far let through
    for k in order[:take]:
        left *= float(hist[int(nd[k])]) / total
    while take < min(m, _ANCHORS_MAX) and left * _ANCHOR_DENSITY > 1.0:
        left *= float(hist[int(nd[order[take]])]) / total
        take += 1
    return order[:take], order[take:]


def _scan_block(hay: np.ndarray, offs: np.ndarray, nd: np.ndarray, anchors: list[int],
                rest: list[int]) -> list[np.ndarray]:
    """Entries of one text block holding the needle: an array per window, possibly repeating."""
    span = int(hay.shape[0]) - int(nd.shape[0]) + 1
    if span <= 0:
        return []
    step = min(span, max(1, _HOST_SCAN_CHUNK))
    acc, tmp = np.empty(step, dtype=bool), np.empty(step, dtype=bool)
    out = []
    k0 = anchors[0]
    for start in range(0, span, step):
        stop = min(span, start + step)
        window = acc[:stop - start]
        np.equal(hay[start + k0:stop + k0], nd[k0], out=window)
        for k in anchors[1:]:
            t = tmp[:stop - start]
            np.equal(hay[start + k:stop + k], nd[k], out=t)
            np.bitwise_and(window, t, out=window)
        pos = np.flatnonzero(window)
        if pos.shape[0]:
            pos += start
            for k in rest:
                pos = pos[hay[pos + k] == nd[k]]
                if not pos.shape[0]:
                    break
        if pos.shape[0]:
            out.append(np.searchsorted(offs, pos.astype(offs.dtype), side="right") - 1)
    return out


_pool: Optional[ThreadPoolExecutor] = None
_pool_lock = threading.Lock()


def _threads() -> ThreadPoolExecutor:
    global _pool
    with _pool_lock:
        if _pool is None:
            _pool = ThreadPoolExecutor(max_workers=max(2, min(8, (os.cpu_count() or 4))),
                                       thread_name_prefix="iris-scan")
        return _pool


def _scan(text: Text, needle: bytes) -> np.ndarray:
    """Which entries of `text` hold `needle`, as a mask."""
    mask = np.zeros(text.n, dtype=bool)
    if not text.n:
        return mask
    nd = np.frombuffer(needle, dtype=np.uint8)
    anchors, rest = _anchors(nd, text.hist)
    if text.dev is not None:
        got = _device_scan(text, nd, anchors, rest)
        if got is not None:
            return got

    def one(b: int) -> None:
        for hit in _scan_block(text.bufs[b], text.offs[b], nd, anchors, rest):
            mask[hit + text.first[b]] = True         # blocks own disjoint entries

    if len(text.bufs) > 1 and text.text_bytes >= _THREADED_MIN:
        list(_threads().map(one, range(len(text.bufs))))
    else:
        for b in range(len(text.bufs)):
            one(b)
    return mask


# The windowed scan is dozens of kernel launches and host syncs per needle. This reads the buffer
# ONCE: a thread per start position, the rarest byte first, the rest only on a hit, and the entry
# found by the same `searchsorted(offsets, pos, 'right') - 1`, so the mask is bit-identical
# (`tests/test_gpu_substring_kernel.py`). Compiled once per process; any failure is logged once and
# the windowed scan answers instead.
_SUBSTR_SRC = r"""
extern "C" __global__
void iris_substr_mask(const unsigned char* __restrict__ hay, const long long span,
                      const unsigned char* __restrict__ nd, const int m, const int k0,
                      const long long* __restrict__ offsets, const long long n_off,
                      unsigned char* __restrict__ mask, const long long n_ev) {
    const unsigned char a = nd[k0];
    const long long stride = (long long)blockDim.x * gridDim.x;
    for (long long i = (long long)blockIdx.x * blockDim.x + threadIdx.x; i < span; i += stride) {
        if (hay[i + k0] != a) continue;
        int j = 0;
        while (j < m && hay[i + j] == nd[j]) ++j;
        if (j < m) continue;
        long long lo = 0, hi = n_off;              /* first offset > i */
        while (lo < hi) {
            const long long mid = (lo + hi) >> 1;
            if (offsets[mid] <= i) lo = mid + 1; else hi = mid;
        }
        const long long ev = lo - 1;
        if (ev >= 0 && ev < n_ev) mask[ev] = 1;
    }
}
"""
_substr_kernel: Any = None
_substr_failed = ""


def _device_substr_kernel(ap: Any) -> Any:
    """The compiled kernel, or None once it has failed (said once, then the windowed path)."""
    global _substr_kernel, _substr_failed
    if _substr_kernel is not None or _substr_failed:
        return _substr_kernel
    try:
        _substr_kernel = ap.RawKernel(_SUBSTR_SRC, "iris_substr_mask")
        _substr_kernel.compile()
    except Exception as exc:  # noqa: BLE001 — an optimisation may never cost a query
        _substr_kernel = None
        _substr_failed = f"{type(exc).__name__}: {exc}"
        print(f"[iris] search: the single-pass GPU scan is unavailable ({_substr_failed[:200]}); "
              f"using the windowed scan")
    return _substr_kernel


def _device_contains(ap: Any, hay: Any, offs: Any, n: int, nd: np.ndarray, k0: int) -> Any:
    """The needle's entries in ONE pass over a device buffer, or None when the kernel is unavailable."""
    kern = _device_substr_kernel(ap)
    if kern is None:
        return None
    m = int(nd.shape[0])
    span = int(hay.shape[0]) - m + 1
    mask = ap.zeros(n, dtype=ap.uint8)
    threads = 256
    blocks = int(min(max(1, (span + threads - 1) // threads), 65535))
    try:
        kern((blocks,), (threads,),
             (hay, np.int64(span), ap.asarray(nd), np.int32(m), np.int32(k0),
              offs, np.int64(int(offs.shape[0])), mask, np.int64(n)))
    except Exception as exc:  # noqa: BLE001
        global _substr_failed, _substr_kernel
        _substr_failed, _substr_kernel = f"{type(exc).__name__}: {exc}", None
        print(f"[iris] search: GPU scan launch failed ({_substr_failed[:200]}); using the windowed scan")
        return None
    return mask.view(ap.bool_)


def _device_windowed(ap: Any, hay: Any, offs: Any, n: int, nd: np.ndarray, anchors: list[int],
                     rest: list[int]) -> Any:
    mask = ap.zeros(n, dtype=bool)
    span = int(hay.shape[0]) - int(nd.shape[0]) + 1
    step = max(_SCAN_CHUNK, int(nd.shape[0]))
    for start in range(0, span, step):
        stop = min(span, start + step)
        window = None
        for k in anchors:
            hit = hay[start + k:stop + k] == int(nd[k])
            window = hit if window is None else (window & hit)
        # The work is queued even when nothing matched: asking first is a host sync per window.
        pos = ap.flatnonzero(window) + start
        for k in rest:
            pos = pos[hay[pos + k] == int(nd[k])]
        mask[ap.searchsorted(offs, pos, side="right") - 1] = True
    return mask


def _device_scan(text: Text, nd: np.ndarray, anchors: list[int], rest: list[int]) -> Optional[np.ndarray]:
    """`_scan` on the GPU, or None so the host answers (the device ran out of memory mid-query)."""
    ap, hay, offs = text.dev
    if int(hay.shape[0]) < int(nd.shape[0]):
        return np.zeros(text.n, dtype=bool)
    try:
        got = _device_contains(ap, hay, offs, text.n, nd, int(anchors[0])) if ap is not np else None
        if got is None:
            got = _device_windowed(ap, hay, offs, text.n, nd, anchors, rest)
        return np.asarray(compute.asnumpy(got) if ap is not np else got, dtype=bool)
    except Exception as exc:  # noqa: BLE001 — the host scan is always correct, only slower
        _note_gpu_skip(f"a scan failed ({type(exc).__name__}: {exc})")
        return None


def _note_gpu_skip(reason: str) -> None:
    """Log once per distinct reason. The CPU path is a supported mode, not an error — but a silent
    downgrade on a GPU install is exactly the kind of thing that reads as 'the GPU does nothing'."""
    global _gpu_note
    if reason != _gpu_note:
        _gpu_note = reason
        print(f"[iris] search index staying on CPU (numpy): {reason}")


def _gpu_fits(ap: Any, need: int) -> bool:
    """Decide BEFORE transferring whether a text belongs on the GPU.

    cupy does not fail cleanly on an oversized transfer: it cannot allocate pinned host memory, warns,
    and copies synchronously at 100 % CPU for minutes.
    """
    cap = _gpu_index_cap()
    if cap == 0:
        _note_gpu_skip("IRIS_GPU_INDEX_MAX=0 keeps the index off the GPU")
        return False
    if cap > 0 and need > cap:
        _note_gpu_skip(f"the index is {need / 1e6:.0f} MB, over the {cap / 1e6:.0f} MB GPU cap "
                       f"(IRIS_GPU_INDEX_MAX)")
        return False
    mem = compute.device_memory()
    if mem is None:
        # With an explicit cap that is still a decision the analyst made; on AUTO there is nothing to
        # check against, so stay on numpy rather than guess.
        if cap == GPU_CAP_AUTO:
            _note_gpu_skip("device memory could not be queried, so the index size cannot be budgeted")
            return False
        return True
    free = mem[0]
    if need + _SCAN_HEADROOM > free * _GPU_BUDGET:
        _note_gpu_skip(f"the index is {need / 1e6:.0f} MB, needs {_SCAN_HEADROOM / 1e6:.0f} MB of "
                       f"working room, and only {free / 1e6:.0f} MB of device memory is free")
        return False
    return True


def _place(segs: Iterable[Segment]) -> bool:
    """Put the large texts on the GPU, biggest first, as far as they fit. True when any is there."""
    ap = compute.xp()
    texts = [t for s in segs for t in (s.raw, s.extra) if t is not None]
    if ap is np:
        for t in texts:
            t.dev = None
        return False
    held = 0
    for t in sorted(texts, key=lambda t: -t.text_bytes):
        if t.dev is None and t.text_bytes >= _GPU_TEXT_MIN:
            cap, need = _gpu_index_cap(), t.text_bytes + 8 * (t.n + 1)
            if (cap > 0 and held + need > cap) or not _gpu_fits(ap, need):
                continue
            try:
                hay = ap.empty(t.text_bytes, dtype=ap.uint8)
                offs = np.empty(t.n + 1, dtype=np.int64)
                at = 0
                for buf, off, first in zip(t.bufs, t.offs, t.first):
                    size = int(buf.shape[0])
                    # block by block: one transfer the size of the whole text is what hung
                    hay[at:at + size] = ap.asarray(buf)
                    offs[first:first + off.shape[0]] = off.astype(np.int64) + at
                    at += size
                t.dev = (ap, hay, compute.to_device(offs))
            except Exception as exc:  # noqa: BLE001 — out of memory or a runtime hiccup: stay on the host
                t.dev = None
                _note_gpu_skip(f"the transfer failed ({type(exc).__name__}: {exc})")
        if t.dev is not None:
            held += t.text_bytes
    return held > 0


# ------------------------------------------------------------------------- a query over one segment
Pair = tuple[np.ndarray, np.ndarray]       # (rows that certainly match, rows that might)


def _const(n: int, value: bool) -> Pair:
    m = np.ones(n, dtype=bool) if value else np.zeros(n, dtype=bool)
    return m, m


def _or(a: Pair, b: Pair) -> Pair:
    lo = a[0] | b[0]
    return lo, (lo if a[0] is a[1] and b[0] is b[1] else a[1] | b[1])


def _and(a: Pair, b: Pair) -> Pair:
    lo = a[0] & b[0]
    return lo, (lo if a[0] is a[1] and b[0] is b[1] else a[1] & b[1])


def _not(a: Pair) -> Pair:
    # what MIGHT match is what is not certain to fail
    hi = ~a[0]
    return (hi, hi) if a[0] is a[1] else (~a[1], hi)


def _enc(s: str) -> bytes:
    return s.encode("utf-8", _ENC)


class _Rows:
    """The content atoms - everything but severity, detections and time - over one segment."""

    def __init__(self, seg: Segment) -> None:
        self.seg = seg

    def _cached(self, key: tuple, make: Callable[[], Pair]) -> Pair:
        key = (self.seg.uid, *key)
        hit = _masks.get(key)
        if hit is None:
            hit = make()                             # outside the lock: a race costs a second scan
            _masks.put(key, hit)
        return hit

    # -- text
    def in_text(self, needle: str) -> np.ndarray:
        """Rows with `needle` (folded, not empty) in their raw line or their `extra` text."""
        m = self.in_raw(needle)
        x = self.seg.extra
        if x is not None:
            hit = _scan(x, _enc(needle))
            if x.rows is None:
                m |= hit
            else:
                m[x.rows[hit]] = True
        return m

    def in_raw(self, needle: str) -> np.ndarray:
        return _scan(self.seg.raw, _enc(needle))

    def free(self, needle: str) -> Pair:
        return self._cached(("free", needle), lambda: self._free(needle))

    def _free(self, needle: str) -> Pair:
        seg = self.seg
        if not needle:
            return _const(seg.n, True)
        out = self.in_text(needle)
        for c, present in self._columns():
            if c.coded and not c.in_text:
                flags = [needle in x for x in c.folded()]
                if any(flags):
                    out |= seg.cell_mask(c, np.asarray(flags + [False]), present())
        if seg.ents.d and not seg.ents.in_text:
            flags = [needle in x for x in seg.ents.folded()]
            if any(flags):
                out |= seg.ent_rows(np.asarray(flags + [False]))
        named = [k for k, name in enumerate(seg.keys) if needle in fold(name)]
        if named:
            rows = seg.schema_rows(np.unique(np.concatenate([seg.schemas_with()[k] for k in named])))
            if rows is None:
                return _const(seg.n, True)
            out |= rows
        self._ids_with(needle, out)
        if "\x00" in needle or "\x1e" in needle:
            # The two characters that separate one string from the next in the packed text: this needle
            # may have matched across two of them.
            return np.zeros(seg.n, dtype=bool), out
        return out, out

    def _columns(self) -> Iterable[tuple[Column, Callable[[], Optional[np.ndarray]]]]:
        seg = self.seg
        for k, c in enumerate(seg.cols):
            yield c, lambda k=k: seg.schema_rows(seg.schemas_with()[k])
        for name, c in seg.attrs.items():
            yield c, lambda name=name: seg.has_msg if name == "msg" else None

    def _ids_with(self, needle: str, out: np.ndarray) -> None:
        """Rows whose id contains `needle`, added to `out`. Ids kept as text were found by the scan."""
        seg = self.seg
        nums = seg.id_num
        if nums is None or not nums.shape[0]:
            return
        pre = fold(seg.id_prefix)
        if needle in pre:
            out[:] = True
            return
        for cut in range(min(len(pre), len(needle) - 1), -1, -1):
            # `cut` characters of the needle end the prefix and the rest starts the number; with no
            # overlap the needle may sit anywhere in it.
            if cut and not pre.endswith(needle[:cut]):
                continue
            digits = needle[cut:]
            if len(digits) > 8 or any(c not in "0123456789abcdef" for c in digits):
                continue
            want, size = int(digits, 16), 4 * len(digits)
            top = int(nums.max()).bit_length()
            for shift in range(0, 32 - size + 1, 4):
                if shift and shift >= top:
                    break
                high = nums >> shift if shift else nums
                if cut:
                    # the number must START with these digits, and only the number 0 starts with one
                    if digits[0] != "0" or (digits == "0" and not shift):
                        out |= high == want
                else:
                    hit = (high & ((1 << size) - 1)) == want if size < 32 else high == want
                    if digits[0] == "0":
                        # a leading zero is only written when a digit stands before it
                        hit &= (high >> size > 0 if size < 32 else False) | ((nums == 0) & (digits == "0"))
                    out |= hit

    # -- one column
    def _column(self, c: Column, present: Optional[np.ndarray], test: Callable[[list[str]], list[bool]],
                literal: str, absent: bool = False) -> Pair:
        """Rows whose cell of `c` passes `test`. Rare cells might, if `literal` is in their text.
        `absent`: the answer for a row that has no such cell."""
        seg = self.seg
        flags = test(c.folded()) if c.coded else []
        lo = seg.cell_mask(c, np.asarray([*flags, False]), present) if any(flags) else np.zeros(seg.n, dtype=bool)
        if absent and present is not None:
            lo = lo | ~present
        if not c.rare:
            return lo, lo
        maybe = (seg.cell_mask(c, np.asarray([False] * c.d + [True]), present) if c.coded
                 else np.ones(seg.n, dtype=bool) if present is None else present)
        if literal:
            maybe = maybe & self.in_text(literal)
        return lo, lo | maybe

    def _literal(self, value: str) -> str:
        """Text every cell matching `value` is sure to contain, or "" when nothing can be promised."""
        v = fold(value)
        if "*" not in v:
            return v
        piece = max(v.split("*"), key=len)
        # A wildcard compares case-insensitively under Unicode rules ('s' matches a long s), which the
        # folded text does not follow; in plain ASCII the two agree.
        return piece if self.seg.ascii and piece.isascii() else ""

    def key(self, name: str, value: str, exact: bool, absent: Optional[bool]) -> Pair:
        """The parsed field `name`. `exact`: by exact spelling only, `absent` answering for rows that
        lack it; otherwise as `query._field_pred` finds it - exact spelling first, then the first key
        equal to it in lower case."""
        seg = self.seg
        test, literal = match_folded(value), self._literal(value)
        same = [k for k, x in enumerate(seg.keys) if (x == name if exact else x.lower() == name.lower())]
        out = _const(seg.n, bool(absent) if not same else False)
        owners = seg.schemas_with()
        shared = len(same) > 1 and len(np.unique(np.concatenate([owners[k] for k in same]))) \
            < sum(len(owners[k]) for k in same)
        for k in same:
            ids = owners[k]
            got = self._column(seg.cols[k], seg.schema_rows(ids), test, literal, bool(absent))
            if shared:
                # several spellings in one event: only the one the predicate would read counts
                mine = [s for s in ids.tolist() if self._reads(seg.schemas[s], same, name) == k]
                rows = seg.schema_rows(np.asarray(mine, dtype=np.int64))
                if rows is not None:
                    got = _and(got, (rows, rows))
            out = _or(out, got)
        return out

    def _reads(self, schema: tuple[int, ...], same: list[int], name: str) -> int:
        have = [k for k in schema if k in same]
        exact = [k for k in have if self.seg.keys[k] == name]
        return (exact or have)[0]

    def attr(self, name: str, value: str) -> Pair:
        return self._column(self.seg.attrs[name], None, match_folded(value), self._literal(value))

    def entity(self, value: str, exact: bool) -> Pair:
        """Rows with an entity matching `value`: as a field does, or (`exact`) equal to it."""
        seg, c = self.seg, self.seg.ents
        if exact:
            v = fold(value)
            rx = value_regex(v)
            if rx is not None:
                names = c.folded() if c.ascii else c.values()      # the wildcard reads the original
                flags = [rx.match(x) is not None for x in names]
            else:
                flags = [x == v for x in c.folded()]
        else:
            flags = match_folded(value)(c.folded())
        lo = seg.ent_rows(np.asarray([*flags, False])) if any(flags) else np.zeros(seg.n, dtype=bool)
        if not c.rare:
            return lo, lo
        maybe = seg.ent_rows(np.asarray([False] * c.d + [True]))
        literal = self._literal(value)
        if literal:
            maybe &= self.in_text(literal)
        return lo, lo | maybe

    # -- `field:value`
    def atom(self, name: str, value: str) -> Pair:
        return self._cached(("atom", name, value), lambda: self._atom(name, value))

    def _atom(self, name: str, value: str) -> Pair:
        seg, f = self.seg, name.lower()
        if f not in SPECIAL_FIELDS:
            return self.key(name, value, False, None)
        v = fold(value)
        if f == "file":
            return self.attr("file", value)
        if f == "source":
            whole = any(match_folded(value)([fold(seg.sid)]))
            return _const(seg.n, True) if whole else _or(self.attr("source", value), self.attr("file", value))
        if f in ("host", "user"):
            blank = match_folded(value)([""])[0]
            out = self.attr(f, value)
            for k in (HOST_KEYS if f == "host" else USER_KEYS):
                out = _or(out, self.key(k, value, True, blank))
            return out
        if f == "_ip":
            blank = match_folded(value)([""])[0]
            out = self.entity(value, False)
            for k in IP_KEYS:
                out = _or(out, self.key(k, value, True, blank))
            return out
        if f == "_entity":
            return self.entity(value, True)
        if f == "id":
            if seg.id_num is None:
                return np.zeros(seg.n, dtype=bool), (self.in_text(v) if v else np.ones(seg.n, dtype=bool))
            m = np.zeros(seg.n, dtype=bool)
            pre = fold(seg.id_prefix)
            tail = v[len(pre):] if v.startswith(pre) else ""
            if tail and len(tail) <= 8 and all(c in "0123456789abcdef" for c in tail) and f"{int(tail, 16):x}" == tail:
                m = seg.id_num == int(tail, 16)
            return m, m
        if not v:                                    # msg: / raw: with nothing after it
            return _const(seg.n, True)
        odd = "\x00" in v or "\x1e" in v
        if f == "raw":
            m = self.in_raw(v)
            return (np.zeros(seg.n, dtype=bool) if odd else m), m
        # msg: the event's own message through its column; a derived one is the start of the raw line,
        # which the text can only narrow down
        c = seg.attrs["msg"]
        out = self._column(c, seg.has_msg, lambda xs: [v in x for x in xs], v) if c.cells else _const(seg.n, False)
        if c.cells == seg.n:
            return out
        if seg.short and not odd:                    # every raw line is short enough to BE the message
            derived = self.in_raw(v)
            if seg.has_msg is not None:
                derived &= ~seg.has_msg
            return _or(out, (derived, derived))
        derived = self.in_text(v)
        if seg.has_msg is not None:
            derived &= ~seg.has_msg
        return out[0], out[1] | derived


class _Engine:
    """Lowers a query to a `Pair` of row masks over one view."""

    def __init__(self, idx: SearchIndex, view: View) -> None:
        self.idx = idx
        self.view = view
        self.n = view.seg.n
        self.rows = _Rows(view.seg)
        self.patch = _Rows(view.patch) if view.patch is not None else None

    def _content(self, ask: Callable[[_Rows], Pair]) -> Pair:
        got = ask(self.rows)
        if self.patch is None:
            return got
        new = ask(self.patch)
        lo = got[0].copy()
        lo[self.view.patch_rows] = new[0]
        if got[0] is got[1] and new[0] is new[1]:
            return lo, lo
        hi = got[1].copy()
        hi[self.view.patch_rows] = new[1]
        return lo, hi

    def _detected(self, test: Callable[[str, str], bool]) -> np.ndarray:
        """Rows carrying a detection for which `test(rule id, name)` holds."""
        if self.view.det is None:
            return np.zeros(self.n, dtype=bool)
        flags = np.fromiter((any(test(i, nm) for i, nm in combo) for combo in self.idx.combos),
                            dtype=bool, count=len(self.idx.combos))
        return flagged(self.view.det, flags)

    def sev_mask(self, values: Iterable[str]) -> np.ndarray:
        flags = np.zeros(_SEV_OTHER + 1, dtype=bool)
        for v in values:
            if v in _SEV_CODE:
                flags[_SEV_CODE[v]] = True
        return flagged(self.view.sev, flags)

    def source_mask(self, values: set[str]) -> Pair:
        """The source FILTER (chips, `?sources=`): equal to the source id, the parser or the file."""
        seg = self.view.seg
        if seg.sid in values:
            return _const(self.n, True)
        out = _const(self.n, False)
        for name in ("source", "file"):
            c = seg.attrs[name]
            flags = [x in values for x in c.values()]
            lo = seg.cell_mask(c, np.asarray([*flags, False]), None)
            out = _or(out, (lo, lo if not c.rare else seg.cell_mask(c, np.asarray([*flags, True]), None)))
        return out

    def lower(self, node: Node) -> Pair:
        k = node.kind
        if k == "true":
            return _const(self.n, True)
        if k == "not":
            return _not(self.lower(node.children[0]))
        if k in ("and", "or"):
            out = self.lower(node.children[0])
            for c in node.children[1:]:
                if k == "and" and not out[1].any():
                    break
                out = (_and if k == "and" else _or)(out, self.lower(c))
            return out
        assert node.tok is not None
        parts = field_atom(node.tok)
        if parts is None:
            needle = fold(node.tok.text if node.tok.quoted else unescape(node.tok.text))
            got = self._content(lambda r: r.free(needle))
            if self.view.det is None:
                return got
            hit = self._detected(lambda i, nm: needle in fold(nm) or needle in fold(i))
            return _or(got, (hit, hit)) if hit.any() else got
        name, value = parts
        f = name.lower()
        if f == "sev":
            m = self.sev_mask(x for x in fold(value).split(",") if x in _SEV_SET)
            return m, m
        if f in ("detection", "rule", "sigma"):
            test = match_folded(value)
            m = self._detected(lambda i, nm: any(test([fold(i), fold(nm)])))
            return m, m
        if f == "ts":
            # not in the index: every row might match, unless there is nothing to compare
            return _const(self.n, True) if not fold(value) else (np.zeros(self.n, dtype=bool),
                                                                 np.ones(self.n, dtype=bool))
        return self._content(lambda r: r.atom(name, value))


# ------------------------------------------------------------------------- building and refreshing
class _Live(NamedTuple):
    """A segment held in memory, and what proves it still describes a source's events."""
    seg: Segment
    ident: bytes                        # digest of the event objects it was packed from, in order
    seen: tuple                         # a few of those objects, kept so their addresses stay taken
    patched: dict[int, Event] = {}      # row -> event, for rows written to since
    patch: Optional[Segment] = None     # ...and those events packed on their own, in row order


_lock = threading.Lock()            # guards the pointers below only — never held across a build
_build_lock = threading.Lock()      # one build at a time, and never on a request thread
_index: Optional[SearchIndex] = None
_live: dict[str, _Live] = {}
# Events of a packed source whose content was written to after it was packed: source id -> {address:
# event}. Filled by `_content_written`, emptied by the next refresh, which packs those rows again.
_written: dict[str, dict[int, Event]] = {}
# The pool shrank below what is indexed: no build will come to prune the files of what was removed.
_files_stale = False


def _content_written(e: Event) -> None:
    changed = _written.get(e.sourceId)
    if changed is not None:
        changed[id(e)] = e


models.on_content_write = _content_written


# Live build progress, served with every search so a warming index is visible.
_status: dict[str, Any] = {"state": "idle", "events": 0, "target": 0, "startedTs": 0.0,
                           "bytes": 0, "buildMs": 0.0, "note": ""}


def _status_reset() -> None:
    with _lock:
        _status.update(state="idle", events=0, target=0, startedTs=0.0, note="")


def _status_begin(n: int) -> None:
    with _lock:
        _status.update(state="building", events=0, target=n, startedTs=time.time(), note="")


def _status_tick(i: int) -> None:
    with _lock:
        _status["events"] = i


def _status_done(idx: SearchIndex) -> None:
    with _lock:
        _status.update(state="ready", events=idx.n, target=idx.n, bytes=idx.bytes, buildMs=idx.build_ms, note="")


def index_status() -> dict[str, Any]:
    """What the index is doing right now: state ('idle' | 'building' | 'ready'), how far, how long.

    Served alongside every search so a warming index is visible instead of looking like a stalled query.
    """
    with _lock:
        s = dict(_status)
        idx = _index
    target, done = int(s["target"]), int(s["events"])
    building = s["state"] == "building"
    ready = idx is not None
    return {"state": "building" if building else ("ready" if ready else "idle"),
            "note": s["note"],
            "events": done, "target": target,
            "pct": round(min(100.0, done / target * 100.0), 1) if (building and target) else (100.0 if ready else 0.0),
            "elapsedSec": int(time.time() - s["startedTs"]) if building and s["startedTs"] else 0,
            "bytes": int(s["bytes"]), "buildMs": round(float(s["buildMs"]), 1),
            # WHY a query did not use the index: "ready" only means a build finished, and it is still
            # rejected when the pool moved under it or the compute backend changed since.
            "indexVersion": (idx.version if idx else None),
            "indexEvents": (idx.n if idx else None),
            "onGpu": (bool(idx.on_gpu) if idx else None),
            "gpuAtBuild": (bool(idx.gpu_backend) if idx else None),
            "gpuNow": compute.xp() is not np}


_STEP = 65_536      # events per numpy call when reading the pool: each call holds the GIL


def _by_source(events: Sequence[Event]) -> list[tuple[str, int, int, Optional[np.ndarray]]]:
    """(source id, rows, first position, positions or None when consecutive) per source in the pool."""
    n = len(events)
    ids: dict[str, int] = defaultdict(count().__next__)
    read = operator.attrgetter("sourceId")
    codes = np.empty(n, dtype=np.uint32)
    for s in range(0, n, _STEP):
        part = events[s:s + _STEP]
        codes[s:s + len(part)] = np.fromiter(map(ids.__getitem__, map(read, part)), dtype=np.uint32,
                                             count=len(part))
    if len(ids) == 1:
        return [(next(iter(ids)), n, 0, None)]
    # 16-bit keys take numpy's radix sort
    order = np.argsort(codes.astype(np.uint16) if len(ids) <= 65_536 else codes, kind="stable")
    order = order.astype(np.uint32 if n < 1 << 32 else np.int64)
    ends = np.cumsum(np.bincount(codes, minlength=len(ids))).tolist()
    out = []
    a = 0
    for sid, z in zip(ids, ends):
        pos = order[a:z]
        first, last = int(pos[0]), int(pos[-1])
        out.append((sid, z - a, first, None if last - first + 1 == z - a else pos.copy()))
        a = z
    return out


def _addresses(events: Sequence[Event]) -> np.ndarray:
    n = len(events)
    out = np.empty(n, dtype=np.int64)
    for s in range(0, n, _STEP):
        part = events[s:s + _STEP]
        out[s:s + len(part)] = np.fromiter(map(id, part), dtype=np.int64, count=len(part))
    return out


def _witnesses(events: Sequence[Event]) -> tuple:
    n = len(events)
    return tuple(events[i] for i in sorted({0, n // 3, n // 2, 2 * n // 3, n - 1})) if n else ()


def _same_events(live: _Live, events: Sequence[Event], ident: bytes) -> bool:
    """Is this segment packed from exactly these event objects, in this order?

    A phase-2 parse or a re-upload puts NEW objects in the pool, often under the same ids, so ids prove
    nothing. Addresses do, as long as no old object was freed and its address reused - which cannot
    have happened to the ones `seen` still holds.
    """
    return (live.seg.n == len(events) and live.ident == ident
            and all(a is b for a, b in zip(live.seen, _witnesses(events))))


def _stamps(events: Sequence[Event]) -> tuple[np.ndarray, Optional[np.ndarray], list[tuple]]:
    """(severity per position, detection-set code per position or None, the sets). Read off the events
    on every refresh, because a detection pass writes them in place."""
    n = len(events)
    sev = np.empty(n, dtype=np.int8)
    det: Optional[np.ndarray] = None
    combos: dict[tuple, int] = {(): 0}
    read_sev, read_det = operator.attrgetter("sev"), operator.attrgetter("detections")
    codes: dict[str, int] = defaultdict(lambda: _SEV_OTHER, _SEV_CODE)
    for s in range(0, n, _STEP):
        part = events[s:s + _STEP]
        k = len(part)
        sev[s:s + k] = np.fromiter(map(codes.__getitem__, map(read_sev, part)), dtype=np.int8, count=k)
        for i, ds in enumerate(map(read_det, part), s):
            if ds:
                if det is None:
                    det = np.zeros(n, dtype=np.uint32)
                det[i] = combos.setdefault(tuple([(d.id, d.name) for d in ds]), len(combos))
    if det is not None:
        det = det.astype(np.uint8 if len(combos) < 256 else np.uint16 if len(combos) < 65_536 else np.uint32)
    return sev, det, list(combos)


def _segment(sid: str, events: Sequence[Event], save: bool, tick: Callable[[int], None]) -> tuple[_Live, int]:
    """A segment describing exactly these events - kept, read back from disk, or packed - and how many
    events had to be packed for it."""
    addr = _addresses(events)
    ident = hashlib.blake2b(addr.tobytes(), digest_size=16).digest()
    live = _live.get(sid)
    if live is not None and not _same_events(live, events, ident):
        live = None
    # From here on every write to one of these events is noted. Taken BEFORE anything is read: a write
    # that lands while the source is being packed is then packed again next time.
    changed, _written[sid] = _written.get(sid), {}
    most = max(_PATCH_FREE, int(len(events) * _PATCH_MAX_SHARE))
    if live is None and save and index_store.saved(sid):
        with _lock:
            _status["note"] = "restoring the saved index"
        seg = index_store.load(sid, len(events))
        if seg is not None:
            off = np.flatnonzero(checksums(events) != seg.sums)
            seg.sums = None                             # it is on disk already: nothing to write again
            if off.shape[0] <= most:
                live = _Live(seg, ident, _witnesses(events))
                changed = {int(addr[r]): events[r] for r in off.tolist()}
        with _lock:
            _status["note"] = ""
    if live is not None and changed:
        rows = np.flatnonzero(np.isin(addr, np.fromiter(changed, dtype=np.int64, count=len(changed))))
        patched = dict(live.patched)
        patched.update((r, events[r]) for r in rows.tolist())
        if len(patched) <= most:
            patched = dict(sorted(patched.items()))
            return live._replace(patched=patched, patch=pack(list(patched.values()), sid)), len(patched)
        live = None
    if live is not None:
        return live, 0
    return _Live(pack(events, sid, tick, sums=save), ident, _witnesses(events)), len(events)


def build_index(events: Sequence[Event], version: int, save: bool = False) -> SearchIndex:
    """An index over exactly these events, packing only the sources no kept segment describes.

    Not for a request thread, and only one at a time: `get_index` holds the lock for that. `save` uses
    the copies on disk; `get_index` writes them, after the index is published.
    """
    t0 = time.perf_counter()
    n = len(events)
    _status_begin(n)
    try:
        sev, det, combos = _stamps(events)
        idx = SearchIndex(version=version, n=n, sev=sev, combos=combos)
        done = 0
        live: dict[str, _Live] = {}
        for sid, rows, start, pos in _by_source(events):
            mine = events[start:start + rows] if pos is None else [events[i] for i in pos.tolist()]
            got, packed = _segment(sid, mine, save, lambda k, base=done: _status_tick(base + k))
            del mine
            at = slice(start, start + rows) if pos is None else pos
            live[sid] = _live[sid] = got
            idx.views.append(View(got.seg, start, pos, sev[at], None if det is None else det[at],
                                  np.fromiter(got.patched, dtype=np.int64) if got.patched else None, got.patch))
            idx.packed += packed
            done += rows
            _status_tick(done)
        for sid in [s for s in _live if s not in live]:
            del _live[sid]
            _written.pop(sid, None)
        kept = {seg.uid for v in idx.views for seg in (v.seg, v.patch) if seg is not None}
        _masks.keep(kept)
        idx.on_gpu = _place(v.seg for v in idx.views)
        idx.gpu_backend = compute.xp() is not np
        idx.bytes = int(sev.nbytes) + sum(v.nbytes for v in idx.views)
        idx.build_ms = (time.perf_counter() - t0) * 1000.0
        _status_done(idx)
        return idx
    except BaseException:
        _status_reset()
        raise


def index_ready(events: Sequence[Event], ts: np.ndarray, version: int,
                exact_n: bool = False) -> Optional[SearchIndex]:
    """The CURRENT index, or None. Never builds.

    An index SHORTER than the pool is current too: the pool grew at its end and `note_append` kept it
    for the prefix it still describes. A caller deciding whether to BUILD passes `exact_n=True`, or the
    uncovered tail would never be absorbed.
    """
    with _lock:
        idx = _index
    if idx is None or idx.version != version:
        return None
    if idx.n > len(events) or (exact_n and idx.n != len(events)):
        return None
    # the compute backend changed since the build (GPU came or went): let a background warm redo it
    if (compute.xp() is not np) != idx.gpu_backend:
        return None
    return idx


def get_index(events: Sequence[Event], ts: np.ndarray, version: int, sig: str = "") -> SearchIndex:
    """The index, BUILDING IT IF NEEDED. Only a background thread may call this.

    `sig` (from `index_store.signature`) turns on the copies on disk: a restart then reads its segments
    back, each one checked against the events, instead of packing the pool again.
    """
    global _index
    with _build_lock:
        hit = index_ready(events, ts, version, exact_n=True)
        if hit is not None:
            return hit
        save = bool(_signature(sig)) and index_store.enabled()
        idx = build_index(events, version, save)
        # Published first, saved second: a query only ever takes `_lock`, so it uses the finished index
        # while the write is still going on. `_build_lock` stays held so there is one writer.
        with _lock:
            _index = idx
        if save:
            index_store.save_all([v.seg for v in idx.views])
        return idx


def note_append(prev_version: int, version: int, n_before: int, n_after: int) -> bool:
    """The pool grew by a PURE TAIL APPEND: keep the index and let searches walk the short tail.

    Refuses (False, and the caller drops the index) when it was built for another version, describes
    more events than the pool had before the merge, or the tail would pass `_TAIL_MAX`. Only
    `Store.bump` may call this, right after a merge that left every indexed position alone. A short
    index is safe; a wrong one hides evidence.
    """
    with _lock:
        idx = _index
        if idx is None or idx.version != prev_version:
            return False
        if idx.n > n_before or n_after - idx.n > _TAIL_MAX:
            return False
        idx.version = version
        return True


def note_unchanged(prev_version: int, version: int, n: int) -> bool:
    """The version moved but no event entered, left or moved (a case switch over an unchanged pool):
    keep the index. Only if it was built for `prev_version` and covers exactly `n` events."""
    with _lock:
        idx = _index
        if idx is None or idx.version != prev_version or idx.n != n:
            return False
        idx.version = version
        return True


def retire(n: int) -> None:
    """The pool changed and now holds `n` events: no search may use this index again. Its segments stay,
    and the next build reuses each one whose source still has the same events - unless the pool is now
    too small to be indexed, when nothing would ever let go of them."""
    global _index, _files_stale
    if n < _MIN_VECTOR:
        _files_stale = _files_stale or bool(_live)
        return invalidate()
    with _lock:
        _index = None


def invalidate() -> None:
    """Forget the index AND its segments, e.g. when the workspace is wiped."""
    global _index
    with _lock:
        _index = None
        if _status["state"] != "building":
            _status.update(state="idle", events=0, target=0, startedTs=0.0, note="")
    _live.clear()
    _written.clear()
    _masks.keep(set())


# ----------------------------------------------------------------------------------------- search
def _last(mask: np.ndarray, k: int) -> np.ndarray:
    """Indices of the last `k` set rows, ascending."""
    n = int(mask.shape[0])
    step = max(4096, 4 * k)
    lo = n
    while True:
        lo = max(0, lo - step)
        got = np.flatnonzero(mask[lo:])
        if got.shape[0] >= k or lo == 0:
            return got[-k:] + lo if k else got[:0]
        step *= 4


def _first(mask: np.ndarray, k: int) -> np.ndarray:
    """Indices of the first `k` set rows."""
    n = int(mask.shape[0])
    hi = max(4096, 4 * k)
    while True:
        got = np.flatnonzero(mask[:hi])
        if got.shape[0] >= k or hi >= n:
            return got[:k]
        hi *= 4


def _merged(parts: list[np.ndarray], n: int) -> np.ndarray:
    """Ascending pool positions from several ascending, disjoint lists of them."""
    parts = [p for p in parts if p.shape[0]]
    if not parts:
        return np.zeros(0, dtype=np.int64)
    if len(parts) == 1:
        return parts[0].astype(np.int64, copy=False)
    total = sum(p.shape[0] for p in parts)
    if total * 32 < n:
        out = np.concatenate(parts).astype(np.int64, copy=False)
        out.sort()
        return out
    mark = np.zeros(n, dtype=bool)
    for p in parts:
        mark[p] = True
    return np.flatnonzero(mark)


class _Hits:
    """What the index says about a query: per view, the rows that match and the rows that might."""

    def __init__(self, idx: SearchIndex, ast: Node, lo: int, hi: int, src_set: set[str], sev_set: set[str]) -> None:
        self.n = idx.n
        self.sure: list[tuple[View, int, np.ndarray]] = []       # (view, first row, mask)
        self.maybe: list[tuple[View, int, np.ndarray]] = []
        for view in idx.views:
            a, b = view.rows_between(lo, hi)
            if a >= b:
                continue
            eng = _Engine(idx, view)
            got = eng.source_mask(src_set) if src_set else _const(eng.n, True)
            if sev_set and got[1].any():
                m = eng.sev_mask(sev_set)
                got = _and(got, (m, m))
            if ast.kind != "true" and got[1].any():
                got = _and(got, eng.lower(ast))
            self.sure.append((view, a, got[0][a:b]))
            if got[0] is not got[1]:
                self.maybe.append((view, a, (got[1] & ~got[0])[a:b]))
        self.n_sure = sum(int(np.count_nonzero(m)) for _v, _a, m in self.sure)
        self.n_maybe = sum(int(np.count_nonzero(m)) for _v, _a, m in self.maybe)

    def positions(self, of: list[tuple[View, int, np.ndarray]]) -> np.ndarray:
        return _merged([v.positions(np.flatnonzero(m) + a) for v, a, m in of], self.n)

    def page(self, skip: int, take: int, desc: bool) -> list[int]:
        """Positions `skip`..`skip + take` of the rows that match, in the order asked for."""
        want = skip + take
        if take <= 0 or skip >= self.n_sure:
            return []
        if want * len(self.sure) * 8 > self.n:             # most of the pool: cheaper to list it all
            got = self.positions(self.sure)
        else:
            pick = _last if desc else _first
            got = _merged([v.positions(pick(m, want) + a) for v, a, m in self.sure], self.n)
        return (got[::-1] if desc else got)[skip:want].tolist()


def search(events: Sequence[Event], ts: np.ndarray, version: int, q: str, lo: int, hi: int,
           src_set: set[str], sev_set: set[str], offset: int, limit: int, desc: bool = False,
           whole_pool: bool = True, positions: bool = False) -> dict[str, Any]:
    """Events `lo`..`hi` matching the query and the filters: one page of them, and how many there are.

    `events` is ascending by timestamp, so newest-first is the same walk backwards. `total` is exact
    unless `totalExact` is False, when at least that many match.

    `positions=True` additionally returns `positions` (ascending pool positions of every match),
    `sevCodes` (`_SEV_CODE` per position) and `positionsExact`, so an aggregate over the whole match set
    cannot disagree with the list about what matches. Events are checked one by one for it only up to
    `_POSITIONS_CAP` matches; what the index knows by itself is never cut.

    `whole_pool=False`: `events` is a SUBSET (a case set). It is answered by walking it - warming an
    index from it would replace the pool's.
    """
    t0 = time.perf_counter()
    n = len(events)
    ast = parse_query(q)
    pred = node_pred(ast)
    want = offset + limit
    budget = want + _SCAN_COUNT_AHEAD
    if positions:
        budget = max(budget, _POSITIONS_CAP)

    def passes(e: Event) -> bool:
        return ((not src_set or e.source in src_set or e.sourceId in src_set or e.file in src_set)
                and (not sev_set or e.sev in sev_set) and bool(pred(e)))

    idx = index_ready(events, ts, version, exact_n=not whole_pool) if n >= _MIN_VECTOR else None
    if n >= _MIN_VECTOR and idx is None and whole_pool:
        warm_async(lambda: (events, ts, version), delay=0.0)
    hits: Optional[_Hits] = None
    if idx is not None:
        try:
            hits = _Hits(idx, ast, lo, min(hi, idx.n), src_set, sev_set)
        except Exception as exc:  # noqa: BLE001 — walking the events is slower and always right
            print(f"[iris] search: the index could not answer {q!r} ({type(exc).__name__}: {exc}); scanning")

    exact_total = True
    at: Any                                     # pool positions of the page, in the order asked for
    found: Optional[np.ndarray] = None          # every match (or every one counted), ascending
    if hits is not None:
        # Events the pool gained since the index was built sit after every indexed position.
        tail = [i for i in range(max(lo, idx.n), hi) if passes(events[i])]
        if not hits.n_maybe and not positions:
            total = hits.n_sure + len(tail)
            if desc:
                at = tail[::-1][offset:want]
                at += hits.page(max(0, offset - len(tail)), want - max(offset, len(tail)), True)
            else:
                at = hits.page(offset, limit, False)
                at += tail[max(0, offset - hits.n_sure):max(0, want - hits.n_sure)]
        else:
            sure = hits.positions(hits.sure)
            ok, stopped = _confirm(hits.positions(hits.maybe), sure, events, passes, desc,
                                   budget - len(tail) if desc else budget)
            total = int(sure.shape[0]) + len(ok) + len(tail)
            exact_total = stopped is None
            if stopped is not None:             # beyond it nothing was checked, so nothing is listed
                sure = sure[sure >= stopped] if desc else sure[sure <= stopped]
            found = _merged([sure, np.asarray(sorted(ok), dtype=np.int64)], idx.n)
            if tail and (desc or exact_total):
                found = np.concatenate([found, np.asarray(tail, dtype=np.int64)])
            at = (found[::-1] if desc else found)[offset:want].tolist()
        engine = "cuda" if idx.on_gpu else "vector"
        candidates = hits.n_sure + hits.n_maybe + len(tail)
    else:
        # No index: every event goes through the predicate, until there is a page and enough beyond it
        # to say "at least this many".
        engine, candidates = "cpu", n
        walked: list[int] = []
        for i in (range(hi - 1, lo - 1, -1) if desc else range(lo, hi)):
            if passes(events[i]):
                walked.append(i)
                if len(walked) >= budget:
                    exact_total = False
                    break
        total = len(walked)
        at = walked[offset:want]
        if positions:
            found = np.asarray(sorted(walked), dtype=np.int64)
    out: dict[str, Any] = {
        "rows": [events[i] for i in at], "total": total, "totalExact": exact_total,
        "engine": engine, "tookMs": round((time.perf_counter() - t0) * 1000.0, 1),
        "candidates": candidates,
        "indexBytes": idx.bytes if idx else 0,
        "index": {**index_status(), "poolVersion": version,
                  # the answer to "it says ready, so why did this query scan?"
                  "used": hits is not None}}
    if positions:
        out["positions"] = found
        out["sevCodes"] = _sev_codes_for(events, found, idx)
        out["positionsExact"] = exact_total
    return out


def _confirm(maybe: np.ndarray, sure: np.ndarray, events: Sequence[Event], passes: Callable[[Event], bool],
             desc: bool, budget: int) -> tuple[list[int], Optional[int]]:
    """(the positions in `maybe` that do match, where checking stopped or None when all were checked).

    Every one is checked while that is quick. Past that it stops once `budget` matches lie behind it,
    which is enough to fill the page and to report a floor for the total.
    """
    ok: list[int] = []
    order = maybe[::-1] if desc else maybe
    for s in range(0, int(order.shape[0]), _CONFIRM_CHUNK):
        chunk = order[s:s + _CONFIRM_CHUNK].tolist()
        ok += [i for i in chunk if passes(events[i])]
        done = s + len(chunk)
        if done >= _CONFIRM_FREE and done < order.shape[0]:
            before = int(np.searchsorted(sure, chunk[-1]))
            if len(ok) + (int(sure.shape[0]) - before if desc else before) >= budget:
                return ok, chunk[-1]
    return ok, None


def _sev_codes_for(events: Sequence[Event], pos: np.ndarray, idx: Optional[SearchIndex]) -> np.ndarray:
    """`_SEV_CODE` per position: off the index as far as it reaches, off the events after that."""
    cut = int(np.searchsorted(pos, idx.n)) if idx is not None else 0
    out = np.full(pos.shape[0], 4, dtype=np.int8)
    if cut:
        out[:cut] = np.minimum(idx.sev[pos[:cut]], 4)
    for k in range(cut, int(pos.shape[0])):
        out[k] = _SEV_CODE.get(events[int(pos[k])].sev, 4)
    return out


# --------------------------------------------------------------------------- warming in the background
# `search` must not import the store (a cycle), so the store installs these two at startup. The
# signature is what lets the warm a QUERY starts - the first one after a restart - use the copies on
# disk; the gate says whether a build is worth starting while an ingest is running.
_sig_provider: Optional[Callable[[], str]] = None
_warm_gate: Optional[Callable[[], bool]] = None


def set_warm_gate(fn: Optional[Callable[[], bool]]) -> None:
    global _warm_gate
    _warm_gate = fn


def may_warm() -> bool:
    try:
        return bool(_warm_gate()) if _warm_gate else True
    except Exception:                    # noqa: BLE001 — an unanswerable gate must not stop the warm
        return True


def set_signature_provider(fn: Optional[Callable[[], str]]) -> None:
    global _sig_provider
    _sig_provider = fn


def _signature(sig: str = "") -> str:
    if sig:
        return sig
    try:
        return _sig_provider() if _sig_provider else ""
    except Exception:                    # noqa: BLE001 — no signature just means no cache
        return ""


_warm_timer: Optional[threading.Timer] = None
_warming = False        # a build thread is scheduled or running — do not queue a second one


def warm_async(events_getter: Callable[[], tuple], delay: float = 1.5) -> None:
    """Build the index in the background shortly after the pool changes so no query ever pays for it.

    `events_getter` returns (events, ts, version) or (events, ts, version, signature). Single-flight:
    every search that finds the index missing calls this too.
    """
    global _warm_timer, _warming
    with _lock:
        if _warming:
            return
        if _warm_timer is not None:
            _warm_timer.cancel()
        _warming = True

    def run() -> None:
        global _warming, _files_stale
        try:
            # asked when the build would START: an ingest can begin during the delay
            if not may_warm():
                return
            events, ts, version, *sig = events_getter()
            if len(events) >= _MIN_VECTOR:
                get_index(events, ts, version, sig=sig[0] if sig else "")
            elif _files_stale:
                _files_stale = False
                index_store.clear()
        except Exception as exc:  # noqa: BLE001 — nothing waits for this thread, so say what happened
            print(f"[iris] search index: the build failed ({type(exc).__name__}: {exc}); searches scan the pool")
        finally:
            with _lock:
                _warming = False

    with _lock:
        _warm_timer = threading.Timer(max(0.0, delay), run)
        _warm_timer.daemon = True
        _warm_timer.start()
