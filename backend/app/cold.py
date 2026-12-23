"""Pooled events whose text is held compressed.

An `Event` costs several times the line it came from: two copies of the text, a dict sized for growth, and
~50 bytes of header on every string. `freeze` swaps a source's events for ones that answer to the same names
and cost a third as much:

  - the raw line, the message and the entity list live in compressed blocks of events close in time. Reading
    one opens its block, and the last few thousand opened stay open (`_CACHE_BYTES`), so a walk in time order
    opens each once;
  - `fields` stays an ordinary dict, because detection rules look fields up by the million in no particular
    order. Rows with the same columns share one key table (`_shared_keys`);
  - what is the same for a whole source (its name, its file) is an attribute of the class.

The text in a block is never changed. An event edited afterwards keeps its new text itself, in `_own`. A block
that cannot be read raises: an empty line in its place would be a false statement about the evidence.
"""
from __future__ import annotations

import marshal
import operator
import os
import pickle
import sys
import threading
import zlib
from array import array
from collections import Counter, deque
from functools import lru_cache
from itertools import chain, count, groupby, repeat
from typing import Any, Iterable, Optional, Sequence

import numpy as np

from . import blockcodec, pool
from .models import _MSG_DERIVE_LEN, EMPTY_FIELDS, EMPTY_LIST, Event, EventBase

MIN_EVENTS = 5_000            # a source smaller than this stays as it was parsed
_LINE = 400                   # characters: a source with fewer but longer lines counts as this many a line
_BLOCK_TEXT = 8 << 10         # characters of raw line in a block: what one random read has to unpack
_BLOCK_ROWS = (4, 64)         # ... within these numbers of events
_CHUNK = 8_192                # events converted at a time
_CACHE_BYTES = 32 << 20       # unpacked blocks kept, all threads together
READ_STEP = 8 << 20           # characters of a log read between two calls of `freeze`
_SHARE_MIN = 16               # rows with the same columns before a shared key table pays for itself

_ALL = operator.attrgetter("raw", "_msg", "id", "entities", "ts", "sev", "detections", "host", "user", "fields",
                           "_base_sev")
_TS = operator.attrgetter("ts")
_HOT = operator.attrgetter("raw", "_msg", "host", "user", "source", "file", "id", "fields", "entities")
_BLK = operator.attrgetter("_blk")
_AT = operator.attrgetter("_at")
_OWN = operator.attrgetter("_own")
_ID = operator.attrgetter("id")
_RAW = operator.attrgetter("raw")
_WHO = operator.attrgetter("host", "user", "fields")
_SOURCE = operator.attrgetter("sourceId", "source", "file")


def min_events() -> int:
    """Smallest source that is compressed; 0 = none. zlib unpacks too slowly to be worth it unasked."""
    env = os.environ.get("IRIS_COLD_MIN_EVENTS", "").strip()
    if env:
        try:
            return max(0, int(env))
        except ValueError:
            pass
    return MIN_EVENTS if blockcodec.NAME == "zstd" else 0


# ------------------------------------------------------------------------------------------- blocks
_lock = threading.Lock()
_opened: deque = deque()          # (packed, bytes), oldest first
_held = 0


class Packed:
    """`n` strings (about that many, when some are in lists), compressed together."""

    __slots__ = ("n", "z", "size", "crc", "open")

    def __init__(self, n: int, z: bytes, size: int, crc: int) -> None:
        self.n, self.z, self.size, self.crc = n, z, size, crc
        self.open: Any = None

    @classmethod
    def of(cls, n: int, what: Any) -> "Packed":
        plain = marshal.dumps(what)       # reads a list of strings back several times faster than a split
        z = blockcodec.compress(plain)
        return cls(n, z, len(plain), zlib.crc32(z))

    def state(self) -> tuple:
        return self.n, self.z, self.size, self.crc

    def read(self, keep: bool = True) -> Any:
        """Unpack, and `keep` it open for the next reader. Callers do not change what they get."""
        global _held
        try:
            if zlib.crc32(self.z) != self.crc:
                raise ValueError("it is not what was stored")
            what = marshal.loads(blockcodec.decompress(self.z, self.size))
        except Exception as exc:
            raise RuntimeError(f"the text of these events could not be read back from memory "
                               f"({type(exc).__name__}: {exc}). Load their source again.") from exc
        if not keep:
            return what
        cost = self.size + 64 * self.n
        with _lock:
            if self.open is None:
                self.open = what
                _opened.append((self, cost))
                _held += cost
                while _held > _CACHE_BYTES and len(_opened) > 1:
                    old, size = _opened.popleft()
                    old.open = None
                    _held -= size
        return what


class Block:
    """The ids and the text of some events of one source. The lines are apart from the rest: most readers
    want only those."""

    __slots__ = ("prefix", "nums", "raw", "rest")

    def __init__(self, prefix: str, nums: Sequence[Any], raw: Packed, rest: Optional[Packed]) -> None:
        self.prefix = prefix          # ids are `prefix + hex(number)`; with no prefix `nums` holds them whole
        self.nums = nums
        self.raw = raw
        self.rest = rest

    @classmethod
    def of(cls, prefix: str, nums: list, raws: list, msgs: list, ents: list) -> "Block":
        n = len(raws)
        rest = (msgs if msgs.count(None) < n else None, list(map(list, ents)) if any(ents) else None)
        return cls(prefix, _numbers(nums) if prefix else nums, Packed.of(n, raws),
                   Packed.of(2 * n + sum(map(len, ents)), rest) if any(rest) else None)

    def ids(self) -> list[str]:
        return [f"{self.prefix}{x:x}" for x in self.nums] if self.prefix else self.nums

    def shorten(self) -> None:
        """Ids that were given one by one, as numbers where they can be."""
        whole = None if self.prefix else pool.id_numbers(self.nums)
        if whole is not None:
            self.nums = _numbers(whole[1].tolist())
            self.prefix = whole[0]

    @property
    def nbytes(self) -> int:
        packed = [p for p in (self.raw, self.rest) if p is not None]
        return sum(map(sys.getsizeof, (self, self.nums, *packed, *(p.z for p in packed))))


def _numbers(nums: list) -> Sequence[int]:
    first, n = nums[0], len(nums)
    if nums == list(range(first, first + n)):
        return range(first, first + n)
    return array("I" if max(nums) < 1 << 32 else "Q", nums)


_NOTHING = (None, None)
_ROWS = list(range(_BLOCK_ROWS[1]))


# ------------------------------------------------------------------------------------------- events
class _Own:
    """What was written to an event after it was compressed."""

    __slots__ = ("has_msg", "msg", "fields", "base")

    def __init__(self) -> None:
        self.has_msg, self.msg, self.fields, self.base = False, None, None, None


class ColdLine(EventBase):
    """A line nothing has interpreted: no host, user or fields."""

    __slots__ = ("ts", "sev", "detections", "_blk", "_at", "_own")
    source = sourceId = file = ""          # set per source, on a subclass (`_class_for`)
    host = user = ""

    @property
    def id(self) -> str:
        b = self._blk
        n = b.nums[self._at]
        return f"{b.prefix}{n:x}" if b.prefix else n

    @id.setter
    def id(self, value: str) -> None:
        """Only while the source is being read: once an event is in the pool its id is what others cite."""
        b = self._blk
        if b.prefix or type(b.nums) is not list:
            b.nums, b.prefix = b.ids(), ""
        b.nums[self._at] = value
        if self._at == len(b.nums) - 1:
            b.shorten()

    @property
    def raw(self) -> str:
        p = self._blk.raw
        return (p.open or p.read())[self._at]

    @property
    def entities(self) -> list:
        """A new list each time."""
        p = self._blk.rest
        ents = p and (p.open or p.read())[1]
        return list(ents[self._at]) or EMPTY_LIST if ents else EMPTY_LIST

    @property
    def _msg(self) -> Optional[str]:
        own = self._own
        if own is not None and own.has_msg:
            return own.msg
        p = self._blk.rest
        msgs = p and (p.open or p.read())[0]
        return msgs[self._at] if msgs else None

    @_msg.setter
    def _msg(self, value: Optional[str]) -> None:
        own = self._own = self._own or _Own()
        own.msg, own.has_msg = value, True

    @property
    def fields(self) -> dict:
        own = self._own
        return EMPTY_FIELDS if own is None or own.fields is None else own.fields

    @fields.setter
    def fields(self, value: dict) -> None:
        own = self._own = self._own or _Own()
        own.fields = value

    @property
    def _base_sev(self) -> Optional[str]:
        return None if self._own is None else self._own.base

    @_base_sev.setter
    def _base_sev(self, value: Optional[str]) -> None:
        if value is not None or self._own is not None:
            own = self._own = self._own or _Own()
            own.base = value

    def __reduce__(self) -> tuple:
        return _thaw, (self.__getstate__(),)

    def __setstate__(self, state: tuple) -> None:
        """Become what another copy of this event was. It has to be the same line."""
        new = _thaw(state)
        if (new.raw, new.entities, *_SOURCE(new), new.host, new.user) != (
                self.raw, self.entities, *_SOURCE(self), self.host, self.user):
            raise ValueError(f"{new.id} is not the event stored as {self.id}")
        for name in ("id", "_msg", "fields", "_base_sev"):
            if getattr(self, name) != getattr(new, name):
                setattr(self, name, getattr(new, name))
        self.ts, self.sev, self.detections = new.ts, new.sev, new.detections


class ColdRecord(ColdLine):
    """An interpreted record."""

    __slots__ = ("host", "user", "fields")


def _thaw(state: tuple) -> Event:
    e = Event.__new__(Event)
    e.__setstate__(state)
    return e


@lru_cache(maxsize=512)
def _class_for(base: type, source: tuple) -> type:
    sid, family, file = source
    return type(base.__name__, (base,), {"__slots__": (), "sourceId": sid, "source": family, "file": file})


# ------------------------------------------------------------------------------------------- fields
def _shared_keys(keys: tuple) -> Optional[dict]:
    """A dict with these keys whose COPIES share one key table, or None where that saves nothing.

    CPython does this for the `__dict__` of a class's instances, and a copy of such a dict keeps sharing. A
    copy is an ordinary dict in every other respect; adding a key to it is allowed and affects no other.
    """
    cls = type("_Row", (), {})
    for _ in range(40):           # the table is trimmed to the keys in use as instances are made
        row = cls()
        for k in keys:
            setattr(row, k, "")
    shared = row.__dict__.copy()
    return shared if sys.getsizeof(shared) < sys.getsizeof(dict(shared.items())) else None


def _templates(schemas: list[tuple], known: dict[tuple, Optional[dict]]) -> dict[tuple, Optional[dict]]:
    """`_shared_keys` for the sets of columns that enough rows have."""
    for keys, n in Counter(schemas).items():
        if n >= _SHARE_MIN and keys and keys not in known:
            known[keys] = _shared_keys(keys)
    return known


def _slim(fields: list, known: dict[tuple, Optional[dict]]) -> list:
    """The same dicts, sharing key tables."""
    schemas = list(map(tuple, fields))
    _templates(schemas, known)
    out = []
    for keys, f in zip(schemas, fields):
        shared = known.get(keys)
        if shared is not None:
            row = shared.copy()
            row.update(f)
            f = row
        out.append(f)
    return out


# ------------------------------------------------------------------------------------------- writing
def _set(objs: list, slot: Any, values: Iterable[Any]) -> None:
    deque(map(slot.__set__, objs, values), maxlen=0)


def _make(source: tuple, blks: Iterable[Block], at: Iterable[int], ts: list, sevs: Iterable, dets: Iterable,
          who: Optional[tuple[list, list, list]]) -> list:
    """Events over blocks that exist. `who`: hosts, users, fields - None for lines nothing has interpreted."""
    cls = _class_for(ColdLine if who is None else ColdRecord, source)
    made = list(map(cls.__new__, repeat(cls, len(ts))))
    _set(made, ColdLine.ts, ts)
    _set(made, ColdLine.sev, sevs)
    _set(made, ColdLine.detections, dets)
    _set(made, ColdLine._blk, blks)
    _set(made, ColdLine._at, at)
    _set(made, ColdLine._own, repeat(None))
    if who is not None:
        for slot, values in zip((ColdRecord.host, ColdRecord.user, ColdRecord.fields), who):
            _set(made, slot, values)
    return made


def _worth(items: Sequence[Any], line: Any) -> bool:
    """Is this a source to compress: enough events, or as much text as that many ordinary lines?"""
    least = min_events()
    return least > 0 and (len(items) >= least or sum(map(len, map(line, items))) >= least * _LINE)


def lines_as_events(source: tuple, prefix: str, first: int, raws: list, stamps: list, piece: bool = False) -> list:
    """Events for lines nothing has interpreted, numbered from `first`, in the order given. `source` is its
    (sourceId, source, file); `piece` as for `freeze`."""
    n = len(raws)
    if not raws or (not (piece and min_events()) and not _worth(raws, str)):
        sid, family, file = source
        return [Event(f"{prefix}{k:x}", ts, family, sid, file, "", "", line[:_MSG_DERIVE_LEN], "info", line)
                for k, ts, line in zip(count(first), stamps, raws)]
    nums = list(range(first, first + n))
    order = _pool_order(stamps)
    if order is not None:
        nums, raws, stamps = ([c[i] for i in order] for c in (nums, raws, stamps))
    blks = [Block(prefix, _numbers(nums[i:i + rows]), Packed.of(len(raws[i:i + rows]), raws[i:i + rows]), None)
            for rows in [_rows(raws)] for i in range(0, n, rows)]
    made = _make(source, *_places(blks), stamps, repeat("info", n), repeat(EMPTY_LIST, n), None)
    if order is None:
        return made
    out = [None] * n
    for i, e in zip(order, made):
        out[i] = e
    return out


def _pool_order(stamps: list) -> Optional[list[int]]:
    """How to reorder events with these timestamps into the pool's order, None if they are in it already. A
    block holds events that are neighbours in the pool, so whoever walks the pool opens it once."""
    keys = [t or "~" for t in stamps]
    order = sorted(range(len(keys)), key=keys.__getitem__)
    return None if order == list(range(len(keys))) else order


def _rows(raws: list) -> int:
    return min(max(_BLOCK_ROWS[0], _BLOCK_TEXT * len(raws) // max(1, sum(map(len, raws)))), _BLOCK_ROWS[1])


def _places(blks: list[Block]) -> tuple[Iterable[Block], Iterable[int]]:
    """(block, row in it) of every event, in order."""
    return (chain.from_iterable(repeat(b, b.raw.n) for b in blks),
            chain.from_iterable(range(b.raw.n) for b in blks))


def freeze(events: list, start: int = 0, piece: bool = False) -> int:
    """Swap the parsed events of one source for compressed ones, in place, each at the position it had.

    A source below `min_events` is left as it is, unless the list is only a `piece` of one. So is a list with
    several sources in it. Returns how much of the list is done, which is the `start` for the next call when a
    file is still being read.
    """
    if not (piece and min_events()) and not _worth(events, _RAW):
        return start
    todo = events[start:] if start else list(events)
    at: Sequence[int] = range(start, len(events))
    if set(map(type, todo)) != {Event}:
        at = [i for i, e in zip(at, todo) if type(e) is Event]
        todo = [events[i] for i in at]
    source = set(map(_SOURCE, todo))
    if len(source) > 1:
        return start
    if todo:
        _freeze(events, todo, at, next(iter(source)))
    if not start and not piece:
        for b in dict.fromkeys(map(_BLK, events)):
            if b is not None and not b.prefix:
                b.shorten()
    return len(events)


def _freeze(events: list, todo: list, at: Sequence[int], source: tuple) -> None:
    order = _pool_order(list(map(_TS, todo)))
    if order is not None:
        todo, at = [todo[i] for i in order], [at[i] for i in order]
    ids: list = list(map(_ID, todo))
    prefix, nums = pool.id_numbers(ids) or ("", None)
    known: dict[tuple, Optional[dict]] = {}
    for a in range(0, len(todo), _CHUNK):
        flat = list(chain.from_iterable(map(_ALL, todo[a:a + _CHUNK])))
        raws, msgs, names, ents, ts, sevs, dets, hosts, users, fields, bases = (flat[i::11] for i in range(11))
        del flat
        n = len(raws)
        rows = _rows(raws)
        if nums is not None:
            names = nums[a:a + n].tolist()
        try:
            blks = [Block.of(prefix, *(c[i:i + rows] for c in (names, raws, msgs, ents))) for i in range(0, n, rows)]
        except ValueError:        # something that is not a plain string: the rest stays as it was parsed
            return
        who = (hosts, users, _slim(fields, known)) if any(fields) or any(hosts) or any(users) else None
        made = _make(source, *_places(blks), ts, sevs, dets, who)
        if bases.count(None) < n:
            for e, sev in zip(made, bases):
                e._base_sev = sev
        if type(at) is range:
            events[at[a]:at[a] + n] = made
        else:
            for i, e in zip(at[a:a + n], made):
                events[i] = e
        todo[a:a + n] = repeat(None, n)        # the parsed ones go as their replacements arrive


# ------------------------------------------------------------------------------------------- as bytes
MAGIC = b"IRISCOLD"


def dump(events: Sequence[Any]) -> Optional[bytes]:
    """Compressed events of one source as bytes, or None if they are anything else."""
    if not events or not all(map(isinstance, events, repeat(ColdLine))) or len(set(map(_SOURCE, events))) > 1:
        return None
    blks = {b: i for i, b in enumerate(dict.fromkeys(map(_BLK, events)))}
    who = None
    if any(map(isinstance, events, repeat(ColdRecord))):
        fields = [e.fields for e in events]
        schemas: dict[tuple, int] = {}
        codes = [schemas.setdefault(k, len(schemas)) for k in map(tuple, fields)]
        try:
            who = marshal.dumps(([e.host for e in events], [e.user for e in events], list(schemas), codes,
                                 list(chain.from_iterable(map(dict.values, fields)))))
        except ValueError:
            return None
    own = {i: (o.has_msg, o.msg, o.fields if who is None else None, o.base)
           for i, o in enumerate(map(_OWN, events)) if o is not None}
    return MAGIC + pickle.dumps((
        marshal.version, _SOURCE(events[0]),
        [(b.prefix, b.nums, b.raw.state(), b.rest and b.rest.state()) for b in blks],
        array("I", [blks[e._blk] for e in events]), array("H", map(_AT, events)),
        [e.ts for e in events], [e.sev for e in events],
        {i: e.detections for i, e in enumerate(events) if e.detections}, who, own), protocol=5)


def load(data: bytes) -> list:
    """The events `dump` was given."""
    if data[:len(MAGIC)] != MAGIC:
        raise ValueError("not compressed events")
    version, source, states, where, at, ts, sevs, fired, who, own = pickle.loads(memoryview(data)[len(MAGIC):])
    if version != marshal.version:
        raise ValueError("written by another version of Python")
    blks = [Block(prefix, nums, Packed(*raw), rest and Packed(*rest)) for prefix, nums, raw, rest in states]
    if who is not None:
        hosts, users, schemas, codes, flat = marshal.loads(who)
        known = _templates([schemas[c] for c in codes], {})
        shared = [known.get(keys) for keys in schemas]
        values = iter(flat)
        fields = []
        for c in codes:
            pairs = zip(schemas[c], values)
            if shared[c] is None:
                fields.append(dict(pairs) or EMPTY_FIELDS)
            else:
                row = shared[c].copy()
                row.update(pairs)
                fields.append(row)
        who = (hosts, users, fields)
    out = _make(source, map(blks.__getitem__, where), at, ts, sevs, repeat(EMPTY_LIST), who)
    for i, dets in fired.items():
        out[i].detections = dets
    for i, (has_msg, msg, mine, base) in own.items():
        o = out[i]._own = _Own()
        o.has_msg, o.msg, o.fields, o.base = has_msg, msg, mine, base
    return out


# ------------------------------------------------------------------------------------------- reading
def _runs(events: Sequence[Any]) -> Iterable[tuple[Any, int, int, Optional[list]]]:
    """(block, first, last + 1, their rows in it) of neighbours in `events` - block None: not compressed; rows
    None: the whole block."""
    blks, ats, n = list(map(_BLK, events)), list(map(_AT, events)), len(events)
    a = 0
    while a < n:
        blk = blks[a]
        if blk is not None:
            z = a + blk.raw.n
            if ats[a:z] == _ROWS[:z - a] and blks[a:z].count(blk) == z - a:
                yield blk, a, z, None
                a = z
                continue
        z = a + 1
        while z < n and blks[z] is blk:
            z += 1
        yield blk, a, z, None if blk is None else ats[a:z]
        a = z


def lines(events: Sequence[Any]) -> list[str]:
    """Every event's raw line, a block at a time."""
    if set(map(type, events)) == {Event}:
        return list(map(_RAW, events))
    out: list[str] = []
    for blk, a, z, rows in _runs(events):
        if blk is None:
            out.extend(map(_RAW, events[a:z]))
        else:
            got = blk.raw.open or blk.raw.read(keep=rows is not None)
            out.extend(got if rows is None else [got[i] for i in rows])
    return out


def columns(events: Sequence[Any], raw: bool = True, rest: bool = True, ids: bool = True) -> list[list]:
    """[raw, _msg, host, user, source, file, id, fields, entities], one list each, a block at a time. What is
    not wanted (`rest`: _msg and entities) may come back empty."""
    # flat lists: a tuple per event that outlives the read would count towards a full garbage collection, which
    # walks every event in the pool
    kinds = set(map(type, events))
    if len(kinds) != 1 or Event in kinds:
        if kinds != {Event}:                 # rare: one kind at a time, put back in order
            return _mixed(events, raw, rest, ids)
        flat = list(chain.from_iterable(map(_HOT, events)))
        return [flat[i::9] for i in range(9)]
    n, cls = len(events), kinds.pop()
    raws: list = []
    msgs: list = []
    ents: list = []
    names: list = []
    for blk, a, z, rows in _runs(events):
        keep = rows is not None              # a block read whole has served this walk
        got = [(blk.raw.open or blk.raw.read(keep)) if raw else (),
               *((blk.rest.open or blk.rest.read(keep)) if rest and blk.rest else _NOTHING),
               blk.ids() if ids else ()]
        if rows is not None:
            got = [g and [g[i] for i in rows] for g in got]
        raws += got[0]
        msgs += got[1] or [None] * (z - a)
        ents += got[2] or [EMPTY_LIST] * (z - a)
        names += got[3]
    if issubclass(cls, ColdRecord):
        flat = list(chain.from_iterable(map(_WHO, events)))
        who = [flat[i::3] for i in range(3)]
    else:
        who = [[""] * n, [""] * n, [EMPTY_FIELDS] * n]
    own = list(map(_OWN, events))
    if own.count(None) < n:
        for i, e in enumerate(events):
            if own[i] is not None:
                msgs[i], who[2][i] = e._msg, e.fields
    return [raws, msgs, *who[:2], [cls.source] * n, [cls.file] * n, names, who[2], ents]


def _mixed(events: Sequence[Any], raw: bool, rest: bool, ids: bool) -> list[list]:
    out: list[list] = [[] for _ in range(9)]
    for _kind, run in groupby(events, type):
        for col, more in zip(out, columns(list(run), raw, rest, ids)):
            col.extend(more)
    return out


def numbers(events: Sequence[Any]) -> Optional[tuple[str, np.ndarray]]:
    """The events' ids as (prefix, numbers), when that is how all of them are kept."""
    out: list[int] = []
    prefix = ""
    for blk, _a, _z, rows in _runs(events):
        if blk is None or not blk.prefix or (prefix and blk.prefix != prefix):
            return None
        prefix = blk.prefix
        out.extend(blk.nums if rows is None else [blk.nums[i] for i in rows])
    return (prefix, np.asarray(out, dtype=np.int64)) if out else None


def text_bytes(e: Any) -> float:
    """One compressed event's share of its block."""
    return e._blk.nbytes / e._blk.raw.n
