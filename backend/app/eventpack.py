"""Events as bytes: what a parse worker hands back, and what the parsed-file cache keeps on disk.

One format for both, so the block a worker made is written to the cache as it is instead of being packed a
second time by the one process that is also serving requests.
"""
from __future__ import annotations

import gc
import pickle
from contextlib import contextmanager
from typing import Iterator, Optional, Sequence

from . import blockcodec, cold
from .models import Event


def pack(events: Sequence[Event]) -> tuple[bytes, int]:
    """(the compressed block, its size unpacked). Plain tuples: pickling the objects costs twice as much."""
    events = list(events)
    cold.freeze(events, piece=True)
    rows = cold.dump(events) or pickle.dumps([e.__getstate__() for e in events], protocol=pickle.HIGHEST_PROTOCOL)
    return blockcodec.compress(rows), len(rows)


def pack_lines(events: Sequence[Event]) -> Optional[tuple[bytes, int]]:
    """The same for lines nobody has interpreted, whose events are the line, its time and the file: a
    fifth of the work both ways. The ids are left out. None when a "line" holds a line break."""
    text = "\n".join([e.raw for e in events])
    if text.count("\n") != len(events) - 1:
        return None
    e = events[0]
    rows = pickle.dumps((e.source, e.sourceId, e.file, [e.ts for e in events], text), protocol=pickle.HIGHEST_PROTOCOL)
    return blockcodec.compress(rows), len(rows)


def is_line(e: Event) -> bool:
    """Is there nothing more to this event than what `pack_lines` keeps?"""
    return not (e.detections or e.fields or e.entities or e.host or e.user) and e.sev == "info" and e.msg == e.raw[:200]


def unpack(rows: bytes) -> list[Event]:
    """The events of a DECOMPRESSED block, every attribute exactly as it was packed (`Event.__init__`
    would derive some of them again)."""
    if rows[:len(cold.MAGIC)] == cold.MAGIC:
        return cold.load(rows)
    cls, restore, out = Event, Event.__setstate__, []
    packed = pickle.loads(rows)
    if type(packed) is tuple:
        source, sid, file, stamps, text = packed
        return [cls("", ts, source, sid, file, "", "", line[:200], "info", line)
                for ts, line in zip(stamps, text.split("\n"), strict=True)]
    for row in packed:
        e = cls.__new__(cls)
        restore(e, row)
        out.append(e)
    return out


@contextmanager
def gc_paused() -> Iterator[None]:
    """Millions of new objects and no garbage among them: the collector would walk the growing pool again
    and again. Measured, that was half of a load. Two at once cannot leave it off: the first one in is the
    only one that saw it on, and it turns it back on."""
    was = gc.isenabled()
    gc.disable()
    try:
        yield
    finally:
        if was:
            gc.enable()
