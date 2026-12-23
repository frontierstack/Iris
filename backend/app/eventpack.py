"""Events as bytes: what a parse worker hands back, and what the parsed-file cache keeps on disk.

One format for both, so the block a worker made is written to the cache as it is instead of being packed a
second time by the one process that is also serving requests.
"""
from __future__ import annotations

import gc
import pickle
from contextlib import contextmanager
from typing import Iterator, Sequence

from . import blockcodec
from .models import Event


def pack(events: Sequence[Event]) -> tuple[bytes, int]:
    """(the compressed block, its size unpacked). Plain tuples: pickling the objects costs twice as much."""
    rows = pickle.dumps([e.__getstate__() for e in events], protocol=pickle.HIGHEST_PROTOCOL)
    return blockcodec.compress(rows), len(rows)


def unpack(rows: bytes) -> list[Event]:
    """The events of a DECOMPRESSED block, every attribute exactly as it was packed (`Event.__init__`
    would derive some of them again)."""
    cls, restore, out = Event, Event.__setstate__, []
    for row in pickle.loads(rows):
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
