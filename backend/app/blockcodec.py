"""One block codec for everything Iris stores compressed: the search index on disk, the parsed-pool
cache, and event payloads held compressed in memory.

zstd when a binding is there, zlib otherwise, and every block says which one wrote it in its first
byte - so a cache written by a build with zstd is still readable by one without a zstd COMPRESSOR
only if that build can decompress it, and when it cannot, `decompress` raises `CodecUnavailable`
rather than returning something. Every caller here is a cache or can re-read its source, so "I cannot
read this" is a miss; bytes that are not what was written would be fabricated evidence.

Why zstd at all: log text is extremely repetitive (6-12x at level 1-3), decompression runs at
~1 GB/s per core against the ~130 MB/s a Docker bind mount on Windows reads at, and the binding
releases the GIL - so blocks decompress in parallel on plain threads. zlib is the same idea at a
quarter of the speed; it exists so the app never REQUIRES a native wheel to start.

Thread safety: a zstd context may not be shared between threads, so contexts are thread-local.
"""
from __future__ import annotations

import threading
import zlib
from typing import Any, Union

Buffer = Union[bytes, bytearray, memoryview]

RAW, ZLIB, ZSTD = 0, 1, 2
DEFAULT_LEVEL = 1          # measured on real exports: level 3 buys ~3 % of size for twice the time
# A block that does not shrink is stored as it is: decompressing incompressible bytes is pure cost.
_MIN_GAIN = 0.97

_local = threading.local()


class CodecUnavailable(ValueError):
    """The block was written with a codec this install cannot read."""


def _load() -> tuple[str, Any]:
    for name in ("zstandard", "compression.zstd", "backports.zstd"):
        try:
            mod = __import__(name, fromlist=["_"])
            return ("zstandard" if name == "zstandard" else "stdlib"), mod
        except ImportError:
            continue
    return "", None


_KIND, _MOD = _load()
NAME = "zstd" if _MOD is not None else "zlib"


def _compressor(level: int) -> Any:
    table = getattr(_local, "c", None)
    if table is None:
        table = _local.c = {}
    got = table.get(level)
    if got is None:
        got = table[level] = _MOD.ZstdCompressor(level=level)
    return got


def compress(data: Buffer, level: int = DEFAULT_LEVEL) -> bytes:
    """One self-describing block: a codec byte, then the payload."""
    n = len(data) if not isinstance(data, memoryview) else data.nbytes
    if n < 64:
        return b"\x00" + bytes(data)
    if _KIND == "zstandard":
        body, tag = _compressor(level).compress(data), b"\x02"
    elif _KIND == "stdlib":
        # the options API of the stdlib module: a one-shot call with the size in the frame header
        body, tag = _MOD.compress(data, level=level), b"\x02"
    else:
        body, tag = zlib.compress(data, 1 if level <= 3 else 6), b"\x01"
    if len(body) >= n * _MIN_GAIN:
        return b"\x00" + bytes(data)
    return tag + body


def decompress(block: Buffer, size: int = 0) -> bytes:
    """What `compress` was given. `size` (the original length, if the caller stored it) is checked:
    a block that decompresses to anything else is damaged, and is refused rather than returned."""
    view = memoryview(block)
    if not view.nbytes:
        raise ValueError("empty block")
    tag, body = view[0], view[1:]
    if tag == RAW:
        out = bytes(body)
    elif tag == ZLIB:
        out = zlib.decompress(body)
    elif tag == ZSTD:
        if _MOD is None:
            raise CodecUnavailable("this block is zstd and no zstd binding is installed")
        if _KIND == "zstandard":
            d = getattr(_local, "d", None)
            if d is None:
                d = _local.d = _MOD.ZstdDecompressor()
            out = d.decompress(body, max_output_size=size)
        else:
            out = _MOD.decompress(body)
    else:
        raise ValueError(f"unknown block codec {tag}")
    if size and len(out) != size:
        raise ValueError(f"block decompressed to {len(out)} bytes, expected {size}")
    return out
