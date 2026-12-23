"""Random access to the lines of a very large log, for the raw viewer.

A page deep in a multi-gigabyte file used to be found by reading the file from its start. One pass now
records, per block of about a megabyte, where it starts and how many lines end before it; a page then
reads one or two blocks. Compressed logs work the same way: the decompressor is saved every so often
and a page resumes from the nearest copy.

Lines end at "\\n", "\\r" or "\\r\\n" and nowhere else, as when a file is opened as text.
"""
from __future__ import annotations

import codecs
import struct
import tarfile
import threading
import zipfile
import zlib
from array import array
from bisect import bisect_left, bisect_right
from collections import OrderedDict
from itertools import accumulate
from pathlib import Path
from typing import Callable, Iterable, Iterator, Optional

import numpy as np

from .parsers import archives

CHUNK = 1 << 20
MARK_EVERY = 16 << 20       # decompressed bytes between saved decompressors (about 50 KB each)
MAX_MARKS = 256             # past it every other one is dropped and the distance doubles
MATCH_EVERY = 256           # matches between resume points of a find
KEEP_BYTES = 4 << 20        # matching lines kept as text per find; past it a page is re-read
NEAR = 500                  # lines read either side of where an event should be, before the whole file
MAX_FILES = 6               # files with an index in memory
MAX_FINDS = 3               # finds remembered per file
BOM = b"\xef\xbb\xbf"


# ------------------------------------------------------------------ where the bytes come from
class File:
    def __init__(self, path) -> None:
        self.path = path

    def chunks(self, offset: int, record: bool = False) -> Iterator[bytes]:
        with open(self.path, "rb") as fh:
            fh.seek(offset)
            while data := fh.read(CHUNK):
                yield data


class Span:
    """A member stored inside another source: a tar entry, or a zip entry that is not compressed."""

    def __init__(self, inner, start: int, size: int) -> None:
        self.inner, self.start, self.size = inner, start, size

    def chunks(self, offset: int, record: bool = False) -> Iterator[bytes]:
        left = self.size - offset
        if left <= 0:
            return
        for data in self.inner.chunks(self.start + offset, record):
            yield data[:left]
            left -= len(data)
            if left <= 0:
                return


class _Stepped:
    """A source that can only be read forwards, entered through saved states. A state is
    (offset in the output, offset in the file, something `_resume` can continue from)."""

    def __init__(self, path) -> None:
        self.path = path
        self.marks: list[tuple[int, int, object]] = []
        self.every = MARK_EVERY

    def _mark(self, out: int, pos: int, state: Callable[[], object]) -> None:
        if out - (self.marks[-1][0] if self.marks else 0) < self.every:
            return
        self.marks.append((out, pos, state()))
        if len(self.marks) > MAX_MARKS:
            self.marks = self.marks[1::2]
            self.every *= 2

    def chunks(self, offset: int, record: bool = False) -> Iterator[bytes]:
        marks = self.marks
        i = bisect_right(marks, offset, key=lambda m: m[0]) - 1 if marks else -1
        out, pos, state = marks[i] if i >= 0 else (0, 0, None)
        for data in self._run(out, pos, state, record):
            end = out + len(data)
            if end > offset:
                yield data[offset - out:] if out < offset else data
            out = end

    def _run(self, out: int, pos: int, state, record: bool) -> Iterator[bytes]:
        raise NotImplementedError


class Inflate(_Stepped):
    """A gzip file, or one deflated zip entry (`wbits=-15`, `start`/`size` = its compressed bytes)."""

    def __init__(self, path, wbits: int = 31, start: int = 0, size: Optional[int] = None) -> None:
        super().__init__(path)
        self.wbits, self.start, self.size = wbits, start, size

    def _run(self, out: int, pos: int, state, record: bool) -> Iterator[bytes]:
        left = None if self.size is None else self.size - pos
        d = state.copy() if state is not None else zlib.decompressobj(self.wbits)
        buf = b""
        with open(self.path, "rb") as fh:
            fh.seek(self.start + pos)

            def more() -> bytes:
                nonlocal left
                data = fh.read(CHUNK // 4 if left is None else min(CHUNK // 4, left))
                if left is not None:
                    left -= len(data)
                return data

            while True:
                if d.eof:
                    if self.wbits < 0:
                        return
                    buf = d.unused_data.lstrip(b"\0")       # padding between gzip members
                    while not buf:
                        buf = more()
                        if not buf:
                            return
                        buf = buf.lstrip(b"\0")
                    d = zlib.decompressobj(self.wbits)
                elif not buf:
                    buf = more()
                if record:
                    self._mark(out, fh.tell() - self.start - len(buf), d.copy)
                keep = d.copy()
                try:
                    data = d.decompress(buf, CHUNK)
                    if not buf and not data and not d.eof:
                        raise OSError("the compressed data ends early")
                except (zlib.error, OSError):
                    if self.wbits < 0:
                        raise
                    # a .gz that is damaged from here on: ingest kept what comes before, and said so
                    data = archives.inflate_to_the_damage(keep, buf)
                    if not out and not data:
                        raise
                    yield data
                    return
                buf = d.unconsumed_tail
                if data:
                    out += len(data)
                    yield data


class Transcoded(_Stepped):
    """A text log in another encoding, read as the UTF-8 the parsers were given."""

    def __init__(self, path, codec: str) -> None:
        super().__init__(path)
        self.codec = codec

    def _run(self, out: int, pos: int, state, record: bool) -> Iterator[bytes]:
        dec = codecs.getincrementaldecoder(self.codec)("iris-latin1" if self.codec == "cp1252" else "replace")
        if state is not None:
            dec.setstate(state)
        with open(self.path, "rb") as fh:
            fh.seek(pos)
            while True:
                if record:
                    self._mark(out, fh.tell(), dec.getstate)
                raw = fh.read(CHUNK)
                data = dec.decode(raw, not raw).encode("utf-8")
                if data:
                    out += len(data)
                    yield data
                if not raw:
                    return


class Forward:
    """Whatever has no cheaper way in: read from the start, dropping what comes before `offset`."""

    def __init__(self, opener: Callable[[], object]) -> None:
        self.opener = opener

    def chunks(self, offset: int, record: bool = False) -> Iterator[bytes]:
        got = self.opener()
        if isinstance(got, bytes):
            for i in range(offset, len(got), CHUNK):
                yield got[i:i + CHUNK]
            return
        with got as fh:
            while data := fh.read(CHUNK):
                if offset < len(data):
                    yield data[offset:] if offset else data
                    offset = 0
                else:
                    offset -= len(data)


def source_for(path, member: str = ""):
    """The reader for a source's bytes; `member` is its provenance path inside a container, or ''."""
    if not member:
        return File(path)
    parts = member.split("!")
    name, codec = archives.split_transcode(member)
    if codec and "!" not in name:
        return Transcoded(path, codec)
    if len(parts) == 2:
        found = _member(path, parts[1], member)
        if found is not None:
            return found
    return Forward(lambda: archives.read_member(path, member))


def _member(path, want: str, member: str):
    """The member read in place, when its container allows it."""
    with open(path, "rb") as fh:
        head = fh.read(archives.SNIFF_BYTES)
        if head.startswith(archives.ZIP_MAGIC):
            with zipfile.ZipFile(fh) as zf:
                info = next((i for i in zf.infolist() if not i.is_dir()
                             and archives.safe_member_name(i.filename) == want), None)
            if info is None or info.flag_bits & 1:
                return None
            fh.seek(info.header_offset + 26)
            name, extra = struct.unpack("<HH", fh.read(4))
            start = info.header_offset + 30 + name + extra
            if info.compress_type == zipfile.ZIP_STORED:
                return Span(File(path), start, info.file_size)
            if info.compress_type == zipfile.ZIP_DEFLATED:
                return Inflate(path, -15, start, info.compress_size)
            return None
    gz = head.startswith(archives.GZIP_MAGIC)
    stream = archives.open_member_stream(path, member)
    if stream is not None:
        with stream:
            first = stream.read(archives.SNIFF_BYTES)
        if first.startswith(archives.ZIP_MAGIC) or archives._is_tar(first):
            return None                     # a container inside the compressed file: read_member walks it
        return Inflate(path) if gz else Forward(lambda: archives.open_member_stream(path, member))
    try:
        with tarfile.open(path) as tf:
            while (m := tf.next()) is not None:
                if m.isfile() and archives.safe_member_name(m.name) == want:
                    if m.issparse():
                        return None
                    if gz:
                        return Span(Inflate(path), m.offset_data, m.size)
                    return None if archives.single_codec(head) else Span(File(path), m.offset_data, m.size)
    except (tarfile.TarError, OSError, EOFError):
        pass
    return None


def first_bytes(src, n: int) -> bytes:
    got = b""
    for data in src.chunks(0):
        got += data[:n]
        if len(got) >= n:
            break
    return got[:n]


# ------------------------------------------------------------------ lines
def _blocks(src, offset: int, record: bool = False) -> Iterator[tuple[int, bytes]]:
    """(offset, bytes) with no "\\r\\n" cut in half: a "\\r" that ends a chunk waits for the next one."""
    held = b""
    for data in src.chunks(offset, record):
        if held:
            data, held = held + data, b""
        if data.endswith(b"\r"):
            data, held = data[:-1], b"\r"
        if data:
            yield offset, data
            offset += len(data)
    if held:
        yield offset, held


def _whole_lines(blocks: Iterable[tuple[int, bytes]], start: int) -> Iterator[tuple[int, bytes]]:
    """The same blocks, cut only after a line end (the last one may have none)."""
    held: list[bytes] = []
    for _, block in blocks:
        cut = block.rfind(b"\n") + 1
        cut = max(cut, block.rfind(b"\r", cut) + 1)
        if not cut:
            held.append(block)
            continue
        whole = b"".join((*held, block[:cut])) if held else block[:cut]
        yield start, whole
        start += len(whole)
        held = [block[cut:]] if cut < len(block) else []
    if held:
        yield start, b"".join(held)


def _ends(block: bytes) -> int:
    data = np.frombuffer(block, np.uint8)       # bytes.count takes ten times as long for one byte
    lf = data == 10
    n = np.count_nonzero(lf)
    if b"\r" in block:
        cr = data == 13
        n += np.count_nonzero(cr) - np.count_nonzero(cr[:-1] & lf[1:])
    return int(n)


def _body(line: bytes) -> bytes:
    if line.endswith(b"\r\n"):
        return line[:-2]
    return line[:-1] if line.endswith((b"\n", b"\r")) else line


class LineIndex:
    """`total` lines, and any run of them without reading what comes before."""

    def __init__(self, src, read: bool = True) -> None:
        self.src = src
        self.starts, self.before = array("q"), array("q")
        self.base = 3 if first_bytes(src, 3) == BOM else 0
        self.total = 0
        if read:
            for _ in self.reading():
                pass

    def reading(self) -> Iterator[tuple[int, bytes]]:
        """The file's blocks, indexed as they pass, so that a first find reads the file once and not twice.
        `read=False` leaves this to the caller, who must run it to the end."""
        ends, last = 0, b"\n"
        for off, block in _blocks(self.src, self.base, record=True):
            self.starts.append(off)
            self.before.append(ends)
            ends += _ends(block)
            last = block[-1:]
            yield off, block
        self.total = ends + (last not in b"\r\n")

    def page(self, first: int, count: int, clip: int) -> list[tuple[int, bytes]]:
        """Up to `count` lines from line `first` (both from 0) as (number from 1, first `clip` bytes)."""
        out: list[tuple[int, bytes]] = []
        if first >= self.total or count <= 0:
            return out
        # the block holding the line end before `first`: the line itself starts right after it
        b = max(0, bisect_left(self.before, first) - 1)
        skip, pos, line = first - self.before[b], self.starts[b], first
        cur, size = b"", 0
        while pos >= 0:
            at, pos = pos, -1
            for off, block in _blocks(self.src, at):
                if skip:        # a source entered here may cut its blocks elsewhere: count, do not assume
                    ends = _ends(block)
                    if ends < skip:
                        skip -= ends
                        continue
                for part in block.splitlines(True)[skip:]:
                    body = _body(part)
                    if size < clip:
                        cur += body[:clip - size]
                    size += len(body)
                    if len(body) < len(part):
                        out.append((line + 1, cur))
                        if len(out) == count:
                            return out
                        line, cur, size = line + 1, b"", 0
                skip = 0
                if size > clip:
                    # nothing more of this line is shown: go straight to the block that ends it
                    nxt = self.starts[bisect_right(self.before, line) - 1]
                    if nxt > off + len(block):
                        pos = nxt
                        break
        if size:
            out.append((line + 1, cur))
        return out


def line_of(index: LineIndex, raw: str, near: int) -> tuple[Optional[int], bool]:
    """(the line holding `raw`, from 1, whether `raw` is all of it). `near` is the line it should be on,
    from 0: the same text is often in a log many times, and the copy closest to it is the one meant."""
    needle = raw[:400]
    if "\n" in needle or "\r" in needle:
        return None, False
    size = len(raw.encode("utf-8", "replace")) + 64
    same = [n for n, body in index.page(max(0, near - NEAR), 2 * NEAR, size)
            if body.decode("utf-8", "replace").strip() == raw]
    if same:
        return min(same, key=lambda n: abs(n - 1 - near)), True
    probe = max(needle.split("\ufffd"), key=len).encode("utf-8", "replace")     # the part the file has as it is
    line, loose = 0, None
    for _, block in _whole_lines(_blocks(index.src, index.base), index.base):
        if probe in block:
            for i, part in enumerate(block.splitlines(True), line + 1):
                if probe in part:
                    text = part.decode("utf-8", "replace")
                    if text.strip() == raw:
                        return i, True
                    if loose is None and needle in text:
                        loose = i
        line += _ends(block)
    return loose, False


class Find:
    """The lines holding `needle`, case-insensitively, with their exact number."""

    def __init__(self, index: LineIndex, needle: str, clip: int, blocks: Optional[Iterable] = None) -> None:
        self.index, self.needle, self.clip = index, needle.lower(), clip
        self.total = 0
        self.kept: list[tuple[int, bytes]] = []
        self.marks: list[tuple[int, int]] = []      # (line, offset) of every MATCH_EVERY-th match
        room = KEEP_BYTES
        for start, line, lines, hits in self._scan(0, index.base, blocks):
            due = range(-self.total % MATCH_EVERY, len(hits), MATCH_EVERY)
            if due:
                at = list(accumulate(map(len, lines), initial=start))
                self.marks += [(line + hits[j], at[hits[j]]) for j in due]
            if room > 0:
                got = [(line + i + 1, _body(lines[i])[:clip]) for i in hits]
                self.kept += got
                room -= sum(len(t) + 120 for _, t in got)
            self.total += len(hits)

    def _scan(self, line: int, offset: int,
              blocks: Optional[Iterable] = None) -> Iterator[tuple[int, int, list[bytes], list[int]]]:
        """(offset, first line, lines, which of them match) for each block with a match."""
        needle = self.needle
        if "\n" in needle or "\r" in needle:
            return
        raw = needle.encode("utf-8", "replace")
        for start, block in _whole_lines(blocks or _blocks(self.index.src, offset), offset):
            # On bytes, lower() folds A-Z only. That is the whole story for an ASCII needle, except for
            # the two characters whose lower case is an ASCII letter: the Kelvin sign and dotted I.
            if needle.isascii() and not (("k" in needle and b"\xe2\x84\xaa" in block)
                                         or ("i" in needle and b"\xc4\xb0" in block)):
                low = block.lower() if raw.upper() != raw else block        # an address has no case
                hits = [i for i, l in enumerate(low.splitlines(True)) if raw in l] if raw in low else []
            elif needle in block.decode("utf-8", "replace").lower():
                hits = [i for i, l in enumerate(block.splitlines(True))
                        if needle in l.decode("utf-8", "replace").lower()]
            else:
                hits = []
            if hits:
                lines = block.splitlines(True)
                yield start, line, lines, hits
                line += len(lines)
            else:
                line += _ends(block)

    def page(self, first: int, count: int) -> list[tuple[int, bytes]]:
        if first + count <= len(self.kept) or len(self.kept) == self.total:
            return self.kept[first:first + count]
        if first >= self.total:
            return []
        skip = first % MATCH_EVERY
        out: list[tuple[int, bytes]] = []
        for _, line, lines, hits in self._scan(*self.marks[first // MATCH_EVERY]):
            out += [(line + i + 1, _body(lines[i])[:self.clip]) for i in hits[skip:skip + count - len(out)]]
            skip = max(0, skip - len(hits))
            if len(out) >= count:
                break
        return out


# ------------------------------------------------------------------ what is kept between requests
class Log:
    """One file of the viewer. The first page or find reads all of it once, a new find once more."""

    def __init__(self, path: Path, member: str) -> None:
        self.path, self.member = path, member
        self.lock = threading.Lock()        # two requests for one file read it once
        self._src = None
        self._head: Optional[bytes] = None
        self._index: Optional[LineIndex] = None
        self._finds: "OrderedDict[str, Find]" = OrderedDict()

    def head(self) -> bytes:
        """The first 8 KB, enough to tell text from binary before reading anything else."""
        with self.lock:
            if self._head is None:
                self._src = source_for(self.path, self.member)
                self._head = first_bytes(self._src, 8192)
            return self._head

    def page(self, first: int, count: int, clip: int, needle: str = "") -> tuple[int, int, list[tuple[int, bytes]]]:
        """(lines in the file, lines matching `needle`, the page), each line cut to `clip` bytes."""
        self.head()
        with self.lock:
            index, find = self._index, None
            if index is None and needle and not ("\n" in needle or "\r" in needle):
                index = LineIndex(self._src, read=False)
                find = self._finds[needle] = Find(index, needle, clip, index.reading())
            index = self._index = index or LineIndex(self._src)
            if needle:
                find = find or self._finds.get(needle)
                if find is None:
                    find = self._finds[needle] = Find(index, needle, clip)
                self._finds.move_to_end(needle)
                while len(self._finds) > MAX_FINDS:
                    self._finds.popitem(last=False)
        if find is None:
            return index.total, index.total, index.page(first, count, clip)
        return index.total, find.total, find.page(first, count)

    def locate(self, raw: str, near: int, around: int, clip: int) -> tuple[int, Optional[int], bool, list[tuple[int, bytes]]]:
        """(lines in the file, the line of `raw`, whether that is the whole line, the lines `around` it)."""
        self.head()
        with self.lock:
            index = self._index = self._index or LineIndex(self._src)
        line, exact = line_of(index, raw, near)
        if line is None:
            return index.total, None, False, []
        first = max(0, line - 1 - around)
        return index.total, line, exact, index.page(first, line + around - first, clip)


_logs: "OrderedDict[tuple, Log]" = OrderedDict()
_logs_lock = threading.Lock()


def log_for(path: Path, member: str = "") -> Log:
    st = path.stat()
    key = (str(path), st.st_size, st.st_mtime_ns, member)
    with _logs_lock:
        log = _logs.get(key)
        if log is None:
            log = _logs[key] = Log(path, member)
        _logs.move_to_end(key)
        while len(_logs) > MAX_FILES:
            _logs.popitem(last=False)
        return log
