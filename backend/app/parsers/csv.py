"""CSV / TSV parser with header-row auto-detection (csv.Sniffer + heuristics)."""
from __future__ import annotations

import csv as _csv
import itertools
import sys
from collections import deque
from typing import Iterable, Iterator, Optional

from .base import BaseParser, ParsedEvent
from .tabular import ColumnRoles, looks_like_header

_CANDIDATES = [",", "\t", ";", "|"]

# The csv module refuses a cell over 128 KB, and a script block or an embedded document is longer than
# that. The bound that matters here is MAX_RECORD.
_csv.field_size_limit(min(sys.maxsize, 2**31 - 1))
# Characters after which a record still inside a quoted cell is a quote nobody closed, not a cell.
MAX_RECORD = 1 << 20
SNIFFER_MAX = 16_384
_NUL_OK = sys.version_info >= (3, 11)      # before that the csv reader raises on a NUL
_NUL_STAND_IN = "\ue000"


def records(lines: Iterable[str], delimiter: str, ncol: int = 0, open_tail: Optional[list[str]] = None,
            bounds_only: bool = False) -> Iterator[tuple[str, list[str]]]:
    """(raw text, cells) of every record in `lines`; blank lines between records are skipped.

    A quoted cell may run over several lines, and they are rejoined. Whether one does is the csv
    reader's call (it asks for another line), not a count of the quotes: `5" disk` in an unquoted cell
    is a complete row. A cell that never closes gives its FIRST line back as a row of its own and
    reading resumes at the second, so one bad row costs one row. So does a record that comes out with
    the wrong number of cells while its first line, split plainly, has exactly `ncol`.

    With `open_tail`, `lines` is a piece of a longer file: the lines of a record still open at its end
    are put there instead of being judged. `bounds_only` skips the rows no quote can affect.
    """
    src = iter(lines)
    back: deque[str] = deque()             # lines handed back by a row that ran away
    taken: list[str] = []                  # the physical lines of the record being read
    fresh = True                           # the reader's next request starts a record
    size = 0
    forced = ""                            # why an open cell was closed for it: "end" or "limit"

    def feed() -> Iterator[str]:
        nonlocal fresh, size, forced
        while True:
            if fresh:
                fresh = False
                line = taken[0]
            else:
                nxt = back.popleft() if back else next(src, None)
                if nxt is None or size > MAX_RECORD:
                    forced = "end" if nxt is None else "limit"
                    if nxt is not None:
                        back.appendleft(nxt)
                    yield '"\n'
                    continue
                line = nxt.rstrip("\r\n")
                taken.append(line)
            size += len(line)
            yield (line if _NUL_OK else line.replace("\x00", _NUL_STAND_IN)) + "\n"

    reader = _csv.reader(feed(), delimiter=delimiter)
    while True:
        line = back.popleft() if back else next(src, None)
        if line is None:
            return
        line = line.rstrip("\r\n")
        if '"' not in line:
            if not bounds_only and line.strip():
                yield line, line.split(delimiter)
            continue
        taken[:] = (line,)
        fresh, size, forced = True, 0, ""
        cells = next(reader)
        if forced == "end" and open_tail is not None:
            open_tail.extend(taken)
            return
        raw = line
        if len(taken) > 1 or forced:
            plain = line.split(delimiter)
            if forced or (len(plain) == ncol and (len(cells) != ncol or _two_rows(taken, delimiter, ncol))):
                back.extendleft(reversed(taken[1:]))
                if len(plain) == ncol:
                    yield line, plain
                    continue
                cells = next(_csv.reader(((line if _NUL_OK else line.replace("\x00", _NUL_STAND_IN)) + '"',),
                                         delimiter=delimiter))
            else:
                raw = "\n".join(taken)
        if not _NUL_OK and "\x00" in raw:
            cells = [c.replace(_NUL_STAND_IN, "\x00") for c in cells]
        yield raw, cells


def _two_rows(taken: list[str], delimiter: str, ncol: int) -> bool:
    """Do these joined lines look like separate rows whose stray quotes paired up? Yes when the second
    is a full row by itself and the quote that closed the cell was not at the end of one."""
    if len(taken[1].split(delimiter)) != ncol:
        return False
    try:
        next(_csv.reader((t.replace("\x00", _NUL_STAND_IN) + "\n" for t in taken), delimiter=delimiter, strict=True))
    except _csv.Error:
        return True
    return False


def open_record(lines: list[str], delimiter: str, ncol: int = 0) -> int:
    """How many lines at the end of `lines` belong to a record that is not finished there: the ones to
    carry into the next piece when a file is read in pieces. Decided by `records` itself, because the
    two halves have to be cut where the reader would have cut them."""
    tail: list[str] = []
    deque(records(lines, delimiter, ncol, open_tail=tail, bounds_only=True), maxlen=0)
    return len(tail)


def sniff_dialect(lines: list[str]) -> Optional[str]:
    """Return the most likely delimiter or None if the sample doesn't look tabular."""
    text = "\n".join(lines[:50])
    delim = None
    # The Sniffer's quote regex backtracks: 6 s on 50 rows of a 200-column quoted export. It is a second
    # opinion on the column count below, which on rows that wide needs none.
    if len(text) <= SNIFFER_MAX:
        try:
            delim = _csv.Sniffer().sniff(text, delimiters="".join(_CANDIDATES)).delimiter
        except _csv.Error:
            pass
    best, best_score = None, 0.0
    for cand in _CANDIDATES:
        counts = [l.count(cand) for l in lines if l.strip()]
        if not counts or max(counts) == 0:
            continue
        # consistency of column count across rows
        # `open_tail`: a record the sample cuts off says nothing about the file
        widths = [len(cells) for _, cells in records(lines[:100], cand, open_tail=[])]
        if not widths:
            continue
        common = max(set(widths), key=widths.count)
        if common < 2:
            continue
        score = widths.count(common) / len(widths) * (1 + min(common, 10) / 20)
        if cand == delim:
            score += 0.15
        if score > best_score:
            best, best_score = cand, score
    return best


class CsvParser(BaseParser):
    name = "CSV (header)"
    family = "delimited.csv"
    chunkable = True
    quoted = True      # a quoted cell may contain newlines — chunk boundaries must respect quote parity

    def __init__(self, delimiter: Optional[str] = None) -> None:
        self.delimiter = delimiter
        self.header: Optional[list[str]] = None
        self.guessed: list[str] = []
        self.mapping = None

    def sniff(self, sample: list[str], filename: str = "", head: bytes = b"") -> float:
        lines = [l for l in sample if l.strip()][:200]
        if len(lines) < 2:
            return 0.0
        if any(l.lstrip().startswith(("{", "<", "[")) for l in lines[:5]):
            return 0.0
        d = sniff_dialect(lines)
        if not d:
            return 0.0
        rows = [cells for _, cells in records(lines[:100], d, open_tail=[])]
        if len(rows) < 2 or not looks_like_header(rows[0], rows[1]):
            return 0.0
        widths = [len(r) for r in rows if r]
        common = max(set(widths), key=widths.count)
        consistency = widths.count(common) / len(widths)
        roles = ColumnRoles(rows[0])
        known = sum(1 for r in (roles.ts, roles.host, roles.user, roles.msg, roles.level) if r is not None)
        conf = 0.55 + 0.25 * consistency + 0.05 * min(known, 3)
        lower = filename.lower()
        if lower.endswith((".csv", ".tsv")):
            conf += 0.05
        return round(min(0.95, conf), 3)

    def parse(self, lines: Iterable[str]) -> Iterator[ParsedEvent]:
        it = iter(lines)
        buffer: list[str] = []             # blank lines are kept: one may be inside a quoted cell
        filled: list[str] = []
        for line in it:
            line = line.rstrip("\r\n")
            buffer.append(line)
            if line.strip():
                filled.append(line)
                if len(filled) >= 100:
                    break
        if not filled:
            return
        d = self.delimiter or sniff_dialect(filled) or ","
        self.delimiter = d
        first_two = list(itertools.islice(records(buffer, d), 2))
        head_rows = [cells for _, cells in first_two]
        start = 0
        if looks_like_header(head_rows[0], head_rows[1] if len(head_rows) > 1 else None):
            header = [" ".join(h.split()) or f"col{i + 1}" for i, h in enumerate(head_rows[0])]
            start = buffer.index(filled[0]) + first_two[0][0].count("\n") + 1
        else:
            header = [f"col{i + 1}" for i in range(max(len(r) for r in head_rows))]
        self.header = header
        self.guessed = list(header)
        self.roles = ColumnRoles(header)
        # ONE pass over the warm-up lines AND the rest of the file: a quoted cell may straddle the seam
        yield from self.resume(itertools.chain(buffer[start:], it))

    def unfinished(self, lines: list[str]) -> int:
        return open_record(lines, self.delimiter, len(self.header))

    def resume(self, lines: Iterable[str]) -> Iterator[ParsedEvent]:
        event = self.roles.event
        for raw, cells in records(lines, self.delimiter, len(self.header)):
            yield event(raw, cells)
