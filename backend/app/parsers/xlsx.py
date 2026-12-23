"""Excel workbooks. .xlsx/.xlsm are read from their XML (see ooxml.py), legacy .xls through xlrd."""
from __future__ import annotations

import re
from datetime import datetime, time, timedelta
from itertools import chain, islice
from typing import Any, Iterable, Iterator

from .base import OLE2_MAGIC as XLS_MAGIC, BaseParser, ParsedEvent, describe_ole2, memory_is_short, ooxml_error
from .ooxml import Package, attr, local
from .tabular import ColumnRoles, line_event, looks_like_header

Rows = Iterator[tuple[int, list[str], dict[str, str]]]      # (row number, cells, what else to say of it)

XLS_ERROR = "legacy .xls needs the 'xlrd' package (pip install xlrd) - or save the workbook as .xlsx"


def available() -> bool:
    try:
        import openpyxl  # noqa: F401
        return True
    except Exception:
        return False


def _moment(serial: float, epoch: datetime, kind: str = "") -> str:
    """The date, time of day or duration a number stands for, or '' if it is none. `kind` is what its cell
    is formatted as: a `date` cell holds no time of day, so it must not claim midnight."""
    from openpyxl.utils.datetime import from_excel

    try:
        v = from_excel(serial, epoch, timedelta=kind == "duration")
    except (OverflowError, ValueError):
        return ""
    if isinstance(v, timedelta):
        seconds = round(v.total_seconds(), 3)
        whole = int(abs(seconds))
        text = f"{'-' if seconds < 0 else ''}{whole // 3600}:{whole // 60 % 60:02}:{whole % 60:02}"
        return text + f"{abs(seconds) % 1:.3f}"[1:] if seconds % 1 else text
    precision = "milliseconds" if v.microsecond else "seconds"
    if isinstance(v, time):
        return v.isoformat(precision)
    if kind == "date" or (not kind and serial == int(serial)):
        return v.date().isoformat()
    return v.isoformat(timespec=precision) + "Z"


def _number(text: str) -> str:
    """The digits as stored, but `4.5E4` as 45000 and `7.0` as 7."""
    if text.isdecimal():
        return text
    try:
        n = float(text) if "." in text or "E" in text or "e" in text else int(text)
        return str(int(n)) if n == int(n) else str(n)
    except (ValueError, OverflowError):
        return text.strip()


_ESCAPED = re.compile("_x([0-9A-Fa-f]{4})_")


def _string(el: Any) -> str:
    """The text of a string item: its runs joined, without the reading aid (`rPh`) of East Asian text."""
    runs = [t.text or "" for t in el.iter("{*}t") if local(t.getparent().tag) != "rPh"]
    text = "".join(runs)
    if "_x" in text:
        text = _ESCAPED.sub(lambda m: chr(int(m[1], 16)), text)
    return text.strip()


class _Workbook:
    def __init__(self, data: bytes) -> None:
        from openpyxl.utils.datetime import CALENDAR_MAC_1904, CALENDAR_WINDOWS_1900

        self.pkg = pkg = Package(data)
        self.epoch = CALENDAR_WINDOWS_1900
        main = pkg.main("xl/workbook.xml")
        parts = pkg.related(main)
        self.sheets: list[tuple[str, str, str]] = []            # (name, state, part)
        for el in pkg.elements(main, "workbookPr", "sheet"):
            if local(el.tag) == "sheet":
                self.sheets.append((el.get("name", ""), el.get("state", ""), parts.get(attr(el, "id"), ("", "", False))[1]))
            elif el.get("date1904") in ("1", "true"):
                self.epoch = CALENDAR_MAC_1904
        if not self.sheets:                                     # a damaged workbook part: the sheets are still there
            self.sheets = [(n.rpartition("/")[2], "", n) for n in sorted(pkg.names.values()) if "/worksheets/sheet" in n]
        found = {kind: target for kind, target, _ in parts.values()}
        self.strings_part = found.get("sharedStrings", "")
        self.strings: list[str] = []
        for el in pkg.elements(self.strings_part, "si") if self.strings_part else ():
            self.strings.append(_string(el))
            if len(self.strings) % 100_000 == 0 and (why := memory_is_short()):
                pkg.damage[self.strings_part] = why
                break
        self.formats = self._formats(found["styles"]) if "styles" in found else []

    def _formats(self, part: str) -> list[str]:
        """What each cell style shows: 'date', 'datetime', 'duration', or '' for anything but a time."""
        from openpyxl.styles.numbers import BUILTIN_FORMATS, is_date_format, is_timedelta_format

        codes, out = dict(BUILTIN_FORMATS), []
        for el in self.pkg.elements(part, "numFmt", "cellXfs"):
            if local(el.tag) == "numFmt":
                if (el.get("numFmtId") or "").isdecimal() and local(el.getparent().tag) == "numFmts":
                    codes[int(el.get("numFmtId"))] = el.get("formatCode", "")
                continue
            for xf in el:
                n = xf.get("numFmtId") if local(xf.tag) else None
                code = codes.get(int(n) if n and n.isdecimal() else 0, "")
                out.append("duration" if is_timedelta_format(code) else "" if not is_date_format(code)
                           else "datetime" if re.search("[hs]", re.sub(r'"[^"]*"|\\.|\[[^\]]*\]', "", code), re.I) else "date")
        return out

    def rows(self, part: str) -> Rows:
        """Rows as they are stored, wherever they claim to be. What the file says about the size of the
        sheet is not used: many programs write it wrong."""
        strings, formats, epoch = self.strings, self.formats, self.epoch
        columns: dict[str, int] = {}
        macro = "macrosheets/" in part.lower()
        row_no = 0
        for row in self.pkg.elements(part, "row"):
            given = row.get("r") or ""
            row_no = int(given) if given.isdecimal() else row_no + 1
            cells: list[str] = []
            extra: dict[str, str] = {}
            col = -1
            for c in row:
                ref = (c.get("r") or "").rstrip("0123456789")
                at = columns.get(ref)
                if at is None:
                    at = columns[ref] = _column(ref)
                col = at if at >= 0 else col + 1
                text = formula = ""
                for x in c:
                    tag = local(x.tag)
                    if tag == "v":
                        text = x.text or ""
                    elif tag == "f":
                        formula = x.text or ""
                    elif tag == "is":
                        text = _string(x)
                kind = c.get("t")
                if not text:
                    text = "=" + formula if formula else ""
                elif kind == "s":
                    n = int(text) if text.isdecimal() else -1
                    if 0 <= n < len(strings):
                        text = strings[n]
                    else:
                        self.pkg.damage.setdefault(part, "it uses texts that are not in the file")
                        text = ""
                elif kind == "b":
                    text = "False" if text == "0" else "True"
                elif kind is None or kind == "n":
                    style = c.get("s")
                    shown = formats[int(style)] if style and style.isdecimal() and int(style) < len(formats) else ""
                    if shown:
                        try:
                            text = _moment(float(text), epoch, shown) or _number(text)
                        except ValueError:
                            pass
                    else:
                        text = _number(text)
                elif kind != "inlineStr":
                    text = (_ESCAPED.sub(lambda m: chr(int(m[1], 16)), text) if "_x" in text else text).strip()
                # The result of a link formula is its label; what it does is in the formula
                if formula and not text.startswith("=") and (macro or "://" in formula or "|" in formula):
                    extra["formula"] = " | ".join(filter(None, (extra.get("formula"), "=" + formula)))
                if text:
                    if col >= len(cells):
                        cells.extend([""] * (col + 1 - len(cells)))
                    cells[col] = f"{cells[col]} {text}" if cells[col] else text
            yield row_no, cells, extra

    def remarks(self, part: str) -> Iterator[ParsedEvent]:
        """The links on cells, and the comments."""
        related = self.pkg.related(part)
        for el in self.pkg.elements(part, "hyperlink"):
            _, target, outside = related.get(attr(el, "id"), ("", "", False))
            if outside:
                cell = el.get("ref", "")
                yield ParsedEvent(raw=f"Link in {cell}: {target}", msg=f"Link in {cell}: {target}"[:300], undated=True,
                                  fields={"kind": "link", "cell": cell, "url": target})
        for kind, target, _ in related.values():
            if kind != "comments":
                continue
            authors = []
            for el in self.pkg.elements(target, "author", "comment"):
                if local(el.tag) == "author":
                    authors.append((el.text or "").strip())
                    continue
                n = el.get("authorId", "")
                author = authors[int(n)] if n.isdecimal() and int(n) < len(authors) else ""
                cell, text = el.get("ref", ""), _string(el)
                raw = f"Comment on {cell}{' by ' + author if author else ''}: {text}"
                yield ParsedEvent(raw=raw, msg=raw[:300], user=author, undated=True, fields={"kind": "comment", "cell": cell})
            yield from self.pkg.damaged(target, "The comments", {})


def _column(ref: str) -> int:
    """0 for A, 26 for AA; -1 for what is not a column of a sheet."""
    n = 0
    for ch in ref:
        if not "A" <= ch <= "Z" or n > 16384:
            return -1
        n = n * 26 + ord(ch) - 64
    return n - 1 if n <= 16384 else -1


class XlsxParser(BaseParser):
    name = "Excel workbook"
    family = "document.xlsx"
    binary = True
    extensions = (".xlsx", ".xlsm", ".xls")

    def sniff(self, sample: list[str], filename: str = "", head: bytes = b"") -> float:
        lower = filename.lower()
        if lower.endswith((".xlsx", ".xlsm")):
            return 1.0 if head.startswith(b"PK\x03\x04") else 0.7
        if lower.endswith(".xls"):
            return 1.0 if head.startswith(XLS_MAGIC) else 0.7
        return 0.0

    def parse(self, lines: Iterable[str]) -> Iterator[ParsedEvent]:
        return iter(())

    def parse_bytes(self, data: bytes) -> Iterator[ParsedEvent]:
        if data.startswith(XLS_MAGIC):
            if describe_ole2(data):
                raise ooxml_error(data, "xlsx", ValueError("not a workbook"))
            yield from self._parse_xls(data)
            return
        if not available():
            raise RuntimeError("openpyxl is not installed")
        try:
            book = _Workbook(data)
            if not book.sheets:
                raise ValueError("it has no sheets")
        except Exception as exc:
            # A zip that is not a workbook: say what the file is, not what a library made of it
            raise ooxml_error(data, "xlsx", exc) from exc
        yield from book.pkg.damaged(book.strings_part, "The texts of this workbook", {})
        for name, state, part in book.sheets:
            about = {"sheet": name, **({"sheet_state": state} if state and state != "visible" else {})}
            for ev in self._sheet(book.rows(part), about):
                yield ev
            yield from book.pkg.damaged(part, f"Sheet {name}", about)
            for ev in book.remarks(part):
                ev.fields.update(about)
                yield ev
        yield from book.pkg.not_read()

    def _parse_xls(self, data: bytes) -> Iterator[ParsedEvent]:
        try:
            import xlrd
        except Exception:
            raise RuntimeError(XLS_ERROR)
        from openpyxl.utils.datetime import CALENDAR_MAC_1904, CALENDAR_WINDOWS_1900

        try:
            book = xlrd.open_workbook(file_contents=data, on_demand=True, ragged_rows=True)
        except Exception:  # noqa: BLE001 - a damaged one: whatever can still be read
            book = xlrd.open_workbook(file_contents=data, on_demand=True, ragged_rows=True, ignore_workbook_corruption=True)
        epoch = CALENDAR_MAC_1904 if book.datemode else CALENDAR_WINDOWS_1900

        def text(cell: Any) -> str:
            if cell.ctype == xlrd.XL_CELL_DATE:
                return _moment(cell.value, epoch) or _number(str(cell.value))
            if cell.ctype == xlrd.XL_CELL_BOOLEAN:
                return "True" if cell.value else "False"
            if cell.ctype == xlrd.XL_CELL_ERROR:
                return xlrd.error_text_from_code.get(cell.value, "#ERROR")
            return _number(str(cell.value)) if cell.ctype == xlrd.XL_CELL_NUMBER else str(cell.value).strip()

        damage: list[str] = []

        def rows(i: int, about: dict[str, str]) -> Rows:
            # Ends at the damage instead of raising: the reader has rows in hand that it has not passed on
            try:
                sheet = book.sheet_by_index(i)
                if sheet.visibility:
                    about["sheet_state"] = "hidden" if sheet.visibility == 1 else "veryHidden"
                for r in range(sheet.nrows):
                    yield r + 1, [text(c) for c in sheet.row(r)], {}
                book.unload_sheet(i)
            except Exception as exc:  # noqa: BLE001 - the other sheets are still evidence
                damage.append(f"Sheet {about['sheet']} could not be read in full: {exc}")

        for i, name in enumerate(book.sheet_names()):
            about = {"sheet": name}
            yield from self._sheet(rows(i, about), about)
            while damage:
                note = damage.pop()
                yield ParsedEvent(raw=note, msg=note, undated=True, fields={**about, "parse_error": "incomplete"})

    def _sheet(self, rows: Rows, about: dict[str, str]) -> Iterator[ParsedEvent]:
        rows = (r for r in rows if any(r[1]))
        head = list(islice(rows, 12))
        # A title above the table is not its header: that is the first row with more than one cell
        top = next((i for i, r in enumerate(head) if sum(map(bool, r[1])) > 1), 0)
        if not (top + 1 < len(head) and looks_like_header(head[top][1], head[top + 1][1])):
            top = 0
        header: list[str] = []
        if top + 1 < len(head) and looks_like_header(head[top][1], head[top + 1][1]):
            header = [h or f"col{i + 1}" for i, h in enumerate(head.pop(top)[1])]
        roles = ColumnRoles(header or [f"col{i + 1}" for i in range(len(head[0][1]) if head else 0)])
        timed = False
        for n, (row_no, cells, extra) in enumerate(chain(head, rows), start=1):
            extra = {**about, "row": str(row_no), **extra}
            if len(cells) > 256 and len(cells) > 8 * sum(map(bool, cells)):        # a few cells far to the right
                filled = {header[i] if i < len(header) else f"col{i + 1}": c for i, c in enumerate(cells) if c}
                ev = line_event("\t".join(filled.values()), {**extra, **filled})
            elif n <= top:
                ev = line_event("\t".join(filter(None, cells)), extra)
            else:
                ev = roles.event("\t".join(cells).rstrip("\t"), cells, extra)
            # An empty time cell repeats the one above it, but not one of another sheet
            timed = timed or ev.ts is not None
            ev.undated = not timed
            yield ev
            if n % 50_000 == 0 and (why := memory_is_short()):
                note = f"Reading of sheet {about['sheet']} stopped after row {row_no:,}: {why}"
                yield ParsedEvent(raw=note, msg=note, undated=True, fields={**about, "parse_error": "incomplete"})
                return
