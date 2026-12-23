"""Word documents: one event per line of text and per table row, in the order of the document, then the
headers, footers, notes and comments. Read from the XML (see ooxml.py)."""
from __future__ import annotations

import re
from typing import Any, Iterable, Iterator

from ..normalize import parse_ts
from .base import BaseParser, ParsedEvent, memory_is_short, ooxml_error
from .ooxml import Package, attr, local
from .tabular import line_event

# The parts beside the text itself, by the kind of relationship: what its lines are called
SIDE_PARTS = {"header": "header", "footer": "footer", "footnotes": "footnote", "endnotes": "endnote", "comments": "comment"}
_SKIPPED = {"Fallback", "pPr", "rPr", "tblPr", "tcPr", "trPr", "sdtPr"}     # Fallback repeats its Choice
_FIELD_ADDRESS = re.compile(r'"?([a-zA-Z][a-zA-Z0-9+.-]+:[^"\s]+|\\\\[^"\s]+)')


def available() -> bool:
    try:
        from lxml import etree  # noqa: F401
        return True
    except Exception:
        return False


class _Text:
    """What a paragraph or a cell says, and what lies behind it."""

    def __init__(self, links: dict[str, tuple[str, str, bool]]) -> None:
        self.related = links
        self.lines: list[str] = [""]
        self.deleted = ""
        self.codes = ""
        self.links: list[str] = []
        self.inside: list[Any] = []         # text boxes and tables in it, with lines of their own

    def add(self, el: Any, gone: bool = False) -> "_Text":
        for c in el:
            tag = local(c.tag)
            if tag == "t" or tag == "delText":
                if gone or tag == "delText":
                    self.deleted += c.text or ""
                else:
                    self.lines[-1] += c.text or ""
            elif tag == "tab":
                self.lines[-1] += "\t"
            elif tag in ("br", "cr"):
                self.lines.append("")
            elif tag == "noBreakHyphen":
                self.lines[-1] += "-"
            elif tag in ("instrText", "delInstrText"):
                self.codes += c.text or ""
            elif tag in ("txbxContent", "tbl"):
                self.inside.append(c)
            elif tag and tag not in _SKIPPED:
                if tag == "hyperlink":
                    _, target, outside = self.related.get(attr(c, "id"), ("", "", False))
                    if outside:
                        self.links.append(target)
                elif tag == "fldSimple":
                    self.codes += attr(c, "instr")
                self.add(c, gone or tag in ("del", "moveFrom"))
                if tag == "p":
                    self.lines.append("")
        return self

    def fields(self) -> dict[str, str]:
        links = self.links + (_FIELD_ADDRESS.findall(self.codes) if self.codes else [])
        out = {"url": " ".join(dict.fromkeys(links)), "deleted": self.deleted.strip()}
        return {k: v for k, v in out.items() if v}


class DocxParser(BaseParser):
    name = "Word document (DOCX)"
    family = "document.docx"
    binary = True
    extensions = (".docx", ".docm")

    def sniff(self, sample: list[str], filename: str = "", head: bytes = b"") -> float:
        if filename.lower().endswith(self.extensions):
            return 1.0 if head.startswith(b"PK\x03\x04") else 0.7
        return 0.0

    def parse(self, lines: Iterable[str]) -> Iterator[ParsedEvent]:
        for i, line in enumerate(lines):
            if line.strip():
                yield line_event(line.strip(), {"line_no": str(i + 1)})

    def parse_bytes(self, data: bytes) -> Iterator[ParsedEvent]:
        if not available():
            raise RuntimeError("lxml is not installed (it comes with python-docx)")
        try:
            pkg = Package(data)
            main = pkg.main("word/document.xml")
            if not pkg.has(main):
                raise ValueError("it has no text")
        except Exception as exc:
            # A zip that is not a Word document: say what the file is
            raise ooxml_error(data, "docx", exc) from exc
        related = pkg.related(main)
        n = 0
        for ev in self._events(pkg, main, related):
            n += 1
            ev.fields = {"line_no": str(n), **ev.fields}
            yield ev
            if n % 50_000 == 0 and (why := memory_is_short()):
                note = f"Reading stopped after {n:,} lines: {why}"
                yield ParsedEvent(raw=note, msg=note, undated=True, fields={"parse_error": "incomplete"})
                return
        yield from pkg.not_read()

    def _events(self, pkg: Package, main: str, related: dict[str, tuple[str, str, bool]]) -> Iterator[ParsedEvent]:
        styles = {}
        for kind, target, _ in related.values():
            if kind == "styles":
                for el in pkg.elements(target, "style"):
                    name = next((attr(c, "val") for c in el if local(c.tag) == "name"), "")
                    styles[attr(el, "styleId")] = name.replace("heading ", "Heading ", 1)
                pkg.damage.pop(target, None)
        yield from self._part(pkg, main, related, styles, "")
        yield from pkg.damaged(main, "The document", {})
        for kind, target, _ in dict.fromkeys(related.values()):
            if kind not in SIDE_PARTS:
                continue
            what, links = SIDE_PARTS[kind], pkg.related(target)
            if kind in ("header", "footer"):
                yield from self._part(pkg, target, links, styles, what)
            else:
                for el in pkg.elements(target, what):
                    text = _Text(links).add(el)
                    author = attr(el, "author")
                    line = " ".join(filter(None, (s.strip() for s in text.lines)))
                    if line or text.inside:
                        ev = line_event(line, {"kind": what, **({"author": author} if author else {}), **text.fields()})
                        if author:
                            ev.user, ev.ts_text = author, attr(el, "date")
                            ev.ts = parse_ts(ev.ts_text) or ev.ts
                        yield ev
                    for box in text.inside:
                        yield from self._blocks(box, links, styles, what)
            yield from pkg.damaged(target, f"The part {target}", {})

    def _part(self, pkg: Package, part: str, links: dict, styles: dict[str, str], what: str) -> Iterator[ParsedEvent]:
        table, tables, row = None, 0, 0
        for el in pkg.elements(part, "p", "tr", nested=False):
            if local(el.tag) == "p":
                yield from self._paragraph(el, links, styles, what)
                continue
            its = next(el.iterancestors("{*}tbl"), None)
            if its is not table or its is None:
                table, tables, row = its, tables + 1, 0
            row += 1
            yield from self._row(el, links, styles, what, {"table": str(tables), "row": str(row)})

    def _blocks(self, el: Any, links: dict, styles: dict[str, str], what: str) -> Iterator[ParsedEvent]:
        """The paragraphs and rows in a text box or in a table within a cell."""
        row = 0
        for c in el:
            tag = local(c.tag)
            if tag == "p":
                yield from self._paragraph(c, links, styles, what)
            elif tag == "tr":
                row += 1
                yield from self._row(c, links, styles, what, {"row": str(row)})
            elif tag and tag not in _SKIPPED:
                yield from self._blocks(c, links, styles, what)

    def _paragraph(self, el: Any, links: dict, styles: dict[str, str], what: str) -> Iterator[ParsedEvent]:
        text = _Text(links).add(el)
        extra = {"kind": what or "paragraph"}
        style = next((attr(s, "val") for s in el.iterfind("{*}pPr/{*}pStyle")), "")
        style = styles.get(style, style)
        if style and style != "Normal":
            extra["style"] = style
        lines = [s for line in text.lines if (s := line.strip())]
        behind = text.fields()
        if not lines and behind:            # nothing left of it but what was deleted
            lines = ["[deleted] " + behind["deleted"] if "deleted" in behind else behind["url"]]
        for i, line in enumerate(lines):
            yield line_event(line, {**extra, **(behind if i == 0 else {})})
        for box in text.inside:
            yield from self._blocks(box, links, styles, what)

    def _row(self, el: Any, links: dict, styles: dict[str, str], what: str, where: dict[str, str]) -> Iterator[ParsedEvent]:
        row = _Text(links)
        cells = []
        for cell in el.iter("{*}tc"):
            if next(cell.iterancestors("{*}tr")) is not el:
                continue                    # of a table inside this one
            row.lines = [""]
            row.add(cell)
            cells.append("\n".join(row.lines).strip())
        joined = " | ".join(filter(None, cells))
        behind = row.fields()
        if not joined and "deleted" in behind:
            joined = "[deleted] " + behind["deleted"]
        if joined:
            yield line_event(joined, {"kind": what or "table", **where, **behind})
        for box in row.inside:
            yield from self._blocks(box, links, styles, what)
