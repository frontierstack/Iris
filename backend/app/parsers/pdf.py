"""PDF: one event per line of text of each page, then its links, form entries and comments. A page that is only
a picture goes through OCR."""
from __future__ import annotations

import io
import sys
from typing import Any, Iterable, Iterator

from .base import BaseParser, ParsedEvent, memory_is_short
from .image import ImageParser
from .tabular import line_event

PDF_MAGIC = b"%PDF"


def _pypdf() -> Any:
    """pypdf decrypts AES with `cryptography` or `Crypto`. py7zr brings the latter under another name."""
    if "pypdf" not in sys.modules:
        try:
            import cryptography  # noqa: F401
        except ImportError:
            try:
                import Cryptodome
                sys.modules.setdefault("Crypto", Cryptodome)
            except ImportError:
                pass
    import pypdf
    return pypdf


def available() -> bool:
    try:
        _pypdf()
        return True
    except Exception:
        return False


class PdfParser(BaseParser):
    name = "PDF (text)"
    family = "document.pdf"
    binary = True
    extensions = (".pdf",)

    def sniff(self, sample: list[str], filename: str = "", head: bytes = b"") -> float:
        if head.startswith(PDF_MAGIC):
            return 1.0
        if filename.lower().endswith(".pdf"):
            return 0.8
        return 0.0

    def parse(self, lines: Iterable[str]) -> Iterator[ParsedEvent]:  # text fallback (should not happen)
        for i, line in enumerate(lines):
            if line.strip():
                yield line_event(line.strip(), {"page": "1", "line_no": str(i + 1)})

    def parse_bytes(self, data: bytes) -> Iterator[ParsedEvent]:
        if not available():
            raise RuntimeError("pypdf is not installed")
        reader, damage = _open(data)
        pages, lost = _pages(reader)
        if not pages:
            raise RuntimeError(f"no page of this PDF could be read ({damage or lost or 'it has none'})")
        pictures = 0
        for pno, page in enumerate(pages, start=1):
            where = {"page": str(pno)}
            try:
                text = page.extract_text() or ""
            except Exception as exc:  # noqa: BLE001 - broken page: keep going
                yield _note(f"Page {pno}: its text could not be read ({type(exc).__name__}: {exc})", where)
                text = ""
            for lno, line in enumerate(text.splitlines(), start=1):
                s = line.strip()
                if s:
                    yield line_event(s, {**where, "line_no": str(lno)})
            yield from _behind(page, where)
            try:
                images = page.images
                count = len(images)
            except Exception:  # noqa: BLE001
                images, count = [], 0
            if count and not text.strip():
                yield from _scanned(images, where)
            else:
                pictures += count
            if pno % 50 == 0 and (why := memory_is_short()):
                yield _note(f"Reading stopped after page {pno} of {len(pages)}: {why}", where)
                break
        if damage or lost:
            yield _note(f"This PDF is damaged, pages may be missing: {damage or lost}", {})
        rest = _names(lambda: reader.attachments) + ([f"{pictures} picture(s) beside the text"] if pictures else [])
        if rest:
            raw = "Also in this file, not read: " + ", ".join(rest)
            yield ParsedEvent(raw=raw, msg=raw[:300], undated=True, fields={"kind": "not read"})


def _note(text: str, fields: dict[str, str]) -> ParsedEvent:
    return ParsedEvent(raw=text, msg=text[:300], undated=True, fields={**fields, "parse_error": "incomplete"})


def _names(get: Any) -> list[str]:
    try:
        return [str(n) for n in get()]
    except Exception:  # noqa: BLE001
        return []


def _open(data: bytes) -> tuple[Any, str]:
    """(reader, what is wrong with the file). A file cut short has lost the table that says where its
    objects are: with an empty one behind it pypdf looks for them itself."""
    PdfReader = _pypdf().PdfReader
    damage = ""
    try:
        reader = PdfReader(io.BytesIO(data))
        reader.is_encrypted, reader.trailer["/Root"]
    except Exception as exc:  # noqa: BLE001
        damage = str(exc) or type(exc).__name__
        try:
            reader = PdfReader(io.BytesIO(data + b"\nendstream\nendobj\ntrailer\n<< >>\nstartxref\n0\n%%EOF\n"))
        except Exception:  # noqa: BLE001
            raise RuntimeError(f"this PDF could not be read: {damage}") from exc
    if reader.is_encrypted:
        try:
            opened = reader.decrypt("")
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"this PDF is encrypted and could not be opened: {exc}") from exc
        if not opened:
            raise RuntimeError("this PDF is protected with a password: open it in a PDF viewer, print it to a new PDF and "
                               "load that one")
    return reader, damage


def _pages(reader: Any) -> tuple[list[Any], str]:
    listed: list[Any] = []
    try:
        listed = list(reader.pages)
        stated = reader.trailer["/Root"]["/Pages"].get("/Count", 0)
        if len(listed) >= stated:
            return listed, ""
        lost = f"it should have {stated} pages"
    except Exception as exc:  # noqa: BLE001
        lost = f"{type(exc).__name__}: {exc}"
    # The list of pages is damaged: take whatever objects are pages
    from pypdf import PageObject
    from pypdf.generic import DictionaryObject, IndirectObject, NameObject

    found = []
    ids = {(n, gen) for gen, table in reader.xref.items() for n in table} | {(n, 0) for n in reader.xref_objStm}
    for n, gen in sorted(ids):
        ref = IndirectObject(n, gen, reader)
        try:
            obj = reader.get_object(ref)
            if not isinstance(obj, DictionaryObject) or obj.get("/Type") != "/Page":
                continue
            page = PageObject(reader, ref)
            page.update(obj)
            above = obj
            for _ in range(20):                 # fonts may be kept further up
                if "/Resources" in page or not isinstance(above := above.get("/Parent"), (DictionaryObject, IndirectObject)):
                    break
                above = above.get_object()
                if "/Resources" in above:
                    page[NameObject("/Resources")] = above["/Resources"]
            found.append(page)
        except Exception:  # noqa: BLE001
            continue
    return (found if len(found) > len(listed) else listed), lost


def _behind(page: Any, where: dict[str, str]) -> Iterator[ParsedEvent]:
    """What is laid over a page: the addresses of links, what was typed into a form, comments."""
    try:
        notes = list(page.get("/Annots") or ())
    except Exception:  # noqa: BLE001
        return
    seen = set()
    for ref in notes:
        try:
            a = ref.get_object()
            action = a["/A"] if "/A" in a else {}
            target = str(action.get("/URI") or action.get("/JS") or action.get("/F") or "")
            if a.get("/Subtype") == "/Widget":
                field = a if "/V" in a or "/Parent" not in a else a["/Parent"]
                value, name = field.get("/V"), field.get("/T") or ""
                kind, text = "form", f"{name}: {value}" if value not in (None, "", "/Off") else ""
            else:
                kind, text = "comment", str(a.get("/Contents") or "")
            author = str(a.get("/T") or "") if kind == "comment" else ""
        except Exception:  # noqa: BLE001 - one bad note
            continue
        if text.strip() and text not in seen:
            seen.add(text)
            ev = line_event(text.strip(), {**where, "kind": kind, **({"author": author} if author else {})})
            ev.user = author
            yield ev
        if target and target not in seen:
            seen.add(target)
            raw = f"Link on page {where['page']}: {target}"
            yield ParsedEvent(raw=raw, msg=raw[:300], undated=True, fields={**where, "kind": "link", "url": target})


def _scanned(images: Any, where: dict[str, str]) -> Iterator[ParsedEvent]:
    for i in range(len(images)):
        try:
            for ev in ImageParser().parse_bytes(images[i].data):
                ev.fields.update(where)
                yield ev
        except Exception as exc:  # noqa: BLE001
            yield _note(f"Page {where['page']} has no text, only a picture that could not be read: {exc}", where)
