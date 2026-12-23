"""What Excel and Word files have in common: a zip of XML parts that point at each other.

Both parsers read the XML itself. openpyxl and python-docx refuse the whole file over one damaged part, and
say nothing of the parts they have no object for (text boxes, notes, link targets, deleted text).
"""
from __future__ import annotations

import io
import posixpath
import zipfile
from typing import Any, Iterator

from .base import ParsedEvent


def local(tag: Any) -> str:
    """`row` of `{http://...}row`. '' for what is not an element (a comment, an entity left as it is)."""
    return tag.rpartition("}")[2] if type(tag) is str else ""


def attr(el: Any, name: str) -> str:
    """An attribute whatever its namespace: `r:id` and `w:val` have other ones in a "strict" file."""
    for k, v in el.items():
        if local(k) == name:
            return v
    return ""


class _Stream:
    """One part, as far as it can be read. What stopped it is kept in `damage`."""

    def __init__(self, fh: Any) -> None:
        self.fh, self.damage = fh, ""
        self.fh._expected_crc = None        # a wrong checksum is no reason to keep back the last block

    def read(self, size: int) -> bytes:
        try:
            return self.fh.read(min(size, 65536))
        except Exception as exc:  # noqa: BLE001 - every decompressor has its own errors
            self.damage = f"{type(exc).__name__}: {exc}"
            return b""


class Package:
    def __init__(self, data: bytes) -> None:
        self.zip = zipfile.ZipFile(io.BytesIO(data))
        self.names = {n.replace("\\", "/").lower(): n for n in self.zip.namelist()}
        self.damage: dict[str, str] = {}        # part -> what was wrong with it

    def main(self, default: str) -> str:
        """The part the package is about."""
        for kind, target, _ in self.related("").values():
            if kind == "officeDocument" and self.has(target):
                return target
        return default

    def has(self, part: str) -> bool:
        return part.lower() in self.names

    def elements(self, part: str, *tags: str, nested: bool = True) -> Iterator[Any]:
        """The elements of a part with these names, one at a time: each is emptied once it was used.
        With `nested=False` those inside another of them are left to it."""
        from lxml import etree

        try:
            src = _Stream(self.zip.open(self.names[part.lower()]))
        except Exception as exc:  # noqa: BLE001
            self.damage[part] = "it is missing" if isinstance(exc, KeyError) else str(exc)
            return
        names = ["{*}" + t for t in tags]
        # entities are left as they are: a few nested ones can stand for gigabytes
        parser = etree.iterparse(src, tag=names, recover=True, resolve_entities=False, no_network=True, remove_comments=True)
        try:
            for _, el in parser:
                if not nested and next(el.iterancestors(*names), None) is not None:
                    continue
                yield el
                el.clear()
                while el.getprevious() is not None:
                    del el.getparent()[0]
        except etree.LxmlError as exc:
            self.damage[part] = str(exc)
        fatal = parser.error_log.filter_from_fatals()
        if src.damage or len(fatal):
            self.damage[part] = src.damage or fatal[0].message

    def related(self, part: str) -> dict[str, tuple[str, str, bool]]:
        """What a part points at: {id: (kind, part or address, it is outside the file)}."""
        folder, name = posixpath.split(part)
        rels = posixpath.join(folder, "_rels", name + ".rels")
        out = {}
        for el in self.elements(rels, "Relationship") if self.has(rels) else ():
            target, outside = el.get("Target", ""), el.get("TargetMode") == "External"
            if not outside:
                target = posixpath.normpath(posixpath.join("/" + folder, target.replace("\\", "/"))).lstrip("/")
            out[el.get("Id", "")] = (el.get("Type", "").rpartition("/")[2], target, outside)
        return out

    def damaged(self, part: str, what: str, fields: dict[str, str]) -> Iterator[ParsedEvent]:
        if part in self.damage:
            note = f"{what} could not be read in full: {self.damage.pop(part)}"
            yield ParsedEvent(raw=note, msg=note, undated=True, fields={**fields, "parse_error": "incomplete"})

    def not_read(self) -> Iterator[ParsedEvent]:
        """Names what this file also holds: macros and embedded files are evidence of their own."""
        listed = [n for low, n in self.names.items() if "vbaproject.bin" in low or "/embeddings/" in low or "/activex/" in low]
        pictures = sum("/media/" in low for low in self.names)
        if listed or pictures:
            what = listed + ([f"{pictures} picture(s)"] if pictures else [])
            raw = "Also in this file, not read: " + ", ".join(what)
            yield ParsedEvent(raw=raw, msg=raw[:300], undated=True, fields={"kind": "not read"})
