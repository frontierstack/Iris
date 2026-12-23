"""Zeek (Bro) tab-separated logs: the file names its own columns in a `#fields` line."""
from __future__ import annotations

import re
from typing import Iterable, Iterator

from ..normalize import parse_ts
from .base import BaseParser, ParsedEvent

_HEX = re.compile(r"\\x([0-9A-Fa-f]{2})")
_ENDPOINTS = frozenset(("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p"))


class ZeekParser(BaseParser):
    name = "Zeek log"
    family = "zeek"
    chunkable = True   # one record per line; the directives are at the head of the file

    def __init__(self) -> None:
        self.delimiter = "\t"
        self.header: list[str] = []
        self.unset = frozenset(("", "-", "(empty)"))

    def sniff(self, sample: list[str], filename: str = "", head: bytes = b"") -> float:
        first = next((l for l in sample if l.strip()), "")
        return 0.97 if first.startswith("#separator") and any(l.startswith("#fields") for l in sample) else 0.0

    def parse(self, lines: Iterable[str]) -> Iterator[ParsedEvent]:
        return self.resume(lines)

    def _directive(self, line: str) -> None:
        name, _, value = line[1:].partition(" " if line.startswith("#separator ") else self.delimiter)
        if name == "separator":
            self.delimiter = _HEX.sub(lambda m: chr(int(m.group(1), 16)), value.strip()) or "\t"
        elif name == "fields":
            self.header = value.split(self.delimiter)
        elif name in ("unset_field", "empty_field"):
            self.unset |= {value}

    def advance(self, chunk: bytes) -> None:
        # logs of two kinds joined into one file: what follows is read the way the last header says
        chunk = b"\n" + chunk
        at = chunk.find(b"\n#")
        while at >= 0:
            end = chunk.find(b"\n", at + 1)
            self._directive(chunk[at + 1:end if end >= 0 else None].decode("utf-8", "replace").rstrip("\r"))
            at = chunk.find(b"\n#", at + 1)

    def resume(self, lines: Iterable[str]) -> Iterator[ParsedEvent]:
        for line in lines:
            line = line.rstrip("\r\n")
            if line[:1] == "#":
                self._directive(line)
                continue
            if not line.strip():
                continue
            cells = line.split(self.delimiter)
            names = self.header
            if len(cells) > len(names):
                names = names + [f"field{i + 1}" for i in range(len(names), len(cells))]
            unset = self.unset
            fields = {k: v for k, v in zip(names, cells) if v not in unset}
            get = fields.get
            ts_text = get("ts", "")
            src, dst = get("id.orig_h"), get("id.resp_h")
            rest = " ".join([v for k, v in fields.items() if k not in _ENDPOINTS])
            msg = f"{src}:{get('id.orig_p', '')} → {dst}:{get('id.resp_p', '')} {rest}" if src and dst else rest
            yield ParsedEvent(raw=line, msg=msg[:300], ts=parse_ts(ts_text) if ts_text else None, ts_text=ts_text,
                              user=get("user") or get("username") or "", fields=fields)
