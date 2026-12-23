"""Windows event logs: .evtx files, and events exported as XML.

An .evtx file is 64 KB chunks of records, each record binary XML: a template (the element tree with
numbered holes), stored once per chunk, and the values for the holes. `_Chunk` turns a record back into
the XML python-evtx prints for it, to the byte, about forty times faster - and does not stop where that
library does: at a header that is behind (every copy of a log in use), at damage, at a value type it
has no name for.
"""
from __future__ import annotations

import base64
import re
import struct
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from typing import Callable, Iterable, Iterator, Optional, Union
from xml.sax.saxutils import escape

from ..normalize import parse_ts
from .base import BaseParser, ParsedEvent

EVENT_ID_MESSAGES: dict[int, str] = {
    1102: "The audit log was cleared",
    4608: "Windows is starting up",
    4624: "An account was successfully logged on",
    4625: "An account failed to log on",
    4634: "An account was logged off",
    4647: "User initiated logoff",
    4648: "A logon was attempted using explicit credentials",
    4672: "Special privileges assigned to new logon",
    4688: "A new process has been created",
    4689: "A process has exited",
    4697: "A service was installed in the system",
    4698: "A scheduled task was created",
    4720: "A user account was created",
    4722: "A user account was enabled",
    4724: "An attempt was made to reset an account's password",
    4726: "A user account was deleted",
    4728: "A member was added to a security-enabled global group",
    4732: "A member was added to a security-enabled local group",
    4740: "A user account was locked out",
    4768: "A Kerberos authentication ticket (TGT) was requested",
    4769: "A Kerberos service ticket was requested",
    4771: "Kerberos pre-authentication failed",
    4776: "The computer attempted to validate the credentials for an account",
    5140: "A network share object was accessed",
    5145: "A network share object was checked to see whether client can be granted desired access",
    7045: "A new service was installed",
}
LOGON_TYPES = {"2": "interactive", "3": "network", "4": "batch", "5": "service", "7": "unlock",
               "8": "network cleartext", "9": "new credentials", "10": "remote interactive", "11": "cached interactive"}

# Whose event ids the table above is about. 1102 from the .NET optimizer is not a cleared audit log.
_KNOWN_PROVIDERS = {"", "microsoft-windows-security-auditing", "microsoft-windows-eventlog", "service control manager", "security"}

_EVENT_SPLIT = re.compile(r"(?=<Event[\s>])")
_LIST = re.compile(r"<string>(.*?)</string>", re.S)
# What XML 1.0 has no way to write. Windows exports it anyway, and one such character fails the event.
_CONTROL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]|&#(?:0*(\\d+)|x0*([0-9a-fA-F]+));")
_BASICS = {
    "Provider": re.compile(r"<Provider\b[^>]*?\bName=[\"']([^\"']*)"), "EventID": re.compile(r"<EventID\b[^>]*>\s*(\d+)"),
    "Computer": re.compile(r"<Computer>([^<]*)"), "Channel": re.compile(r"<Channel>([^<]*)"),
    "EventRecordID": re.compile(r"<EventRecordID>\s*(\d+)"), "time": re.compile(r"\bSystemTime=[\"']([^\"']+)")}


def _strip_ns(tag: str) -> str:
    return tag.rpartition("}")[2]


def _legal(m: "re.Match[str]") -> str:
    """The reference if XML allows the character, else nothing."""
    if not (m[1] or m[2]):
        return ""
    code = int(m[1]) if m[1] else int(m[2], 16)
    return m[0] if code in (9, 10, 13) or 32 <= code < 0xD800 or 0xE000 <= code < 0xFFFE or 0x10000 <= code < 0x110000 else ""


# --------------------------------------------------------------------------------------- binary XML

CHUNK = 0x10000
_FIRST_CHUNK, _FIRST_RECORD = 0x1000, 0x200
_RECORD = b"\x2a\x2a\x00\x00"
_MAX_XML = 16 * 1024 * 1024      # a record is under 64 KB; only values nested to explode print more
_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
_NAME = re.compile(r"[^\W\d][\w.:-]*\Z")
_RESTRICTED = re.compile("[\x01-\x08\x0b\x0c\x0e-\x1f\x7f-\x84\x86-\x9f]")
_TEXT_RUNS = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")
_ENTITIES = {"amp", "lt", "gt", "quot", "apos"}
_u16, _u32 = struct.Struct("<H").unpack_from, struct.Struct("<I").unpack_from


def _xml(s: str) -> str:
    if s.isalnum() and s.isascii():
        return s
    s = escape(s)
    if not s.isascii():
        s = s.encode("ascii", "xmlcharrefreplace").decode("ascii")
    return s if s.isprintable() else _RESTRICTED.sub("", s)


def _utf16(v: bytes) -> str:
    return v[:len(v) & ~1].decode("utf-16-le", "replace").rstrip("\0")


def _exact(ticks: int) -> Optional[datetime]:
    try:
        return _EPOCH + timedelta(microseconds=ticks // 10) if ticks else None
    except OverflowError:
        return None


def _filetime(v: bytes) -> str:
    try:      # through a float, as python-evtx does: the text of a record is what curated events are found by
        ticks = int.from_bytes(v[:8], "little")
        when = datetime.fromtimestamp(float(ticks) * 1e-7 - 11644473600, timezone.utc) if ticks else datetime.min
    except (ValueError, OSError, OverflowError):
        when = datetime.min
    return when.replace(tzinfo=None).isoformat(" ")


def _systemtime(v: bytes) -> str:
    year, month, _, day, hour, minute, second, ms = struct.unpack_from("<8H", v)
    return datetime(year, month, day, hour, minute, second, ms).isoformat(" ")


def _guid(v: bytes) -> str:
    a, b, c = struct.unpack_from(">4s2s2s", v)      # printed as python-evtx prints it
    return "{%s-%s-%s-%s-%s}" % (a[::-1].hex(), b[::-1].hex(), c[::-1].hex(), v[8:10].hex(), v[10:16].hex())


def _sid(v: bytes) -> str:
    n = v[1]
    return "-".join(["S", str(v[0]), str(int.from_bytes(v[2:8], "big"))]
                    + [str(x) for x in struct.unpack_from(f"<{n}I", v, 8)])


def _strings(v: bytes) -> str:
    items = v[:len(v) & ~1].decode("utf-16-le", "replace").split("\0")
    if not items[-1]:
        items.pop()
    return "".join(f"<string>{item}</string>\n" for item in items)


def _int(size: int, signed: bool) -> Callable[[bytes], str]:
    return lambda v: str(int.from_bytes(v[:size], "little", signed=signed))


def _float(fmt: str) -> Callable[[bytes], str]:
    return lambda v: str(struct.unpack_from(fmt, v)[0])


def _hex(size: int) -> Callable[[bytes], str]:
    return lambda v: "0x" + v[:size][::-1].hex()


# value type -> (bytes of one value, how it reads)
_TYPES: dict[int, tuple[int, Callable[[bytes], str]]] = {
    0x00: (0, lambda v: ""), 0x01: (0, _utf16), 0x02: (0, lambda v: v.decode("cp1252", "replace").rstrip("\0")),
    0x03: (1, _int(1, True)), 0x04: (1, _int(1, False)), 0x05: (2, _int(2, True)), 0x06: (2, _int(2, False)),
    0x07: (4, _int(4, True)), 0x08: (4, _int(4, False)), 0x09: (8, _int(8, True)), 0x0A: (8, _int(8, False)),
    0x0B: (4, _float("<f")), 0x0C: (8, _float("<d")), 0x0D: (4, lambda v: "True" if any(v) else "False"),
    0x0E: (0, lambda v: base64.b64encode(v).decode("ascii")), 0x0F: (16, _guid),
    0x10: (8, lambda v: str(int.from_bytes(v[:8], "little"))), 0x11: (8, _filetime), 0x12: (16, _systemtime),
    0x13: (0, _sid), 0x14: (4, _hex(4)), 0x15: (8, _hex(8)), 0x81: (0, _strings)}
_BXML = 0x21


def _value(kind: int, v: bytes) -> str:
    if not v:
        return ""
    known = _TYPES.get(kind)
    if known:
        return known[1](v)
    size, one = _TYPES.get(kind & 0x7F, (0, None))
    if kind & 0x80 and size and one:       # an array of any of the fixed-size types
        return ", ".join(one(v[i:i + size]) for i in range(0, len(v) - size + 1, size))
    return "0x" + v.hex()                  # a type nobody has documented: its bytes, not a lost record


class _Chunk:
    """One 64 KB chunk (or what is left of it): names and templates are found by their place in it."""

    def __init__(self, b: bytes):
        self.b = b
        self.names: dict[int, str] = {}
        self.layouts: dict[int, tuple[list[Union[str, int]], int]] = {}

    def records(self) -> Iterator[Union[tuple[int, int, int, int], str]]:
        """(number, time, start, end) of every record, and a sentence for every stretch that is lost."""
        b, at, last = self.b, _FIRST_RECORD, None
        free = _u32(b, 0x30)[0] if b[:8] == b"ElfChnk\0" else 0
        if not _FIRST_RECORD <= free <= CHUNK:
            free = CHUNK
        while at + 28 <= len(b):
            _, size, number, when = struct.unpack_from("<IIQQ", b, at)
            if b[at:at + 4] == _RECORD and size >= 28 and (at < free or last in (None, number - 1)):
                end = at + size
                if end > len(b) and len(b) < CHUNK:
                    break
                if end <= len(b) and (_u32(b, end - 4)[0] == size or b[end:end + 4] == _RECORD):
                    yield number, when, at + 24, end - 4
                    at, last = end, number
                    continue
            # Past the space the header calls used, records go on only if their numbers do: a copy of a
            # log in use has a header that is behind, and a reused chunk has old records after the new.
            if at >= free or not any(b[at:free]):
                return
            nxt = b.find(_RECORD, at + 1)
            while 0 <= nxt and not self._framed(nxt):
                nxt = b.find(_RECORD, nxt + 1)
            yield (f"{(nxt if nxt >= 0 else min(free, len(b))) - at:,} bytes of this event log are damaged"
                   + (f" (after record {last})" if last is not None else ""))
            if nxt < 0:
                return
            at = nxt
        if len(b) < CHUNK and at < free:
            yield "The file is cut short here" + (f", after record {last}" if last is not None else "") + self._until()

    def _framed(self, at: int) -> bool:
        if at + 28 > len(self.b):
            return False
        size = _u32(self.b, at + 4)[0]
        return size >= 28 and at + size <= len(self.b) and _u32(self.b, at + size - 4)[0] == size

    def _until(self) -> str:
        newest = struct.unpack_from("<Q", self.b, 0x20)[0] if self.b[:8] == b"ElfChnk\0" else 0
        return f": its last part should run to record {newest}" if 0 < newest < 1 << 62 else ""

    def xml(self, at: int, end: int) -> str:
        """The fragment at `at`: a template with its values, or (some <UserData>) plain elements."""
        b = self.b
        if b[at] & 0x0F == 0x0F:
            at += 4
        if b[at] & 0x0F != 0x0C:
            parts, _ = self._layout(at, end)
            return "".join(parts) if all(isinstance(p, str) for p in parts) else self._refuse("a hole and no value for it")
        template = _u32(b, at + 6)[0]
        body = at + 10
        if template > at:                                 # stored here, at its first use
            body += 24 + _u32(b, template + 20)[0]
        layout = self.layouts.get(template)
        if layout is None:
            layout = self.layouts[template] = self._layout(template + 24, template + 24 + _u32(b, template + 20)[0])
        count = _u32(b, body)[0]
        if count > end - body:
            self._refuse("more values than the record has room for")
        heads = struct.unpack_from(f"<{count * 2}H", b, body + 4)
        at = body + 4 + 4 * count
        texts = []
        for i in range(0, count * 2, 2):
            size, kind = heads[i], heads[i + 1] & 0xFF
            if at + size > end:
                self._refuse("values run past the end of the record")
            if kind == _BXML:     # its stated size may be a few bytes out, and no more: values may not overlap
                texts.append(self.xml(at, min(end, at + size + 4)) if size else "")
            else:
                texts.append(_xml(_value(kind, b[at:at + size])))
            at += size
        parts, total = layout
        out = []
        for p in parts:
            if not isinstance(p, str):
                p = texts[p] if p >= 0 else texts[~p].replace('"', "&quot;")
                total += len(p)
                if total > _MAX_XML:
                    self._refuse("values nested to print without end")
            out.append(p)
        return "".join(out)

    @staticmethod
    def _refuse(why: str) -> str:
        raise ValueError(why)

    def _name(self, at: int, node: int) -> tuple[str, int]:
        """The name whose offset is at `at`, and how many bytes it takes there (0 if it is stored earlier)."""
        where = _u32(self.b, at)[0]
        name = self.names.get(where)
        if name is None:
            n = _u16(self.b, where + 6)[0]
            name = self.names[where] = self.b[where + 8:where + 8 + 2 * n].decode("utf-16-le")
            if not _NAME.match(name):
                self._refuse("a name that is not one")
        return name, 10 + 2 * _u16(self.b, where + 6)[0] if where > node else 0

    def _layout(self, at: int, end: int) -> tuple[list[Union[str, int]], int]:
        """The element tree at `at` as pieces of XML and the numbers of the values that go between them
        (inverted inside an attribute), and how long the fixed pieces are."""
        b = self.b
        out: list[Union[str, int]] = []
        run: list[str] = []
        open_names: list[str] = []
        attribute = False
        while at < end:
            token = b[at] & 0x0F
            if attribute and token in (0x02, 0x03, 0x06):
                run.append('"')
                attribute = False
            if token == 0x00:
                break
            if token == 0x01:                                                       # <name
                name, used = self._name(at + 7, at)
                open_names.append(name)
                run.append("<" + name)
                at += 11 + used + (4 if b[at] & 0x40 else 0)
            elif token == 0x02:                                                     # >
                run.append(">")
                at += 1
            elif token in (0x03, 0x04):                                             # /> and </name>
                run.append((">" if token == 0x03 else "") + f"</{open_names.pop()}>\n")
                at += 1
            elif token == 0x05:                                                     # text
                if b[at + 1] != 1:
                    self._refuse("text that is not a string")
                n = _u16(b, at + 2)[0]
                text = _xml(_utf16(b[at + 4:at + 4 + 2 * n]))
                run.append(text.replace('"', "&quot;") if attribute else text)
                at += 4 + 2 * n
            elif token == 0x06:                                                     # name="
                name, used = self._name(at + 1, at)
                run.append(f' {name}="')
                attribute = True
                at += 5 + used
            elif token in (0x07, 0x0B):                                             # CDATA, <?.. data?>
                n = _u16(b, at + 1)[0]
                text = b[at + 3:at + 3 + 2 * n].decode("utf-16-le", "replace")
                run.append(_xml(text if token == 0x07 else f" {text}?>"))
                at += 3 + 2 * n
            elif token == 0x08:                                                     # &#1234;
                run.append(_xml(chr(_u16(b, at + 1)[0])))
                at += 3
            elif token in (0x09, 0x0A):                                             # &name; and <?name
                name, used = self._name(at + 1, at)
                run.append(_xml(f"<?{name}") if token == 0x0A else f"&{name};" if name in _ENTITIES else _xml(f"&{name};"))
                at += 5 + used
            elif token in (0x0D, 0x0E):                                             # a value goes here
                out += ["".join(run), ~_u16(b, at + 1)[0] if attribute else _u16(b, at + 1)[0]]
                run = []
                at += 4
            elif token == 0x0F:
                at += 4
            else:
                self._refuse("a template inside a template")
        if open_names:
            self._refuse("elements that are never closed")
        out.append("".join(run))
        return out, sum(len(p) for p in out if isinstance(p, str))


# ------------------------------------------------------------------------------------------- parser

def _put(fields: dict[str, str], name: str, value: str) -> None:
    """Adds a value, numbering the name if something else has it: <Data Name="Channel"> is not the channel."""
    if fields.setdefault(name, value) != value:
        n = 2
        while fields.setdefault(f"{name}_{n}", value) != value:
            n += 1


class EvtxParser(BaseParser):
    name = "Windows EVTX"
    family = "windows.evtx"
    binary = True

    def sniff(self, sample: list[str], filename: str = "", head: bytes = b"") -> float:
        if head.startswith(b"ElfFile"):
            return 1.0
        lines = sample[:200]
        text = "\n".join(lines)
        # An exported EVTX is an XML DOCUMENT. Merely CONTAINING "<Event" is not evidence of that: any
        # file that QUOTES event XML — a chat transcript, a source file, a ticket export — matched here,
        # and a 400 KB JSONL agent log scored 0.97 and came back as four `parse_error` records. Require
        # the sample to actually start as markup, which every real export does (`<?xml …`, `<Events>`,
        # or one `<Event …>` per line from `wevtutil qe /f:xml`).
        first = next((l.lstrip("\ufeff \t") for l in lines if l.strip()), "")
        if first.startswith("<") and "<Event" in text and ("<EventID" in text or "<System>" in text):
            conf = 0.9
            if "schemas.microsoft.com/win/2004/08/events/event" in text:
                conf = 0.97
            return conf
        if filename.lower().endswith(".evtx"):
            return 0.6
        return 0.0

    def parse_bytes(self, data: bytes) -> Iterator[ParsedEvent]:
        if data.startswith(b"ElfFile"):
            yield from self._parse_binary(data)
        else:
            yield from self.parse(data.decode("utf-8-sig", errors="replace").splitlines())

    def _parse_binary(self, data: bytes) -> Iterator[ParsedEvent]:
        listed = _u16(data, 42)[0] if len(data) >= _FIRST_CHUNK else 0
        held = 0
        for at in range(_FIRST_CHUNK, len(data), CHUNK):
            held += 1
            blob = data[at:at + CHUNK]
            if not blob.strip(b"\0"):
                continue
            chunk = _Chunk(blob.ljust(0x80, b"\0"))
            for rec in chunk.records():
                yield _damage(rec) if isinstance(rec, str) else self._record(chunk, *rec)
        if held < listed:
            yield _damage(f"The file is cut short: its header lists {listed} blocks of records and {held} are here")

    def _record(self, chunk: _Chunk, number: int, ticks: int, start: int, end: int) -> ParsedEvent:
        when = _exact(ticks)
        xml = ""
        try:
            xml = chunk.xml(start, end)
            ev = self._parse_xml(xml)
            if "parse_error" in ev.fields:
                raise ValueError("not XML once decoded")
        except (ValueError, LookupError, struct.error, RecursionError) as exc:
            said = " | ".join(m.decode("utf-16-le") for m in _TEXT_RUNS.findall(chunk.b, start, end))
            return ParsedEvent(raw=f"record {number}: {xml}{said}", msg=f"event record {number} could not be decoded: {said[:300]}",
                               ts=when, fields={"parse_error": f"evtx record: {exc}", "EventRecordID": str(number)})
        if when and (ev.ts is None or abs(when - ev.ts) < timedelta(milliseconds=1)):
            ev.ts = when                 # the printed time went through a float, which can lose the second
        return ev

    @staticmethod
    def unfinished(lines: list[str]) -> int:
        """How many lines at the end of a sample belong to an event the sample cuts off."""
        for i in range(len(lines) - 1, -1, -1):
            if "</Event>" in lines[i]:
                return len(lines) - 1 - i
        return len(lines)

    def parse(self, lines: Iterable[str]) -> Iterator[ParsedEvent]:
        for xml in _EVENT_SPLIT.split("\n".join(lines)):
            if _EVENT_SPLIT.match(xml):
                end = xml.rfind("</Event>")
                yield self._parse_xml(xml[: end + len("</Event>")] if end >= 0 else xml)

    def _parse_xml(self, xml: str) -> ParsedEvent:
        try:
            root = ET.fromstring(xml)
        except ET.ParseError:
            try:
                root = ET.fromstring(_CONTROL.sub(_legal, xml))
            except ET.ParseError:
                return _unreadable(xml)
        fields: dict[str, str] = {}
        ts_text = host = event_id = rendered = ""
        data = []
        for child in root:
            part = _strip_ns(child.tag)
            if part in ("EventData", "UserData"):
                data.append(child)
            elif part == "RenderingInfo":
                rendered = next((el.text or "" for el in child if _strip_ns(el.tag) == "Message"), "").strip()
            elif part == "System":
                for el in child:
                    tag = _strip_ns(el.tag)
                    if tag == "TimeCreated":
                        ts_text = el.attrib.get("SystemTime", "")
                    elif tag == "Computer":
                        host = (el.text or "").strip()
                    elif tag == "EventID":
                        event_id = (el.text or "").strip()
                    elif tag == "Provider":
                        fields["Provider"] = el.attrib.get("Name", "")
                    elif tag in ("Channel", "Level", "EventRecordID"):
                        fields[tag] = (el.text or "").strip()
                    elif tag == "Execution" and "ProcessID" in el.attrib:
                        fields["Execution.ProcessID"] = el.attrib["ProcessID"]
        fields["EventID"] = event_id
        fields["Computer"] = host
        unnamed = 0
        for part in data:
            for el in part.iter():
                tag = _strip_ns(el.tag)
                text = (el.text or "").strip()
                if tag == "Data":
                    values = _LIST.findall(text) if text.startswith("<string>") else [text]
                    for value in values:
                        name = el.attrib.get("Name")
                        if not name:                     # classic events number their values, param1 first
                            unnamed += 1
                            name = f"param{unnamed}"
                        _put(fields, name, value)
                elif text and tag not in ("EventData", "UserData") and len(el) == 0:
                    _put(fields, tag, text)
        if rendered:
            _put(fields, "Message", rendered)
        known = fields.get("Provider", "").lower() in _KNOWN_PROVIDERS or fields.get("Channel") == "Security"
        eid = int(event_id) if known and event_id.isdigit() else -1
        base = EVENT_ID_MESSAGES.get(eid) or rendered.partition("\n")[0].strip() or f"Event {event_id}"
        user = next((u for u in (fields.get("TargetUserName"), fields.get("SubjectUserName")) if u and u != "-"), "")
        if user.endswith("$"):
            user = fields.get("SubjectUserName", user) if fields.get("SubjectUserName") and not fields["SubjectUserName"].endswith("$") else user
        parts = [f"{event_id} — {base}"]
        sev: Optional[str] = None
        if eid == 4624:
            lt = fields.get("LogonType", "")
            ip = fields.get("IpAddress", "")
            parts = [f"4624 — logon type {lt} ({LOGON_TYPES.get(lt, 'unknown')})" + (f" from {ip}" if ip and ip != "-" else "")]
            if lt:
                fields["LogonType"] = f"{lt} ({LOGON_TYPES.get(lt, 'unknown')})"
            fields["result"] = "Success"
        elif eid == 4625:
            parts = [f"4625 — failed logon for {user}" + (f" from {fields.get('IpAddress')}" if fields.get("IpAddress") not in (None, "-") else "")]
            fields["result"] = "Failure"
            sev = "medium"
        elif eid == 4672:
            parts = ["4672 — special privileges assigned to new logon"]
            for p in (fields.get("PrivilegeList") or "").replace("\n", " ").split():
                fields[p] = "granted"
            fields["result"] = "Success"
        elif eid == 4688:
            parts = [f"4688 — process created: {fields.get('NewProcessName', '')}"]
        elif eid == 4720:
            parts = [f"4720 — user account created: {fields.get('TargetUserName', '')}"]
            sev = "medium"
        elif eid == 1102:
            parts = ["1102 — audit log cleared"]
            sev = "high"
        elif eid in (4728, 4732):
            parts = [f"{eid} — member added to group {fields.get('TargetUserName', '')}"]
            sev = "medium"
        elif eid == 4740:
            sev = "medium"
        msg = " ".join(parts)
        if fields.get("Level") in ("1", "2"):
            sev = sev or "high"
        elif fields.get("Level") == "3":
            sev = sev or "medium"
        return ParsedEvent(raw=xml.strip(), msg=msg, ts=parse_ts(ts_text) if ts_text else None, ts_text=ts_text,
                           host=host, user=user, sev=sev, fields=fields)


def _damage(note: str) -> ParsedEvent:
    return ParsedEvent(raw=note, msg=note, fields={"parse_error": "damaged"})


def _unreadable(xml: str) -> ParsedEvent:
    """An event that is not XML any more (cut off, or edited): all of its text, and what can be picked out."""
    found = {k: m[1].strip() for k, rx in _BASICS.items() if (m := rx.search(xml))}
    ts_text = found.pop("time", "")
    return ParsedEvent(raw=xml.strip(), msg=f"{found.get('EventID', '')} \u2014 unparseable EVTX record".lstrip(" \u2014"),
                       ts=parse_ts(ts_text) if ts_text else None, ts_text=ts_text, host=found.get("Computer", ""),
                       fields={"parse_error": "xml", **found})
