"""Shared helpers for header-driven tabular sources (CSV, XLSX) and line-oriented documents (PDF, DOCX, OCR)."""
from __future__ import annotations

import re
from datetime import datetime
from typing import Optional

from ..normalize import SPACED_OFFSET, parse_ts
from .base import ParsedEvent, clean

# In order of preference. `@timestamp` leads: it is the one name that always means "when the event
# happened", where a `timestamp` or a `time` beside it is a payload column that is often empty.
TS_NAMES = ("@timestamp", "ts", "time", "timestamp", "date", "datetime", "eventtime", "event_time", "created", "created_at",
            "logged", "logged_at", "occurred", "start_time", "starttime", "when", "generated", "receipttime", "receipt_time",
            "date_time", "date/time", "time_generated", "timegenerated", "utc", "epoch", "epoch_ms", "epochmillis",
            "epoch_millis", "unix_time", "unixtime", "unix_ts", "timestamp_ms", "ts_ms", "time_ms", "_time", "time_t")
HOST_NAMES = ("host", "hostname", "computer", "computername", "computer_name", "device", "devicename", "device_name", "server",
              "machine", "node", "system", "src_host", "source_host", "workstation", "asset", "sensor")
USER_NAMES = ("user", "username", "user_name", "account", "accountname", "account_name", "userid", "user_id", "actor", "principal",
              "login", "logon", "subject", "samaccountname", "upn", "email", "target_user", "targetusername", "owner")
MSG_NAMES = ("msg", "message", "event", "description", "desc", "text", "details", "detail", "summary", "log", "body", "content",
             "action", "activity", "eventname", "event_name", "title", "reason", "note", "notes", "comment", "info")
LEVEL_NAMES = ("level", "severity", "sev", "priority", "loglevel", "log_level", "risk", "criticality")

# ISO to the MINUTE. It is in TS_IN_TEXT (line_event and looks_like_header both want it) but it is
# deliberately NOT one of the alternatives ColumnRoles.event scans cells with — see _TS_CELL.
_TS_MINUTE_ONLY = re.compile(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2})\b")

TS_IN_TEXT = [
    re.compile(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2}|" + SPACED_OFFSET + ")?)"),
    _TS_MINUTE_ONLY,
    re.compile(r"(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}(?:\s+[+-]\d{4})?)"),
    re.compile(r"((?:[A-Z][a-z]{2}\s+){1,2}\d{1,2},?\s+(?:\d{4}\s+)?\d{2}:\d{2}:\d{2})"),
    re.compile(r"(\d{1,2}/\d{1,2}/\d{4}[ ,T]+\d{1,2}:\d{2}(?::\d{2})?(?:\s*[AP]M)?)", re.I),
    re.compile(r"(\d{4}/\d{2}/\d{2}[ ,T]+\d{2}:\d{2}:\d{2})"),
    # Kibana / OpenSearch Discover, and BIND
    re.compile(r"([A-Z][a-z]{2,8} \d{1,2}, \d{4} @ \d{1,2}:\d{2}:\d{2}(?:\.\d{1,6})?(?: ?(?:Z|[+-]\d{2}:?\d{2}))?)"),
    re.compile(r"(\d{1,2}-[A-Z][a-z]{2}-\d{4}[ T]\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?)"),
    # last: memdump leaves it off by position
    re.compile(r"\b(\d{10}(?:\d{3}|\d{6}|\d{9})?(?:\.\d{1,9})?)\b"),
]
_LEVEL_RE = re.compile(r"\b(EMERG|FATAL|CRIT(?:ICAL)?|ALERT|ERR(?:OR)?|WARN(?:ING)?|NOTICE|INFO|DEBUG|TRACE)\b", re.I)


def _alternative(p: "re.Pattern[str]") -> str:
    """One branch of `_TS_CELL`, carrying ITS OWN pattern's flags in a scoped inline group.

    Compiling the whole alternation with re.I instead would be a silent behaviour change, not a
    shortcut: only the US m/d/Y pattern is case-insensitive (it has to be, for `AM`/`pm`), and
    folding case across the syslog pattern makes `AUG 21 10:14:02` newly fullmatch `[A-Z][a-z]{2}`.
    Dropping the flag entirely loses `08/21/2024 1:14 pm`. Measured, scoping is not even the slow
    option here (4.63 us/row scoped vs 4.42 whole-pattern re.I vs 4.24 no flags) — the re.I cost
    that bit detect.py comes from folding case over a WHOLE big pattern, not from an alternation.
    a/L cannot be expressed inline; nothing in TS_IN_TEXT uses them and the equivalence test would
    catch it if something did.
    """
    on = "".join(ch for bit, ch in ((re.I, "i"), (re.M, "m"), (re.S, "s"), (re.X, "x")) if p.flags & bit)
    return f"(?{on}:{p.pattern})" if on else f"(?:{p.pattern})"


# The per-cell fallback scan in ColumnRoles.event, as ONE pattern derived from TS_IN_TEXT (4.6 us a row
# against 21.8 for the list). The minute-only shape has never dated an event from a stray cell.
_TS_CELL = re.compile("|".join(_alternative(p) for p in TS_IN_TEXT if p is not _TS_MINUTE_ONLY))
# The same without the bare epoch, for a table that HAS a time column: a ten-digit number in some other
# column of it is an id or a counter, and read as a time it dates the event 2004.
_TS_CELL_WRITTEN = re.compile("|".join(_alternative(p) for p in TS_IN_TEXT[:-1] if p is not _TS_MINUTE_ONLY))

_TIME_ONLY = re.compile(r"\d{1,2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?(?: ?[AaPp][Mm])?")
_DATE_ONLY = re.compile(r"\d{4}[-/]\d{1,2}[-/]\d{1,2}|\d{1,2}[-/.]\d{1,2}[-/.]\d{4}|\d{1,2}[- ][A-Za-z]{3}[- ]\d{4}")
# How Kibana prints a number (a port, an event id). Its lists are written with a space after the comma,
# so in one of its exports this can only be one number.
_GROUPED_NUMBER = re.compile(r"-?\d{1,3}(?:,\d{3})+(?:\.\d+)?")


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9@/_]", "", name.strip().lower().replace(" ", "_").replace("-", "_"))


# What may not follow a role's name in a compound column: `user_agent` is not a user, `event_type` not a
# message, `time_taken` not a time, `host_count` not a host.
_QUALIFIER = re.compile(r"_(?:agent|type|kind|group|groups|role|roles|port|count|total|status|state|code|size|length"
                        r"|bytes|taken|elapsed|by|zone|timezone|tz|version|category|class|score)(?:_|\d|$|original|keyword)")


def _exact(header: list[str], names: tuple[str, ...]) -> list[int]:
    """Every column called one of `names`, best name first."""
    normed = [_norm(h) for h in header]
    return [i for cand in names for i, h in enumerate(normed) if h == cand]


def _find(header: list[str], names: tuple[str, ...]) -> Optional[int]:
    hit = _exact(header, names)
    if hit:
        return hit[0]
    normed = [_norm(h) for h in header]
    for cand in names:
        for i, h in enumerate(normed):
            if len(cand) > 3 and (h.endswith("_" + cand)
                                  or (h.startswith(cand + "_") and not _QUALIFIER.match(h, len(cand)))):
                return i
    return None


def _filled(vals: list[str], cols: list[int]) -> str:
    """The first of `cols` that says something: an export writes an empty column as nothing or as `-`."""
    n = len(vals)
    for i in cols:
        if i < n and vals[i] not in ("", "-"):
            return vals[i]
    return ""


class ColumnRoles:
    """Indices of the timestamp / host / user / msg / level columns inferred from a header row."""

    def __init__(self, header: list[str]) -> None:
        self.header = header
        self.names = [h or f"col{i + 1}" for i, h in enumerate(header)]
        self.ts = _find(header, TS_NAMES)
        self.host = _find(header, HOST_NAMES)
        self.user = _find(header, USER_NAMES)
        self.msg = _find(header, MSG_NAMES)
        self.level = _find(header, LEVEL_NAMES)
        self._cols = [[i] if i is not None else [] for i in (self.host, self.user, self.msg)]
        # a time and a level may sit in a second column on the rows where the first is empty
        self._ts_cols = _exact(header, TS_NAMES) or ([self.ts] if self.ts is not None else [])
        self._level_cols = _exact(header, LEVEL_NAMES) or ([self.level] if self.level is not None else [])
        # an Elastic export repeats a text column as `<name>.keyword`: keep one string, not two
        at = {h: i for i, h in enumerate(header)}
        self._twins = [(at[h[:-8]], i) for h, i in at.items() if h.endswith(".keyword") and h[:-8] in at]

    def _time(self, vals: list[str]) -> tuple[Optional[datetime], str]:
        """(when, the text it was read from): the first time column that holds a full timestamp, else a
        date column and a time column put together, else the date on its own."""
        date = time = tried = ""
        for i in self._ts_cols:
            v = vals[i] if i < len(vals) else ""
            if v == "" or v == "-":
                continue
            if len(v) <= 16 or v.endswith(" 00:00:00"):        # the latter: a date cell of a workbook
                if _TIME_ONLY.fullmatch(v):
                    time = time or v
                    continue
                if _DATE_ONLY.fullmatch(v.removesuffix(" 00:00:00")):
                    date = date or v.removesuffix(" 00:00:00")
                    continue
            ts = parse_ts(v)
            if ts is not None:
                return ts, v
            tried = tried or v
        if date:
            text = f"{date} {time}" if time else date
            ts = parse_ts(text)
            if ts is not None:
                return ts, text
        cell = (_TS_CELL_WRITTEN if self._ts_cols else _TS_CELL).fullmatch
        for v in vals:
            if len(v) < 40 and cell(v):
                ts, tried = parse_ts(v), v
                if ts is not None:
                    return ts, v
        return None, tried or time

    def event(self, raw: str, cells: list[str], extra: Optional[dict[str, str]] = None) -> ParsedEvent:
        vals = [c.strip() if type(c) is str else clean(c) for c in cells]
        nv = len(vals)
        for i, j in self._twins:
            if j < nv and vals[i] == vals[j]:
                vals[j] = vals[i]
        ts, ts_text = self._time(vals)
        if "@" in ts_text:
            grouped = _GROUPED_NUMBER.fullmatch
            vals = [v.replace(",", "") if "," in v and len(v) < 32 and grouped(v) else v for v in vals]
        names = self.names
        if nv > len(names):
            names = names + [f"col{i + 1}" for i in range(len(names), nv)]
        fields = {k: v for k, v in zip(names, vals) if v != ""}
        if extra:
            fields = {**extra, **fields}
        host, user, msg = (_filled(vals, c) for c in self._cols)
        if not msg:
            msg = " ".join([c for i, c in enumerate(vals) if i != self.ts and c != "" and c != "-"])
        level = _filled(vals, self._level_cols)
        if level:
            fields.setdefault("level", level)
        return ParsedEvent(raw=raw, msg=msg[:300], ts=ts, ts_text=ts_text, host=host, user=user, fields=fields)


def looks_like_header(row: list[str], next_row: Optional[list[str]]) -> bool:
    """A header row is short-ish text without timestamps/numbers, ideally distinct from the data row below."""
    cells = [" ".join(clean(c).split()) for c in row]      # a quoted name may be broken over two lines
    if not cells or not any(cells):
        return False
    filled = [c for c in cells if c]
    if len(set(filled)) < len(filled):  # duplicate names are unusual for headers
        return False
    for c in filled:
        if len(c) > 64:
            return False
        if re.fullmatch(r"[-+]?\d[\d.,:/-]*", c):
            return False
        if any(p.search(c) for p in TS_IN_TEXT):
            return False
        if not re.fullmatch(r"[A-Za-z_@#][\w .@/#()%-]*", c):
            return False
    if next_row is not None:
        nxt = [clean(c) for c in next_row]
        if nxt == cells:
            return False
        if any(re.search(r"\d", c) for c in nxt):
            return True
    normed = {_norm(c) for c in filled}
    known = normed & set(TS_NAMES + HOST_NAMES + USER_NAMES + MSG_NAMES + LEVEL_NAMES)
    return bool(known) or next_row is None


def line_event(text: str, extra: dict[str, str]) -> ParsedEvent:
    """Turn a free-text line (PDF/DOCX/OCR) into an event with a best-effort timestamp + level."""
    ts_text = ""
    ts = None
    for p in TS_IN_TEXT:
        m = p.search(text)
        if m:
            cand = m.group(1)
            ts = parse_ts(cand)
            if ts is not None:
                ts_text = cand
                break
    fields = dict(extra)
    lm = _LEVEL_RE.search(text)
    if lm:
        fields["level"] = lm.group(1).lower()
    return ParsedEvent(raw=text, msg=text[:300], ts=ts, ts_text=ts_text, fields=fields)
