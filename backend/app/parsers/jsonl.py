"""Generic JSON-lines parser: infers timestamp / level / message / host / user keys."""
from __future__ import annotations

import json
import re
from typing import Iterable, Iterator, Optional

import orjson

from ..normalize import parse_ts
from .base import BaseParser, ParsedEvent, flatten

TS_KEYS = ("ts", "timestamp", "@timestamp", "time", "eventTime", "datetime", "date", "t", "created_at", "logged_at", "asctime",
           "epoch", "epoch_ms", "epochMillis", "epoch_millis", "unix_time", "unixtime", "unixTime", "timestamp_ms", "ts_ms",
           "time_ms", "_time", "time_t", "event_time",
           # Okta, Entra ID, Sentinel, Microsoft 365, Windows event exports, Azure activity
           "published", "createdDateTime", "activityDateTime", "TimeGenerated", "CreationTime", "UtcTime", "TimeCreated",
           "EventTime", "eventTimestamp")
LEVEL_KEYS = ("level", "severity", "lvl", "loglevel", "log.level", "priority", "sev")
MSG_KEYS = ("msg", "message", "event", "text", "log", "description", "summary", "action")
HOST_KEYS = ("host", "hostname", "svc", "service", "app", "application", "server", "node", "container", "source")
USER_KEYS = ("user", "username", "actor", "user_id", "principal", "account", "uid", "user.name", "email")


LIST_KEYS = ("Records", "records", "events", "Events", "items", "logs", "data", "results", "hits", "entries", "rows", "value", "messages")

# Per-LINE branch only (a pretty-printed document is one record and has no per-line ratio to measure).
# A JSON-lines file is JSON on every line; a text log that happens to carry a couple of JSON blobs is
# not. The floor below is 0.45, so a handful of JSON lines used to beat a plain text file with no
# timestamps (0.2) and every non-JSON line became `parse_error: json`. Demand a majority — the same
# constant, and the same reasoning, as syslog/nginx/k8s_audit.MIN_MATCH_RATIO.
MIN_MATCH_RATIO = 0.5


def _unwrap(obj: object) -> list:
    """The records in a JSON value: an array, an object that wraps a list of them, or the object itself.

    The level that carries the time is the event. `{"events": [...]}` is a wrapper, but an object with a
    timestamp whose list holds things without one (`"target": [{...}]`) is one event, not several.
    """
    if isinstance(obj, list):
        return obj
    if not isinstance(obj, dict):
        return []
    lists = {k: v for k, v in obj.items() if isinstance(v, list) and v and all(isinstance(x, dict) for x in v[:20])}
    if not lists:
        return [obj]
    named = next((k for k in LIST_KEYS if k in lists), None)
    if named is None and len(lists) > 1:
        return [obj]
    recs = lists[named or next(iter(lists))]
    if any(k in recs[0] for k in TS_KEYS):
        return recs
    if any(k in obj for k in TS_KEYS) or (named is None and len(obj) > 3):
        return [obj]
    return recs


_STRING = re.compile(r'"(?:[^"\\\n]|\\.)*"')         # never over a line end: a cut line leaves one open
_CONTAINER = re.compile(r'\s*\[|\{[^\[]{0,2000}?"(?:' + "|".join(LIST_KEYS) + r')"\s*:\s*\[')
_FIRST_KEY = re.compile(r'\{\s*"[^"]*"')
_JSON = json.JSONDecoder()


def _depth(s: str) -> int:
    t = _STRING.sub("", s)
    return t.count("{") + t.count("[") - t.count("}") - t.count("]")


def _lone(s: str) -> object:
    """The object a line holds when it is one complete JSON object, else None."""
    if s[:1] == "{" and s[-1:] == "}":
        try:
            return orjson.loads(s)
        except orjson.JSONDecodeError:
            pass
    return None


def _own_list(head: str) -> bool:
    """Does `head` open the document's own list, and not one inside a record that was cut short?
    Elasticsearch puts its own one level down, in "hits"."""
    for close in ("]", "]}", "]}}"):
        try:
            doc = orjson.loads(head + close)
        except orjson.JSONDecodeError:
            continue
        return close != "]}}" or (isinstance(doc.get("hits"), dict) and "hits" in doc["hits"])
    return False


def _salvage(lines: list[str]) -> Iterator[tuple[object, str]]:
    """What can still be read of a document that does not parse: the whole records of a list that is cut
    short or damaged, else its lines one by one. What cannot be read comes out as (None, text)."""
    text = "\n".join(lines)
    m = _CONTAINER.match(text)
    if m and _own_list(m.group()) and not any(f'"{k}"' in m.group() for k in TS_KEYS):
        i, n, found = m.end(), len(text), []
        while True:
            while i < n and text[i] in " \t\r\n,":
                i += 1
            if i >= n or text[i] in "]}":
                break
            try:
                rec, end = _JSON.raw_decode(text, i)
            except ValueError:
                # on to the next record that begins like this one
                key = _FIRST_KEY.match(text, i)
                end = text.find(key.group(), key.end()) if key else -1
                rec, end = None, (end if end > 0 else n)
            raw = text[i:end].rstrip(" \t\r\n,")
            found.append((rec, raw if rec is None or "\n" not in raw else orjson.dumps(rec).decode()))
            i = end
        if any(isinstance(rec, dict) for rec, _ in found):
            yield from found
            return
    for line in lines:
        s = line.strip()
        if s:
            try:
                yield (orjson.loads(s) if s[0] in "{[" else None), s
            except orjson.JSONDecodeError:
                yield None, s


def json_documents(lines: Iterable[str]) -> Iterator[tuple[object, str]]:
    """(value, raw) of every JSON document in `lines`: one per line, or spread over several. A part that
    is not JSON comes out as (None, raw).

    A line that opens a document it does not finish may be a damaged log line, so reading resumes at the
    first proof that it was one: two complete objects in a row with no comma between them, which no
    document contains.
    """
    buf: list[str] = []
    depth = 0
    before: object = None                  # the object the last buffered line held, if it was complete
    for line in lines:
        s = line.strip()
        if not s:
            continue
        if not buf:
            if s[0] not in "{[":
                yield None, s
                continue
            try:
                yield orjson.loads(s), s
                continue
            except orjson.JSONDecodeError:
                pass
            depth, before = 0, None
        else:
            obj = _lone(s)
            if obj is not None and before is not None:
                last = buf.pop()
                yield from _salvage(buf)
                yield before, last.strip()
                yield obj, s
                buf = []
                continue
            before = obj
        buf.append(line)
        depth += _depth(s)
        if depth <= 0:
            yield from _finish(buf)
            buf = []
    if buf:
        yield from _finish(buf)


def _finish(buf: list[str]) -> Iterator[tuple[object, str]]:
    text = "\n".join(buf)
    try:
        doc = orjson.loads(text.rstrip().rstrip(","))
    except orjson.JSONDecodeError:
        yield from _salvage(buf)
        return
    yield doc, text


def unfinished(lines: list[str]) -> int:
    """How many lines at the end of `lines` to read together with what follows, so that a file may be read
    in pieces: all of them after the last two complete objects in a row (see `json_documents`)."""
    run = 0
    for i in range(len(lines) - 1, -1, -1):
        s = lines[i].strip()
        if not s:
            continue
        run = run + 1 if _lone(s) is not None else 0
        if run == 1:
            end = i + 1
        elif run == 2:
            return len(lines) - end
    return len(lines)


class JsonlParser(BaseParser):
    name = "JSON lines (inferred)"
    family = "app.jsonl"
    chunkable = True

    @staticmethod
    def unfinished(lines: list[str]) -> int:
        return unfinished(lines)

    def sniff(self, sample: list[str], filename: str = "", head: bytes = b"") -> float:
        lines = [l for l in sample if l.strip()][:200]
        if not lines:
            return 0.0
        first = lines[0].lstrip()
        if first.startswith("[") or (first.startswith("{") and not first.rstrip().endswith("}")):
            # pretty-printed / array JSON document: sniff by structure of the whole sample
            text = "\n".join(lines)
            try:
                obj = orjson.loads(text)
                recs = _unwrap(obj)
                if recs and all(isinstance(r, dict) for r in recs[:20]):
                    with_ts = sum(1 for r in recs[:50] if any(k in r for k in TS_KEYS))
                    return round(min(0.9, 0.7 + 0.2 * with_ts / min(len(recs), 50)), 3)
                return 0.4 if isinstance(obj, (dict, list)) else 0.0
            except orjson.JSONDecodeError:
                pass
            # sample truncated: structural hint only
            if first.startswith("[") and "{" in text[:2000]:
                return 0.75
            if first.startswith("{") and any(f'"{k}"' in text[:2000] for k in LIST_KEYS):
                return 0.72
            return 0.0
        ok = 0
        with_ts = 0
        for l in lines:
            s = l.strip()
            if not (s.startswith("{") and s.endswith("}")):
                continue
            try:
                obj = orjson.loads(s)
            except orjson.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                ok += 1
                if any(k in obj for k in TS_KEYS):
                    with_ts += 1
        ratio = ok / len(lines)
        if ratio < MIN_MATCH_RATIO:
            return 0.0
        conf = 0.45 + 0.35 * ratio + 0.12 * (with_ts / max(ok, 1))
        return round(min(0.92, conf), 3)

    @staticmethod
    def _pick(obj: dict, keys: tuple[str, ...]) -> tuple[Optional[str], str]:
        for k in keys:
            if k in obj and obj[k] not in (None, ""):
                v = obj[k]
                if isinstance(v, (dict, list)):
                    continue
                return k, str(v)
        return None, ""

    def parse(self, lines: Iterable[str]) -> Iterator[ParsedEvent]:
        for doc, raw in json_documents(lines):
            if doc is None:
                yield ParsedEvent(raw=raw, msg=raw[:200], fields={"parse_error": "json"})
                continue
            recs = _unwrap(doc)
            if len(recs) == 1 and recs[0] is doc:
                yield self._one(doc, raw)
                continue
            for rec in recs:
                if isinstance(rec, dict):
                    yield self._one(rec, orjson.dumps(rec).decode())
                else:
                    r = orjson.dumps(rec).decode()
                    yield ParsedEvent(raw=r, msg=r[:200])

    def _one(self, obj: dict, s: str) -> ParsedEvent:
        if True:
            fields = flatten(obj)
            _, ts_text = self._pick(obj, TS_KEYS)
            _, level = self._pick(obj, LEVEL_KEYS)
            _, msg = self._pick(obj, MSG_KEYS)
            _, host = self._pick(obj, HOST_KEYS)
            _, user = self._pick(obj, USER_KEYS)
            if level:
                fields["level"] = level
            if not msg:
                msg = s[:200]
            else:
                # enrich message with a few notable scalar fields
                extras = []
                for k in ("rows", "dest", "path", "status", "duration_ms", "error", "reason", "count", "bytes"):
                    if k in obj and not isinstance(obj[k], (dict, list)):
                        v = obj[k]
                        if k == "rows" and isinstance(v, int):
                            v = f"{v:,}"
                        extras.append(f"{k}={v}")
                if extras:
                    msg = f"{msg} — " + " ".join(extras)
            return ParsedEvent(raw=s, msg=msg[:300], ts=parse_ts(ts_text) if ts_text else None, ts_text=ts_text,
                               host=host, user=user, sev=None, fields=fields)
