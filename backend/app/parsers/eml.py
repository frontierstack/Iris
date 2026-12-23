"""E-mail parser: RFC 822 `.eml`, Unix `.mbox` archives and (optionally) Outlook `.msg`.

Named `eml` rather than `email` on purpose - a module called `email.py` inside this package would be
importable as `app.parsers.email`, which is harmless, but any future `import email` written without
`from __future__ import absolute_import` habits (or a tool that adds the package dir to sys.path) would
shadow the stdlib module this file depends on. Not worth the risk.

Each message becomes ONE event: Date -> ts, Subject -> msg, sender -> user, and the security-relevant
parts (originating IPs from Received, SPF/DKIM/DMARC from Authentication-Results, body URLs, attachment
names + SHA-256) land in fields so entity extraction and the IOC panel pick them up.
"""
from __future__ import annotations

import base64
import binascii
import email
import email.policy
import hashlib
import html
import re
from email.message import Message
from email.parser import BytesHeaderParser
from email.utils import getaddresses, parsedate_to_datetime
from datetime import datetime, timezone
from typing import Iterable, Iterator, Optional

from ..normalize import is_public_ip, parse_ts
from . import textcodec
from .base import OLE2_MAGIC, BaseParser, ParsedEvent

EXTENSIONS = (".eml", ".emlx", ".mbox", ".msg", ".mbx", ".email")

MSG_MISSING = ("Outlook .msg files need the optional 'extract_msg' package (pip install extract-msg). "
               "Export the mail as .eml from Outlook for an alternative.")

_AUTH_RE = re.compile(r"\b(spf|dkim|dmarc|compauth)\s*=\s*([A-Za-z]+)", re.I)
_RECEIVED_IP = re.compile(r"\bIPv6:([0-9A-Fa-f:.]+)|\[([0-9A-Fa-f]*:[0-9A-Fa-f:.]+)\]|\b((?:\d{1,3}\.){3}\d{1,3})\b", re.I)
_RECEIVED_FROM = re.compile(r"^\s*from\s+(?:unknown\s+\()?([A-Za-z0-9._-]+)", re.I)
# Signatures say nothing a reader or a search can use, and are longer than the rest of the headers.
_BLOB_HEADERS = {"dkim-signature", "x-google-dkim-signature", "domainkey-signature", "arc-seal", "arc-message-signature"}

# extensions that are worth flagging on an inbound mail
RISKY_ATTACHMENTS = (".exe", ".scr", ".pif", ".com", ".bat", ".cmd", ".js", ".jse", ".vbs", ".vbe", ".wsf",
                     ".hta", ".lnk", ".ps1", ".jar", ".iso", ".img", ".vhd", ".msi", ".dll", ".docm", ".xlsm",
                     ".pptm", ".chm", ".reg")


def msg_available() -> bool:
    try:
        import extract_msg  # noqa: F401
        return True
    except Exception:
        return False


def looks_like_mail(filename: str, head: bytes) -> bool:
    return EmailParser().sniff(head.decode("latin-1").splitlines()[:60], filename, head) >= 0.8


# ------------------------------------------------------------------------------------ text and headers
# What mail programs mean by these names is the larger Windows/GB set, so nothing decodes worse.
_WIDER = {"gb2312": "gb18030", "gbk": "gb18030", "shift_jis": "cp932", "euc-kr": "cp949", "iso-8859-1": "cp1252",
          "latin1": "cp1252"}


def _decode(data: bytes, charset: Optional[str]) -> str:
    """The text of `data`, which may name the wrong charset, one that does not exist, or none."""
    named = str(charset or "").strip("\"' ").lower()
    for codec in (_WIDER.get(named, named), named, "utf-8"):
        try:
            if codec:
                return data.decode(codec)
        except Exception:  # noqa: BLE001 - LookupError, UnicodeError, and what odd codecs raise
            continue
    if named and named not in ("utf-8", "utf8", "us-ascii", "ascii"):
        try:
            return data.decode(named, "replace")
        except Exception:  # noqa: BLE001
            pass
    return data.decode(textcodec.sniff(data) or "utf-8", "replace")


def _clean(value: object) -> str:
    """A header value as text. The parser hands bytes that are not ASCII over as lone surrogates."""
    text = str(value)
    if text.isascii():
        return text
    try:
        return _decode(text.encode("utf-8", "surrogateescape"), None)
    except UnicodeError:
        return text.encode("utf-8", "replace").decode("utf-8")


class _Policy(type(email.policy.compat32)):
    def header_fetch_parse(self, name, value):
        return _clean(value)


_POLICY = _Policy()
_WORD = re.compile(r"=\?([^?\s]+)\?([bq])\?([^?]*)\?=", re.I)


def _unword(text: str) -> str:
    """`text` with its RFC 2047 words decoded and its white space collapsed. A character may be split over
    two neighbouring words, so their bytes are joined before decoding."""
    out: list[str] = []
    run: list[bytes] = []
    charset, at = "", 0
    for mo in _WORD.finditer(text):
        name, how, body = mo.group(1).split("*")[0].lower(), mo.group(2).lower(), mo.group(3)
        try:
            if how == "b":
                data = base64.b64decode(body.rstrip("=") + "=" * (-len(body.rstrip("=")) % 4))
            else:
                data = binascii.a2b_qp(body.encode("utf-8"), header=True)
        except (binascii.Error, ValueError):
            continue                               # not decodable: it stays in the text as it is
        between = text[at:mo.start()]
        if run and (name != charset or between.strip()):
            out.append(_decode(b"".join(run), charset))
            run = []
        if between.strip() or not at:
            out.append(between)
        run.append(data)
        charset, at = name, mo.end()
    if run:
        out.append(_decode(b"".join(run), charset))
    out.append(text[at:])
    return " ".join("".join(out).split())


def _hdr(m: Message, name: str) -> str:
    try:
        raw = m.get(name)
    except Exception:  # noqa: BLE001 - malformed input never ends a message
        return ""
    return "" if raw is None else _unword(_clean(raw))


def _all(m: Message, name: str) -> list[str]:
    try:
        return [_clean(v) for v in (m.get_all(name) or [])]
    except Exception:  # noqa: BLE001
        return []


_ADDRESS = re.compile(r"[^\s<>,;:\"()\[\]]+@[^\s<>,;:\"()]+")


def _addr_list(m: Message, name: str) -> list[str]:
    values = _all(m, name)
    try:
        found = [addr.strip().strip("<>") for _name, addr in getaddresses(values)]
    except Exception:  # noqa: BLE001
        found = []
    # `Smith, Ann <ann@example.com>` without quotes reads as two addresses, or as none
    real = [a for a in found if "@" in a] or _ADDRESS.findall(" ".join(values))
    return list(dict.fromkeys(real or [a for a in found if a]))


def _domain(addr: str) -> str:
    _, _, dom = addr.partition("@")
    return dom.strip().lower()


# --------------------------------------------------------------------------------------------- dates
_MONTHS = "Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec"
_FROM_DATE = re.compile(rf"\b({_MONTHS})\s+(\d{{1,2}})\s+(\d{{1,2}}:\d\d(?::\d\d)?)\s+(?:([+-]\d{{4}}|[A-Z]{{2,5}})\s+)?(\d{{4}})\b")


def _date(text: str) -> Optional[datetime]:
    if not text:
        return None
    try:
        ts = parsedate_to_datetime(text)
    except Exception:  # noqa: BLE001 - TypeError, ValueError, IndexError, OverflowError
        return parse_ts(text)
    # `-0000` means "this is UTC and I will not say where I am", and comes back without a zone
    return ts if ts.tzinfo is not None else ts.replace(tzinfo=timezone.utc)


def _from_line_date(line: str) -> Optional[datetime]:
    mo = _FROM_DATE.search(line)
    return _date(f"{mo[2]} {mo[1]} {mo[5]} {mo[3]} {mo[4] or '+0000'}") if mo else None


# --------------------------------------------------------------------------------------------- links
_SCHEME = re.compile(r"\b(?:https?|ftps?|smb|ldaps?|wss?|file)\Z", re.I)
_REST = re.compile(r"[^\s<>\"'\\^`{}|]+")
_ATTR_VALUE = re.compile(r"=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s\"'>]+))")
_NO_SCHEME = re.compile(r"(?://|\\\\)[\w-]+(?:\.[\w-]+)+")
_NAMESPACE = re.compile(r"\bxmlns(?::\w+)?\s*=\s*(?:\"[^\"]*\"|'[^']*')|<!DOCTYPE[^<>]*>", re.I)
_INLINE_TAG = re.compile(r"</?(?:a|b|i|u|s|em|strong|span|font|small|big|sub|sup|wbr|mark|ins|del|abbr)\b[^<>]*>", re.I)
_TAG = re.compile(r"<[^<>]*>")


def _links(text: str) -> list[str]:
    out = []
    at = text.find("://")
    while at >= 0:
        end = at + 3
        scheme = _SCHEME.search(text[max(0, at - 7):at])
        rest = _REST.match(text, end) if scheme else None
        if scheme and rest:
            end = rest.end()
            out.append((scheme.group() + "://" + rest.group()).rstrip(").,;:!'\""))
        at = text.find("://", end)
    return out


_NO_BREAKS = dict.fromkeys(map(ord, "\t\r\n"))


def _html_links(source: str) -> list[str]:
    """Where an HTML mail leads, which is in its attributes and not in the words the reader sees."""
    source = _NAMESPACE.sub(" ", source)
    found = []
    for groups in _ATTR_VALUE.findall(source):
        value = "".join(groups)
        if "/" not in value and "\\" not in value and "&" not in value:
            continue
        value = html.unescape(value).translate(_NO_BREAKS).strip()
        if _NO_SCHEME.match(value) or _SCHEME.search(value.partition("://")[0][:8]) and "://" in value:
            found.append(value.replace(" ", "%20"))
    seen = set(found)
    # style sheets, scripts, comments and the text itself; an attribute's own link is already there whole
    return found + [u for u in _links(html.unescape(source)) if u not in seen]


def _without(text: str, start: str, end: str) -> str:
    """`text` less everything from each `start` to the next `end`."""
    low, out, at = text.lower(), [], 0
    if len(low) != len(text):
        return text
    while True:
        i = low.find(start, at)
        j = low.find(end, i) if i >= 0 else -1
        if j < 0:
            return "".join(out) + text[at:]
        out.append(text[at:i])
        at = j + len(end)


def _html_text(source: str) -> str:
    source = _without(_without(source, "<!--", "-->"), "<style", "</style>")
    return html.unescape(_TAG.sub(" ", _INLINE_TAG.sub("", source)))


# --------------------------------------------------------------------------------------------- parts
class _Parts:
    """What a message is made of: its text, links, attachments, and the messages attached to it."""

    def __init__(self) -> None:
        self.texts: list[str] = []
        self.links: list[str] = []
        self.attachments: list[tuple[str, int, str]] = []      # name, size (-1: a message), SHA-256
        self.messages: list[tuple[str, object]] = []

    def add_text(self, text: str, is_html: bool = False) -> None:
        if is_html:
            self.links += _html_links(text)
            text = _html_text(text)
        else:
            self.links += _links(text)
        text = " ".join(text.split())
        # an HTML mail carries its text twice, and one copy is enough
        packed = text.replace(" ", "")
        if packed and not any(packed in t.replace(" ", "") for t in self.texts[-3:]):
            self.texts.append(text)

    @property
    def body(self) -> str:
        return " ".join(self.texts)


def _parts_of(m: Message) -> _Parts:
    parts = _Parts()
    todo = [m]
    while todo:
        part = todo.pop()
        try:
            ctype = (part.get_content_type() or "").lower()
            name = _unword(_clean(part.get_filename() or ""))
            subs = [p for p in part.get_payload() if isinstance(p, Message)] if part.is_multipart() else []
            if subs and ctype in ("message/rfc822", "message/global", "message/news"):
                for sub in subs:
                    label = name or f"{_hdr(sub, 'Subject') or 'message'}.eml"
                    parts.attachments.append((label, -1, ""))
                    parts.messages.append((label, sub))
            elif subs and ctype.startswith("message/"):      # a delivery report: its facts are headers
                for sub in subs:
                    parts.add_text("\n".join(f"{k}: {_unword(_clean(v))}" for k, v in sub.items()))
            elif part.is_multipart():
                todo.extend(reversed(subs))
            else:
                payload = part.get_payload(decode=True)
                if payload is None:
                    continue
                inline = ctype.startswith(("text/", "multipart/", "message/"))
                if name or not inline or (part.get_content_disposition() or "").lower() == "attachment":
                    parts.attachments.append((name or f"(unnamed {ctype})", len(payload),
                                              hashlib.sha256(payload).hexdigest()))
                else:
                    parts.add_text(_decode(payload, part.get_content_charset()), ctype == "text/html")
        except Exception as exc:  # noqa: BLE001 - one malformed part, and the rest of the mail still counts
            parts.attachments.append((f"(unreadable part: {type(exc).__name__})", 0, ""))
    return parts


def _put_attachments(fields: dict[str, str], entries: list[tuple[str, int, str]]) -> list[str]:
    """The attachment fields, and which of the names can run code."""
    if not entries:
        return []
    fields["attachments"] = ", ".join(f"{n} ({'attached message' if s < 0 else f'{s} bytes'})" for n, s, _ in entries)
    fields["attachment_names"] = ", ".join(n for n, _, _ in entries)
    hashes = [f"{n}=sha256:{h}" for n, _, h in entries if h]
    if hashes:
        fields["attachment_hashes"] = ", ".join(hashes)
    fields["attachment_count"] = str(len(entries))
    risky = [n for n, _, _ in entries if n.lower().rstrip(" .").endswith(RISKY_ATTACHMENTS)]
    if risky:
        fields["risky_attachment"] = ", ".join(risky)
    return risky


def _put_links(fields: dict[str, str], links: Iterable[str]) -> None:
    links = [u for u in dict.fromkeys(links) if u]
    if links:
        fields["url"] = ", ".join(links)
        fields["url_count"] = str(len(links))


def _received_chain(m: Message) -> tuple[list[str], str]:
    """(public IPs seen in Received headers, originating host). Received headers are prepended, so the
    LAST one is the first hop - that is the one that names the actual originator."""
    received = _all(m, "Received")
    ips: list[str] = []
    for line in reversed(received):
        for groups in _RECEIVED_IP.findall(line):
            ip = "".join(groups).lower()
            if is_public_ip(ip) and ip not in ips:
                ips.append(ip)
    host = ""
    if received:
        mo = _RECEIVED_FROM.match(" ".join(received[-1].split()))
        if mo:
            host = mo.group(1)
    return ips, host


def _auth_results(m: Message) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in _all(m, "Authentication-Results") + _all(m, "ARC-Authentication-Results"):
        for key, value in _AUTH_RE.findall(line):
            out.setdefault(key.lower(), value.lower())
    spf = _hdr(m, "Received-SPF")
    if spf and "spf" not in out:
        out["spf"] = spf.split()[0].lower()
    return out


def message_event(m: Message, extra: Optional[dict[str, str]] = None, inner: Optional[list] = None,
                  from_line: str = "") -> ParsedEvent:
    """One message as an event. `inner` collects (name, message) for the messages attached to it."""
    fields: dict[str, str] = dict(extra or {})
    subject = _hdr(m, "Subject")
    senders = _addr_list(m, "From")
    to = _addr_list(m, "To")
    cc = _addr_list(m, "Cc")
    bcc = _addr_list(m, "Bcc")
    reply_to = _addr_list(m, "Reply-To")
    sender = senders[0] if senders else ""

    # A message without a usable date would be given its neighbour's by the normalizer.
    date_text = _hdr(m, "Date")
    ts = _date(date_text)
    if ts is None:
        received = _all(m, "Received")
        for found, source in ((_date(received[0].rpartition(";")[2].strip()) if received else None, "Received header"),
                              (_from_line_date(from_line), "mbox separator line")):
            if found is not None:
                ts, fields["time_from"] = found, source
                break

    parts = _parts_of(m)
    body = parts.body
    if inner is not None:
        inner.extend(parts.messages)
    ips, origin_host = _received_chain(m)
    auth = _auth_results(m)

    if subject:
        fields["subject"] = subject
    if sender:
        fields["from"] = sender
        fields["email"] = sender
        dom = _domain(sender)
        if dom:
            fields["from_domain"] = dom
            fields["domain"] = dom
    for key, values in (("to", to), ("cc", cc), ("bcc", bcc), ("reply_to", reply_to)):
        if values:
            fields[key] = ", ".join(values[:20])
    if reply_to and sender and _domain(reply_to[0]) != _domain(sender):
        fields["reply_to_mismatch"] = "yes"
    for name, key in (("Message-ID", "message_id"), ("In-Reply-To", "in_reply_to"), ("Return-Path", "return_path"),
                      ("X-Mailer", "x_mailer"), ("User-Agent", "user_agent"), ("X-Originating-IP", "x_originating_ip"),
                      ("List-Id", "list_id"), ("Content-Type", "content_type")):
        v = _hdr(m, name)
        if v:
            fields[key] = v[:300]
    if date_text:
        fields["date"] = date_text
    if ips:
        fields["received_ips"] = ", ".join(ips[:10])
        fields["src_ip"] = ips[0]
    if origin_host:
        fields["origin_host"] = origin_host
    for key in ("spf", "dkim", "dmarc", "compauth"):
        if key in auth:
            fields[key] = auth[key]
    _put_links(fields, _links(subject) + parts.links)
    risky = _put_attachments(fields, parts.attachments)
    if body:
        fields["body"] = body[:1000]

    sev = None
    auth_failed = [k for k in ("spf", "dkim", "dmarc") if auth.get(k) in ("fail", "softfail", "permerror")]
    if risky:
        sev = "high"
    elif auth_failed:
        fields["auth_failed"] = ", ".join(auth_failed)
        sev = "medium"

    first = ("Date", "From", "To", "Cc", "Subject", "Message-ID", "Return-Path")
    header_lines = [f"{name}: {v}" for name in first if (v := _hdr(m, name))]
    skip = {name.lower() for name in first} | _BLOB_HEADERS
    try:
        header_lines += [f"{k}: {_unword(_clean(v))}" for k, v in m.items() if k.lower() not in skip]
    except Exception:  # noqa: BLE001
        pass
    raw = "\n".join(header_lines)
    if body:
        raw += "\n\n" + body

    return ParsedEvent(raw=raw, msg=(subject or (body[:200] if body else "(no subject)"))[:300],
                       ts=ts, ts_text=date_text, host=origin_host, user=sender, sev=sev, fields=fields)


class EmailParser(BaseParser):
    name = "E-mail message"
    family = "mail.message"
    binary = True
    extensions = EXTENSIONS

    def sniff(self, sample: list[str], filename: str = "", head: bytes = b"") -> float:
        lower = filename.lower()
        if lower.endswith(EXTENSIONS):
            return 1.0
        # a raw RFC 822 stream: header block with the headers that actually matter
        head_lines = [l for l in sample[:60]]
        if not head_lines:
            return 0.0
        joined = "\n".join(head_lines[:40])
        strong = sum(1 for h in ("Message-ID:", "Received:", "MIME-Version:", "Content-Type:", "Return-Path:",
                                 "Authentication-Results:")
                     if re.search(rf"(?mi)^{re.escape(h)}", joined))
        has_from = bool(re.search(r"(?mi)^From:\s*\S", joined))
        has_subject = bool(re.search(r"(?mi)^Subject:", joined))
        if head_lines[0].startswith("From ") and strong >= 1:
            return 0.95  # mbox separator line
        if has_from and has_subject and strong >= 2:
            return 0.92
        if has_from and strong >= 3:
            return 0.8
        return 0.0

    def parse(self, lines: Iterable[str]) -> Iterator[ParsedEvent]:
        yield from self.parse_bytes("\n".join(lines).encode("utf-8", errors="replace"))

    def parse_bytes(self, data: bytes) -> Iterator[ParsedEvent]:
        if data.startswith(OLE2_MAGIC):
            yield from self._parse_msg(data)
            return
        data = data.removeprefix(b"\xef\xbb\xbf").lstrip(b"\r\n")     # either would hide every header
        # Only an mbox starts with a From_ separator line. Gating on that keeps a body line that happens
        # to begin with "From " from splitting a single .eml into pieces.
        if data.startswith(b"From "):
            for i, (line, chunk) in enumerate(_mbox_messages(data), 1):
                yield from _events(chunk, {"mbox_index": str(i)}, line)
            return
        emlx = re.match(rb"(\d+)\s*\n", data[:32])             # Apple Mail: the length, the mail, a plist
        if emlx:
            data = data[emlx.end():emlx.end() + int(emlx[1])]
        yield from _events(data, {}, "")

    def _parse_msg(self, data: bytes) -> Iterator[ParsedEvent]:
        try:
            import extract_msg
        except Exception:
            raise RuntimeError(MSG_MISSING)
        import io

        try:
            msg = extract_msg.openMsg(io.BytesIO(data))
        except Exception as exc:
            raise RuntimeError(f"the Outlook .msg file could not be read: {exc}")
        try:
            todo: list[tuple[object, dict[str, str]]] = [(msg, {})]
            while todo:
                item, extra = todo.pop(0)
                inner: list[tuple[str, object]] = []
                ev = _outlook_event(item, extra, inner)
                yield ev
                todo[:0] = [(sub, _attached(ev, name)) for name, sub in inner]
        finally:
            try:
                msg.close()
            except Exception:
                pass


_UNREAD_SHOWN = 1 << 18         # a message nobody could take apart may be mostly attachment


def _attached(outer: ParsedEvent, name: str) -> dict[str, str]:
    return {"attached_to": outer.fields.get("message_id") or outer.msg, "attachment_name": name}


def _events(data: bytes, extra: dict[str, str], from_line: str) -> Iterator[ParsedEvent]:
    """The message in `data`, then each message attached to it."""
    try:
        m = email.message_from_bytes(data, policy=_POLICY)
    except Exception:  # noqa: BLE001 - parts nested past the recursion limit: the text stays in one piece
        m = BytesHeaderParser(policy=_POLICY).parsebytes(data)
    todo: list[tuple[Message, dict[str, str], str]] = [(m, extra, from_line)]
    while todo:
        m, extra, from_line = todo.pop(0)
        inner: list[tuple[str, Message]] = []
        try:
            ev = message_event(m, extra, inner, from_line)
        except Exception as exc:  # noqa: BLE001 - one message, and the rest of the mailbox still counts
            text = _decode(data[:_UNREAD_SHOWN], None)
            if len(data) > _UNREAD_SHOWN:
                text += f"\n[{len(data) - _UNREAD_SHOWN:,} more bytes are in the file]"
            ev = ParsedEvent(raw=text, msg=f"message could not be read ({type(exc).__name__}: {exc})"[:300],
                             ts=_from_line_date(from_line), fields={**extra, "parse_error": "mail"})
        yield ev
        todo[:0] = [(sub, _attached(ev, name), "") for name, sub in inner]


def _outlook_event(msg: object, extra: dict[str, str], inner: list[tuple[str, object]]) -> ParsedEvent:
    """One Outlook message. When it carries the transport headers they go through `message_event`, so .msg
    and .eml give the same fields; the body and the attachments are not in those headers and are merged in."""
    fields = {**extra, **_msg_extras(msg, inner)}
    body = " ".join(_outlook_body(msg)[0].split())
    subject = str(getattr(msg, "subject", "") or "")
    date = getattr(msg, "date", None)
    ts = date if isinstance(date, datetime) else _date(str(date or ""))
    if ts is not None and ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    headers = getattr(msg, "header", None)
    if isinstance(headers, Message):
        ev = message_event(headers, fields)
        if body and body[:200] not in ev.raw:
            ev.raw += "\n\n" + body
        # message_event only saw the (attachment-less) headers, so it may have settled on the
        # medium it gives an SPF/DKIM failure. A risky attachment outranks that.
        if fields.get("risky_attachment") and ev.sev not in ("critical", "high"):
            ev.sev = "high"
        if not ev.msg or ev.msg == "(no subject)":
            ev.msg = (subject or body[:200] or "(no subject)")[:300]
        if ev.ts is None or "time_from" in ev.fields:
            ev.ts = ts or ev.ts
        _merge_urls(ev.fields, fields)
        return ev
    # No transport headers in the file (a draft, or a .msg Outlook composed locally).
    sender = str(getattr(msg, "sender", "") or "")
    to = str(getattr(msg, "to", "") or "")
    for key, value in (("subject", subject), ("from", sender), ("email", sender), ("to", to)):
        if value:
            fields[key] = value
    return ParsedEvent(raw=f"Subject: {subject}\nFrom: {sender}\nTo: {to}\n\n{body}",
                       msg=(subject or body[:200] or "(no subject)")[:300], ts=ts, user=sender,
                       sev="high" if fields.get("risky_attachment") else None, fields=fields)


def _merge_urls(fields: dict[str, str], extra: dict[str, str]) -> None:
    """message_event recomputes `url` from the (header-only) MIME body, which would drop the URLs found
    in the .msg body stream. Union both lists instead of letting either win."""
    _put_links(fields, [u.strip() for source in (fields.get("url", ""), extra.get("url", "")) for u in source.split(", ")])


def _outlook_body(msg: object) -> tuple[str, list[str]]:
    """(text, links). The links come from the HTML body even when there is a plain one to read."""
    text, links = "", []
    for attr in ("body", "htmlBody", "rtfBody"):
        try:
            value = getattr(msg, attr, None)
        except Exception:  # noqa: BLE001 - a stream that does not read
            continue
        if isinstance(value, bytes):
            value = _decode(value, None)
        if not isinstance(value, str) or not value.strip() or (text and attr != "htmlBody"):
            continue
        links += _html_links(value) if attr == "htmlBody" else _links(value)
        text = text or (_html_text(value) if attr == "htmlBody" else value)
    return text, links


def _msg_extras(msg: object, inner: Optional[list] = None) -> dict[str, str]:
    """Body, links and attachments off an extract_msg object, keyed exactly like the RFC 822 path. Outlook
    keeps them in OLE streams of their own, so the transport headers know nothing of them."""
    fields: dict[str, str] = {"msg_format": "outlook"}
    text, links = _outlook_body(msg)
    body = " ".join(text.split())
    if body:
        fields["body"] = body[:1000]
    _put_links(fields, links)

    entries: list[tuple[str, int, str]] = []
    try:
        attachments = list(getattr(msg, "attachments", None) or [])
    except Exception:  # noqa: BLE001
        attachments = []
    for att in attachments:
        name = ""
        for attr in ("longFilename", "shortFilename", "name"):
            value = getattr(att, attr, None)
            if isinstance(value, str) and value.strip():
                name = value.strip()
                break
        try:
            blob = getattr(att, "data", None)
        except Exception:  # noqa: BLE001
            blob = None
        if isinstance(blob, str):
            blob = blob.encode("utf-8", errors="replace")
        if isinstance(blob, (bytes, bytearray)):
            entries.append((name or "(unnamed)", len(blob), hashlib.sha256(blob).hexdigest() if blob else ""))
        elif blob is not None and hasattr(blob, "subject"):
            name = name or f"{blob.subject or 'message'}.msg"
            entries.append((name, -1, ""))
            if inner is not None:
                inner.append((name, blob))
        else:
            entries.append((name or "(unnamed)", 0, ""))      # an unreadable stream still has a name
    _put_attachments(fields, entries)
    return fields


# --------------------------------------------------------------------------------------------- mbox
_FROM_LINE = re.compile(rb"^From [^\r\n]*", re.M)
_DAY = rb"\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\b"
_CTIME = re.compile(_DAY + rb"\s+(?:" + _MONTHS.encode() + rb")\s+\d{1,2}\s+\d{1,2}:\d\d(?::\d\d)?\s+(?:\S+\s+)?\d{4}\b")
_DATED = re.compile(_DAY + rb".*\b\d{1,2}:\d\d\b")
_HEADER = re.compile(rb"\r?\n>?[!-9;-~]+[: ]")
_MAIL_HEADER = re.compile(rb"\r?\n(?:from|to|date|subject|received|return-path|message-id|mime-version|content-type|"
                          rb"delivered-to|reply-to|status|x-[\w-]+):", re.I)


def _is_separator(data: bytes, mo: "re.Match[bytes]") -> bool:
    """A separator line, and not a sentence of the message that starts with "From"."""
    line = mo.group()
    if _CTIME.search(line) or (_DATED.search(line) and _HEADER.match(data, mo.end())):
        return True
    blank_before = mo.start() == 0 or data[max(0, mo.start() - 4):mo.start()].endswith((b"\n\n", b"\r\n\r\n"))
    return blank_before and len(line.split()) == 2 and _MAIL_HEADER.match(data, mo.end()) is not None


def _mbox_messages(data: bytes) -> Iterator[tuple[str, bytes]]:
    """(separator line, message) for each message of a mailbox."""
    line, start = "", 0
    for mo in _FROM_LINE.finditer(data):
        if mo.start() and not _is_separator(data, mo):
            continue
        if mo.start() > start:
            yield line, _unescape_from(data[start:mo.start()]).strip(b"\r\n")
        line, start = _clean(mo.group().decode("latin-1")), mo.end()
    yield line, _unescape_from(data[start:]).strip(b"\r\n")


def _unescape_from(body: bytes) -> bytes:
    """mbox escapes body lines beginning with 'From ' as '>From '."""
    return re.sub(rb"(?m)^>(>*From )", rb"\1", body)
