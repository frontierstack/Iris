"""SQLite database parser.

Evidence databases (browser history, chat apps, EDR/agent caches, application logs) are read STRICTLY
read-only: the bytes are written to a temp file and opened through a `file:...?mode=ro&immutable=1` URI,
so sqlite never creates a -wal/-shm sibling, never rolls a journal back and never mutates the evidence.

Every row of every table becomes one event with the table name in `fields["table"]`. Views are left out:
they hold no rows of their own. Which column is the time, and on which clock (Unix, Chrome, Apple, Windows,
.NET), is worked out per column (`TableRoles`); a row that has no time says so and gets none. A damaged page
costs the rows on it, and the event after the last row before it says how many were not read.

READABILITY IS THE WHOLE POINT, and a normalised database defeats a naive row dump. Brave/Chrome history
is the case that proved it: `visits` rows came out as `id=1 url=14 visit_time=13426745475080779
transition=805306370 …` — every interesting value is a FOREIGN KEY into another table, so the analyst got
integers where they needed URLs. Three things fix that, all generic:

* `Resolver` follows references, declared or not. Chrome declares NO foreign keys, so a column is matched
  to a table by name as well (`visits.url` -> `urls`, `visited_links.link_url_id` -> `urls`,
  `segment_usage.segment_id` -> `segments`), and the referenced row is rendered by its own label column
  (url / title / name / path / …). Lookups are single indexed reads behind a bounded cache.
* the message is SYNTHESISED from the informative columns — resolved references and real text — instead
  of concatenating every column, which is how a download row came out as the message "0".
* a few well-documented enums are decoded (Chrome page transitions), because `transition=805306370` is
  not evidence anyone can read.

Module is named `sqlitedb` on purpose: a top-level `sqlite.py` is harmless today but a package module named
after a stdlib-adjacent name is a trap waiting to happen.
"""
from __future__ import annotations

import functools
import hashlib
import itertools
import os
import re
import sqlite3
import tempfile
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Iterator, NamedTuple, Optional, Union

from ..normalize import parse_ts
from .base import BaseParser, ParsedEvent, memory_is_short, put_field
from .tabular import HOST_NAMES, MSG_NAMES, TS_NAMES, USER_NAMES, _norm

UTC = timezone.utc

MAGIC = b"SQLite format 3\x00"
# Standalone journal / WAL siblings: useful to recognise so the analyst gets a real explanation instead of
# a screenful of extracted strings.
WAL_MAGIC = b"\x37\x7f\x06\x82"
WAL_MAGIC_ALT = b"\x37\x7f\x06\x83"
JOURNAL_MAGIC = b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7"

EXTENSIONS = (".sqlite", ".sqlite3", ".db", ".db3", ".sqlitedb", ".s3db")
# Siblings of a live database. Copying a browser profile takes these along, and they were being ingested
# as "plain text" (an empty -wal became a MAP source waiting for a field mapping) or as binary strings.
# They are not evidence on their own — they are a fragment of the database next to them — so they are
# claimed here and REFUSED with the sentence that says what to do instead.
SIBLING_SUFFIXES = ("-wal", "-shm", "-journal")

# Rows read of one table and of the whole file. 0 = all of them. A cap that is hit is an event that says so.
MAX_ROWS_PER_TABLE = 0
MAX_TOTAL_ROWS = 0
MEMORY_CHECK_EVERY = 50_000
SAMPLE_ROWS = 60           # rows sampled per table when guessing column roles
MAX_BLOB_WORDS = 64 * 1024  # blobs up to this size are searched for words (a message, a path)
MAX_REF_CACHE = 200_000    # resolved foreign keys held in memory (a bounded dict, not a leak)
MAX_LABEL_LEN = 2000
MAX_MSG_LEN = 300
MSG_PARTS = 8              # informative columns folded into one event message

# Columns worth showing as the label of a REFERENCED row, best first. `url` beats `title` because an
# analyst pivots on the URL; the title comes along as a parenthetical.
LABEL_NAMES = ("url", "name", "title", "path", "target_path", "value", "term", "email", "address",
               "username", "user", "handle", "filename", "file", "message", "text", "query", "host")
# Purely numeric values are noise (ids, flags, scores) UNLESS the column name says the number is the
# point. Without this every row drags along `hidden=0 typed_count=0 annotation_flags=0`.
NUMERIC_KEEP = ("count", "bytes", "size", "len", "duration", "port", "status", "code", "state", "level",
                "pid", "score", "total", "errno", "attempts", "version")
# Columns that are never worth reading: surrogate keys and internal bookkeeping.
NOISE_COLS = ("rowid", "guid", "uuid", "cache_guid", "etag", "hash", "checksum", "sync_id")

# Chrome/Brave/Edge page transitions. The low byte is the core type; the high bits are qualifiers.
# Documented in components/history — `transition=805306370` means "link, chain start, chain end".
CHROME_TRANSITION_CORE = {
    0: "link", 1: "typed", 2: "auto_bookmark", 3: "auto_subframe", 4: "manual_subframe", 5: "generated",
    6: "start_page", 7: "form_submit", 8: "reload", 9: "keyword", 10: "keyword_generated",
}
CHROME_TRANSITION_QUALIFIERS = (
    (0x00800000, "forward_back"), (0x01000000, "from_address_bar"), (0x02000000, "home_page"),
    (0x04000000, "from_api"), (0x10000000, "chain_start"), (0x20000000, "chain_end"),
    (0x40000000, "client_redirect"), (0x80000000, "server_redirect"),
)


def decode_chrome_transition(v: Any) -> str:
    try:
        n = int(v)
    except (TypeError, ValueError):
        return ""
    if n < 0:
        return ""
    core = CHROME_TRANSITION_CORE.get(n & 0xFF)
    if core is None:
        return ""
    quals = [name for bit, name in CHROME_TRANSITION_QUALIFIERS if n & bit]
    return core + ("+" + "+".join(quals) if quals else "")


# (table, column) -> decoder. Deliberately keyed on BOTH: a bare column name called `state` means
# something different in every schema, and guessing wrong would put a confident wrong word in evidence.
ENUM_DECODERS: dict[tuple[str, str], Any] = {
    ("visits", "transition"): decode_chrome_transition,
    ("moz_historyvisits", "visit_type"): lambda v: {1: "link", 2: "typed", 3: "bookmark", 4: "embed",
                                                    5: "redirect_permanent", 6: "redirect_temporary",
                                                    7: "download", 8: "framed_link",
                                                    9: "reload"}.get(int(v), "") if str(v).lstrip("-").isdigit() else "",
}

# The WAL caveat is a real evidence problem, not a nag: Iris opens the database `immutable=1`, which
# tells sqlite to ignore any -wal. Rows committed to the WAL but not yet checkpointed into the main file
# are therefore NOT read - on a live browser profile that is the most recent activity, which is usually
# the part being investigated.
WAL_HINT = ("this is a SQLite write-ahead log (-wal) sibling, not a database. Upload the main "
            ".db/.sqlite file - Iris reads it read-only. Note that a -wal is never replayed: anything "
            "committed to it but not yet checkpointed into the main file will be missing, so take a "
            "checkpointed copy of the database if the newest records matter.")

ENCRYPTED_HINT = (
    "this file is not a readable SQLite database - it is encrypted (SQLCipher / WxSQLite) or the header is "
    "corrupt. Iris cannot decrypt it; supply a decrypted export."
)


# --------------------------------------------------------------------------- clocks
class Clock(NamedTuple):
    per_second: float      # units in a second
    offset: float          # seconds from its zero to 1970
    lo: float              # what the years 2000 to 2035 look like on it
    hi: float


_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def _clock(per_second: float, offset: float, least: float = 0) -> Clock:
    return Clock(per_second, offset, max((946_684_800 + offset) * per_second, least), (2_051_222_400 + offset) * per_second)


# Every clock evidence databases keep time by. Their numbers for 2000 to 2035 hardly overlap, so the
# values of a column say which one it uses; where two fit equally well the first listed wins.
MILLIS, MICROS = _clock(1e3, 0), _clock(1e6, 0)
WEBKIT = _clock(1e6, 11_644_473_600)                    # Chrome: microseconds since 1601
CLOCKS = (_clock(1, 0), MILLIS, MICROS, _clock(1e9, 0), WEBKIT,
          _clock(1e7, 11_644_473_600),                  # Windows FILETIME
          _clock(1e7, 62_135_596_800),                  # .NET ticks
          _clock(1, -978_307_200, 1e8),                 # Apple (Core Data, Safari): seconds since 2001
          _clock(1e9, -978_307_200, 1e17),              # iMessage: the same in nanoseconds
          _clock(1, 2_082_844_800),                     # old Mac: seconds since 1904
          _clock(1 / 86_400, 2_440_587.5 * 86_400))     # Julian day

# Says that a column is a time, that it is not, and that it is when something will end.
_TIME_NAME = re.compile(r"time|date|stamp|creat|modif|access|visit|epoch|when|utc|start|finish|seen|sent|receiv|occur|changed"
                        r"|(?:^|_)(?:ts|at|on|end|last)(?:_|$)|[a-z](?:At|On|Ts|TS)$", re.I)
_NOT_TIME_NAME = re.compile(r"count|duration|zone|size|length|type|state|flag|offset|version|elapsed|taken|interval|bytes|phone"
                            r"|(?:^|_)id$|[a-z](?:Id|ID)$", re.I)
_EXPIRY_NAME = re.compile(r"expir|until|valid_?to|not_?after", re.I)
# The start of a cell that is a date. `10.22.4.19` and `1.2.3` are not, whatever a date parser makes of them.
_DATE_CELL = re.compile(r"\d{4}[-/.]\d{1,2}[-/.]\d{1,2}|\d{1,2}[-/.](?:\d{1,2}|[A-Za-z]{3})[-/.]\d{4}|[A-Z][a-z]{2,8},? +\d|\d{1,2} [A-Z][a-z]{2}")
_NUMBER_CELL = re.compile(r"[-+]?\d+(?:\.\d+)?\Z")


def _number(v: Any) -> Optional[float]:
    if isinstance(v, (int, float)):
        return v
    return float(v) if isinstance(v, str) and _NUMBER_CELL.match(v) else None


def clock_of(values: list[float]) -> Optional[Clock]:
    """The clock on which most of these are a time between 2000 and 2035, if there is one."""
    best, most = None, 0
    for clock in CLOCKS:
        hits = sum(clock.lo <= v < clock.hi for v in values)
        if hits > most:
            best, most = clock, hits
    return best if most and most >= 0.6 * len(values) else None


def ts_from_number(v: float, clock: Optional[Clock] = None) -> Optional[datetime]:
    """The moment `v` stands for on `clock`, or on the clock that makes most sense of it alone."""
    try:
        n = float(v)
        clock = clock or clock_of([n])
        when = _EPOCH + timedelta(seconds=n / clock.per_second - clock.offset) if clock else None
    except (TypeError, ValueError, OverflowError):
        return None
    return when if when is not None and 1980 <= when.year <= 2100 else None


def ts_from_value(v: Any, clock: Optional[Clock] = None) -> Optional[datetime]:
    """The time in one cell: a number on `clock`, or a written date."""
    n = _number(v)
    if n is not None:
        return ts_from_number(n, clock) if n > 0 else None
    if not isinstance(v, str) or not _DATE_CELL.match(v):
        return None
    dt = parse_ts(v)
    if dt is None:
        return None
    dt = dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    return dt if 1980 <= dt.year <= 2100 else None


# --------------------------------------------------------------------------- value rendering
_WORDS = re.compile("[^\x00-\x1f\x7f-\x9f\ufffd]{10,}")


def _text(b: bytes) -> str:
    """A TEXT value. Old programs store their own code page in one: that is text too, not a blob."""
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        s = b.decode("utf-8", "replace")
        return b.decode("cp1252", "replace") if s.replace("\ufffd", "").isascii() else s


def _blob(b: bytes) -> str:
    """Text stored as a blob reads as text; of any other, its size, its hash and the words in it."""
    text = b.decode("utf-8", "replace") if len(b) <= MAX_BLOB_WORDS or b"\0" not in b[:4096] else "\ufffd"
    if text and "\ufffd" not in text and not any(c < 32 and c not in (9, 10, 13) for c in b):
        return text.strip()
    words = _short(" | ".join(_WORDS.findall(text)), 1000)
    return f"<blob {len(b)} bytes sha256:{hashlib.sha256(b).hexdigest()[:16]}>" + (f" {words}" if words else "")


def _short(s: str, n: int) -> str:
    return s if len(s) <= n else s[:n - 1] + "\u2026"


def render(v: Any) -> str:
    """A safe, printable rendering of a cell. BLOBs never leak binary into the event text."""
    if type(v) is str:
        return v.strip()
    if v is None:
        return ""
    if isinstance(v, bytes):
        return _blob(v)
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return str(v)


# `user_agent` is not a user, `event_type` not a message
_OTHER_THING = re.compile(r"agent|type|count|state|status|version|flag|hash|size|bytes|port|key$")


def _name_rank(col: str, names: tuple[str, ...]) -> int:
    """0 = exact name match, 1 = contains one of the names, 2 = no match."""
    n = _norm(col)
    if n in names:
        return 0
    if any(cand in n for cand in names if len(cand) > 3) and not _OTHER_THING.search(n):
        return 1
    return 2


def _pick_by_name(columns: list[str], names: tuple[str, ...]) -> Optional[int]:
    best: Optional[int] = None
    best_rank = 2
    for i, c in enumerate(columns):
        r = _name_rank(c, names)
        if r < best_rank:
            best, best_rank = i, r
    return best


class Resolver:
    """Turns a foreign key into the thing it points at.

    Declared `FOREIGN KEY`s are used when they exist, but the databases analysts actually hand over
    mostly do not declare any — Chrome's history schema declares none at all — so a column is also
    matched to a table BY NAME (`url` / `url_id` / `link_url_id` -> `urls`). A plan is worked out once
    per (table, column) and every resolved value is cached, so following a key is one indexed read.

    It refuses to guess when it would be misleading: the reference must be an integer, the target table
    must exist, and it must have a column worth showing. Otherwise the raw number is left alone — an
    unresolved id is honest, a wrong one is not.
    """

    def __init__(self, conn: sqlite3.Connection, tables: list[str]) -> None:
        self.conn = conn
        self.by_lower = {t.lower(): t for t in tables}
        self.plans: dict[tuple[str, str], Optional[tuple[str, str, str, str]]] = {}
        self.cache: dict[tuple[str, int], str] = {}
        self._cols: dict[str, list[tuple[str, str, int]]] = {}

    # ---------------------------------------------------------------- schema
    def columns(self, table: str) -> list[tuple[str, str, int]]:
        """[(name, declared type, is primary key)] — cached; one PRAGMA per table."""
        if table not in self._cols:
            quoted = '"' + table.replace('"', '""') + '"'
            try:
                info = self.conn.execute(f"PRAGMA table_info({quoted})").fetchall()
            except sqlite3.DatabaseError:
                info = []
            self._cols[table] = [(str(r[1]), str(r[2] or "").upper(), int(r[5] or 0)) for r in info]
        return self._cols[table]

    def _declared(self, table: str) -> dict[str, tuple[str, str]]:
        quoted = '"' + table.replace('"', '""') + '"'
        try:
            rows = self.conn.execute(f"PRAGMA foreign_key_list({quoted})").fetchall()
        except sqlite3.DatabaseError:
            return {}
        out: dict[str, tuple[str, str]] = {}
        for r in rows:
            if isinstance(r[2], str) and isinstance(r[3], str):
                out[r[3].lower()] = (r[2], r[4] or "")
        return out

    @staticmethod
    def _candidates(col: str) -> list[str]:
        """Table names a column called `col` might be pointing at, most likely first."""
        base = col.lower().strip()
        for suffix in ("_id", "id"):
            if base.endswith(suffix) and len(base) > len(suffix):
                base = base[: -len(suffix)].rstrip("_")
                break
        if not base:
            return []
        names = [base, base + "s", base + "es"]
        if "_" in base:                       # link_url_id -> url -> urls
            tail = base.rsplit("_", 1)[-1]
            names += [tail, tail + "s", tail + "es"]
        return names

    def _label_col(self, table: str, key_col: str) -> tuple[str, str]:
        """(primary label column, optional secondary) for a referenced table."""
        cols = self.columns(table)
        lower = {c[0].lower(): c[0] for c in cols}
        primary = ""
        for want in LABEL_NAMES:
            if want in lower and lower[want].lower() != key_col.lower():
                primary = lower[want]
                break
        if not primary:
            for name, ctype, pk in cols:
                if pk or name.lower() == key_col.lower() or name.lower() in NOISE_COLS:
                    continue
                if any(t in ctype for t in ("CHAR", "TEXT", "CLOB")):
                    primary = name
                    break
        if not primary:
            return "", ""
        secondary = ""
        if primary.lower() != "title" and "title" in lower:
            secondary = lower["title"]
        elif primary.lower() != "name" and "name" in lower:
            secondary = lower["name"]
        return primary, secondary

    def plan(self, table: str, column: str, declared: dict[str, tuple[str, str]]) -> Optional[tuple[str, str, str, str]]:
        """(ref table, key column, label column, secondary label) or None when it must not be guessed."""
        key = (table.lower(), column.lower())
        if key in self.plans:
            return self.plans[key]
        ref_table = ""
        ref_key = ""
        dec = declared.get(column.lower())
        if dec:
            ref_table = self.by_lower.get(dec[0].lower(), "")
            ref_key = dec[1]
        if not ref_table:
            candidates = self._candidates(column)
            if "_" in table:                # moz_historyvisits.place_id -> moz_places
                family = table.lower().split("_", 1)[0] + "_"
                candidates += [family + c for c in candidates]
            for cand in candidates:
                hit = self.by_lower.get(cand)
                if hit and hit.lower() != table.lower():
                    ref_table = hit
                    break
        result: Optional[tuple[str, str, str, str]] = None
        if ref_table:
            if not ref_key:
                pk = [c[0] for c in self.columns(ref_table) if c[2]]
                ref_key = pk[0] if len(pk) == 1 else "rowid"
            label, second = self._label_col(ref_table, ref_key)
            if label:
                result = (ref_table, ref_key, label, second)
        self.plans[key] = result
        return result

    # ---------------------------------------------------------------- lookup
    def lookup(self, plan: tuple[str, str, str, str], n: int) -> str:
        if n <= 0:                      # 0 / -1 are Chrome's "no reference", not row 0
            return ""
        ref_table, ref_key, label, second = plan
        ck = (ref_table + "|" + label, n)
        hit = self.cache.get(ck)
        if hit is not None:
            return hit
        qt = '"' + ref_table.replace('"', '""') + '"'
        ql = '"' + label.replace('"', '""') + '"'
        qk = "rowid" if ref_key == "rowid" else '"' + ref_key.replace('"', '""') + '"'
        cols = ql + (', "' + second.replace('"', '""') + '"' if second else "")
        try:
            row = self.conn.execute(f"SELECT {cols} FROM {qt} WHERE {qk} = ? LIMIT 1", (n,)).fetchone()
        except sqlite3.DatabaseError:
            self.plans[(ref_table.lower(), label.lower())] = None
            return ""
        text = ""
        if row:
            main = _short(render(row[0]), MAX_LABEL_LEN)
            extra = _short(render(row[1]), 200) if second and len(row) > 1 else ""
            if main and extra and extra != main:
                text = f"{main} ({extra})"
            else:
                text = main
        if len(self.cache) < MAX_REF_CACHE:
            self.cache[ck] = text
        return text


class TableRoles:
    """Which column of a table is the timestamp / message / host / user, from names AND sampled values."""

    def __init__(self, columns: list[str], sample: list[tuple[Any, ...]]) -> None:
        self.columns = columns
        self.times = self._pick_times(columns, sample)
        self.ts = self.times[0][0] if self.times else None
        self.msg = _pick_by_name(columns, MSG_NAMES)
        self.host = _pick_by_name(columns, HOST_NAMES)
        self.user = _pick_by_name(columns, USER_NAMES)
        if self.msg is None:
            self.msg = self._widest_text(columns, sample)

    @staticmethod
    def _pick_times(columns: list[str], sample: list[tuple[Any, ...]]) -> list[tuple[int, Optional[Clock]]]:
        """The columns that hold a time, best first, and the clock each uses. A row is dated by the first
        of them it fills. A size or an id in the right range is not a time: a plain number needs a name
        that says so, unless it counts milliseconds or microseconds. When a thing expires is not when
        it happened."""
        found: list[tuple[int, float, int, Optional[Clock]]] = []
        for i, col in enumerate(columns):
            if _EXPIRY_NAME.search(col):
                continue
            named = 0 if _norm(col) in TS_NAMES else 1 if _TIME_NAME.search(col) else 2
            if named and _NOT_TIME_NAME.search(col):
                continue
            vals = [row[i] for row in sample if row[i] not in (None, "", 0, "0", -1)]
            numbers = [n for n in map(_number, vals) if n is not None]
            clock = clock_of(numbers) if numbers else None
            hits = sum(ts_from_value(v, clock) is not None for v in vals)
            if not vals:
                if named < 2:                    # nothing in the first rows: judged value by value
                    found.append((named, 0, i, None))
            elif hits >= 0.6 * len(vals) and (named < 2 or not numbers or clock in (MILLIS, MICROS, WEBKIT)):
                found.append((named, -hits, i, clock))
        return [(i, clock) for _, _, i, clock in sorted(found, key=lambda f: f[:3])]

    def when(self, row: tuple[Any, ...]) -> tuple[Optional[datetime], Optional[int]]:
        for i, clock in self.times:
            ts = ts_from_value(row[i], clock)
            if ts is not None:
                return ts, i
        return None, None

    @staticmethod
    def _widest_text(columns: list[str], sample: list[tuple[Any, ...]]) -> Optional[int]:
        best: Optional[int] = None
        best_len = 12  # below this it is an id/flag, not a message
        for i in range(len(columns)):
            vals = [row[i] for row in sample if i < len(row) and isinstance(row[i], str)]
            if not vals:
                continue
            avg = sum(len(v) for v in vals) / len(vals)
            if avg > best_len:
                best, best_len = i, avg
        return best


@functools.lru_cache(maxsize=4096)
def _column_kind(col: str) -> tuple[bool, bool, bool]:
    """(it is noise, its number is worth showing, it is the id)"""
    low = col.lower()
    return low in NOISE_COLS or low.endswith("_guid"), any(k in low for k in NUMERIC_KEEP), low == "id"


def _informative(col: str, text: str, resolved: bool) -> bool:
    """Is this cell worth putting in the one-line message?

    A row dump reads as noise because most columns are surrogate keys and zero flags. A resolved
    reference always earns its place; plain text earns it by having letters; a bare number only earns
    it when the column name says the number is the point (bytes, count, duration, status...).
    """
    if not text:
        return False
    if resolved:
        return True
    noise, count, is_id = _column_kind(col)
    if noise or text in ("0", "-1", "0.0"):
        return False
    if not text.isdecimal() and any(map(str.isalpha, text)):
        return len(text) > 1 or not is_id
    return count


def summarise(table: str, columns: list[str], rendered: list[str], resolved: dict[int, str],
              msg_idx: Optional[int], ts_idx: Optional[int]) -> str:
    """One readable line for a row: the message column first if there is one, then whatever else says
    something. `downloads` used to come out as the single character "0" — the widest-text guess picked a
    flag column and nothing else was shown."""
    parts: list[str] = []
    lead = ""
    if msg_idx is not None and msg_idx < len(rendered):
        text = resolved.get(msg_idx) or rendered[msg_idx]
        if _informative(columns[msg_idx], text, msg_idx in resolved):
            lead = text
    for i, col in enumerate(columns):
        if i >= len(rendered) or i == msg_idx or i == ts_idx:
            continue
        text = resolved.get(i) or rendered[i]
        if not _informative(col, text, i in resolved):
            continue
        parts.append(f"{col}={text[:MAX_MSG_LEN]}")
        if len(parts) >= MSG_PARTS:
            break
    body = " ".join(x for x in ([lead[:MAX_MSG_LEN]] + parts) if x)
    return f"{table}: {body}".strip() if body else f"{table}: (empty row)"


class SqliteParser(BaseParser):
    name = "SQLite database"
    family = "db.sqlite"
    binary = True
    extensions = EXTENSIONS

    def __init__(self, filename: str = "") -> None:
        # A zero-byte -wal has no magic bytes at all, so the only thing that identifies it is its NAME.
        # registry.binary_hint passes it in; parse_bytes falls back to this when called without one.
        self.filename = filename

    def sniff(self, sample: list[str], filename: str = "", head: bytes = b"") -> float:
        if head.startswith(MAGIC):
            return 1.0
        lower = filename.lower()
        if lower.endswith(SIBLING_SUFFIXES) or head.startswith((WAL_MAGIC, WAL_MAGIC_ALT, JOURNAL_MAGIC)):
            return 1.0        # claim it so the refusal below is what the analyst reads
        if lower.endswith(EXTENSIONS):
            return 0.75
        return 0.0

    def parse(self, lines: Iterable[str]) -> Iterator[ParsedEvent]:
        return iter(())

    def parse_bytes(self, data: bytes, filename: str = "") -> Iterator[ParsedEvent]:
        low = (filename or getattr(self, "filename", "") or "").lower()
        if data.startswith((WAL_MAGIC, WAL_MAGIC_ALT)) or low.endswith("-wal"):
            raise RuntimeError(WAL_HINT)
        if data.startswith(JOURNAL_MAGIC) or low.endswith("-journal"):
            raise RuntimeError("this is a SQLite rollback journal (-journal) sibling, not a database. "
                               "Upload the main .db/.sqlite file instead - it is read on its own.")
        if low.endswith("-shm"):
            raise RuntimeError("this is a SQLite shared-memory index (-shm) sibling, not a database. It "
                               "holds no records at all. Upload the main .db/.sqlite file instead.")
        if not data.startswith(MAGIC):
            raise RuntimeError(f"not a SQLite database: {ENCRYPTED_HINT}")
        fd, tmp = tempfile.mkstemp(prefix="iris-sqlite-", suffix=".db")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            yield from self._read(tmp)
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass

    # ---------------------------------------------------------------- reading
    def _read(self, path: str) -> Iterator[ParsedEvent]:
        uri = "file:" + path.replace("?", "%3f").replace("#", "%23") + "?mode=ro&immutable=1"
        try:
            conn = sqlite3.connect(uri, uri=True, timeout=5.0)
        except sqlite3.Error as exc:
            raise RuntimeError(f"could not open the SQLite database read-only: {exc}")
        conn.text_factory = _text
        try:
            tables = self._tables(conn)
            if not tables:
                raise RuntimeError("the SQLite database contains no user tables")
            resolver = Resolver(conn, tables)
            emitted = 0
            for table in tables:
                for ev in self._table_events(conn, table, resolver):
                    emitted += 1
                    yield ev
                    stop = ""
                    if emitted % MEMORY_CHECK_EVERY == 0:
                        stop = memory_is_short()
                    elif emitted == MAX_TOTAL_ROWS:
                        stop = f"no more than {MAX_TOTAL_ROWS:,} rows are read"
                    if stop:
                        yield _damage(table, f"Reading stopped in table {table}, after {emitted:,} rows of this database: {stop}")
                        return
        finally:
            conn.close()

    def _tables(self, conn: sqlite3.Connection, lenient: bool = False) -> list[str]:
        try:
            rows = conn.execute(
                r"SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite\_%' ESCAPE '\'"
            ).fetchall()
        except sqlite3.DatabaseError as exc:
            if "not a database" in str(exc).lower():
                raise RuntimeError(ENCRYPTED_HINT)
            if not lenient:
                # A file shorter than its header says is refused as a whole, unless this is set. Nothing
                # is written: the file is open read-only. What is missing shows table by table.
                conn.execute("PRAGMA writable_schema=ON")
                return self._tables(conn, lenient=True)
            raise RuntimeError(f"the SQLite database could not be read (corrupt?): {exc}")
        return sorted(name for (name,) in rows if name)

    @staticmethod
    def _rows(conn: sqlite3.Connection, table: str) -> Iterator[Union[list[str], tuple[Any, ...], ParsedEvent]]:
        """The names of the columns, then the rows. Where the file is damaged SQLite stops, so the rows
        behind the damage are read from the end of the table backwards."""
        quoted = '"' + table.replace('"', '""') + '"'
        n = 0
        try:
            cur = conn.execute(f"SELECT * FROM {quoted}")
            yield [d[0] for d in cur.description]
            for row in cur:
                n += 1
                yield row
            return
        except (sqlite3.Error, ValueError) as exc:
            error = str(exc)
        # Python steps to the next row before it hands over the one it has, so the last good row went
        # down with the error: it is asked for by itself.
        def one(sql: str) -> Optional[tuple[Any, ...]]:
            try:
                return conn.execute(sql).fetchone()
            except (sqlite3.Error, ValueError):
                return None
        row = one(f"SELECT * FROM {quoted} LIMIT 1 OFFSET {n}")
        if row:
            n += 1
            yield row
        at = one(f"SELECT rowid FROM {quoted} LIMIT 1 OFFSET {n - 1}") if n else None
        last = at[0] if at else 0
        behind = f"SELECT rowid, * FROM {quoted}" + (f" WHERE rowid > {int(last)}" if at else "") + " ORDER BY rowid DESC"
        tail: list[tuple[Any, ...]] = []
        if at or not n:                     # no rowid to go by (WITHOUT ROWID): nothing to read backwards
            try:
                tail.extend(conn.execute(behind))
            except (sqlite3.Error, ValueError):
                row = one(f"{behind} LIMIT 1 OFFSET {len(tail)}")
                if row:
                    tail.append(row)
        between = (f"after rowid {last} " if n else "") + (f"and before rowid {tail[-1][0]} " if tail else "")
        yield _damage(table, f"Table {table} could not be read in full: rows {between}are missing ({error})" if between
                      else f"Table {table} could not be read: {error}")
        yield from (row[1:] for row in reversed(tail))

    def _table_events(self, conn: sqlite3.Connection, table: str, resolver: Resolver) -> Iterator[ParsedEvent]:
        rows = self._rows(conn, table)
        columns: list[str] = []
        sample: list[Any] = []
        for row in rows:
            if isinstance(row, list):
                columns = row
            else:
                sample.append(row)
                if len(sample) >= SAMPLE_ROWS:
                    break
        roles = TableRoles(columns, [r for r in sample if isinstance(r, tuple)])
        # Which columns point at another table, worked out once for the table rather than per row.
        declared = resolver._declared(table)
        time_columns = {i for i, _ in roles.times}
        ref_plans = {i: plan for i, col in enumerate(columns)
                     if i not in time_columns and (plan := resolver.plan(table, col, declared)) is not None}
        id_columns = {i for i in ref_plans if columns[i].lower().endswith("id")}
        enums = {i: ENUM_DECODERS[(table.lower(), col.lower())] for i, col in enumerate(columns)
                 if (table.lower(), col.lower()) in ENUM_DECODERS}
        special = sorted(ref_plans.keys() | enums.keys())
        n = 0
        for row in itertools.chain(sample, rows):
            if isinstance(row, ParsedEvent):
                yield row
                continue
            n += 1
            rendered = [v.strip() if type(v) is str else render(v) for v in row]
            if not any(rendered):
                continue
            fields: dict[str, str] = {"table": table, "row": str(n)}
            for col, text in zip(columns, rendered):
                if text and fields.setdefault(col, text) != text:
                    put_field(fields, col, text)
            resolved: dict[int, str] = {}
            for i in special:
                text, value = rendered[i], row[i]
                if not text:
                    continue
                # A foreign key is only useful once it is followed: `url=14` is not evidence.
                if i in ref_plans:
                    if type(value) is str and i in id_columns and text.isdecimal() and len(text) < 19:
                        value = int(text)
                    label, kept = resolver.lookup(ref_plans[i], value) if type(value) is int else "", "id"
                else:
                    label, kept = enums[i](value), "raw"
                if label:
                    resolved[i] = fields[columns[i]] = label
                    put_field(fields, f"{columns[i]}_{kept}", text)
            ts, ts_col = roles.when(row)
            msg = summarise(table, columns, rendered, resolved, roles.msg, roles.ts)
            raw = f"[{table}] " + " | ".join([
                f"{c}={resolved[i]} (#{text})" if i in resolved and resolved[i] != text else f"{c}={text}"
                for i, (c, text) in enumerate(zip(columns, rendered))])
            yield ParsedEvent(
                raw=raw, msg=msg[:MAX_MSG_LEN], ts=ts, undated=ts is None,
                ts_text=rendered[ts_col] if ts_col is not None else "",
                host=(resolved.get(roles.host) or rendered[roles.host]) if roles.host is not None else "",
                user=(resolved.get(roles.user) or rendered[roles.user]) if roles.user is not None else "",
                fields=fields,
            )
            if n == MAX_ROWS_PER_TABLE:
                yield _damage(table, f"No more than {MAX_ROWS_PER_TABLE:,} rows are read of table {table}: the rest are missing here")
                return


def _damage(table: str, note: str) -> ParsedEvent:
    return ParsedEvent(raw=note, msg=note, undated=True, fields={"table": table, "parse_error": "incomplete"})
