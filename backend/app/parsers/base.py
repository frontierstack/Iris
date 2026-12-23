"""Parser protocol and shared helpers."""
from __future__ import annotations

import io

from dataclasses import dataclass, field
from datetime import datetime
from typing import Iterable, Iterator, Optional, Protocol, runtime_checkable

from .. import resources


@dataclass
class ParsedEvent:
    """Output of a parser before normalization (severity/entities/UTC are added later)."""

    raw: str
    msg: str
    ts: Optional[datetime] = None
    ts_text: str = ""  # raw timestamp string if the parser did not parse it
    host: str = ""
    user: str = ""
    sev: Optional[str] = None
    fields: dict[str, str] = field(default_factory=dict)
    # A record with no time that is no continuation of the one before it (a row of another table). It stays
    # without one; a log line without a time takes that of the line above.
    undated: bool = False


@runtime_checkable
class Parser(Protocol):
    name: str  # display name, e.g. "nginx combined"
    family: str  # event source family, e.g. "nginx.access"

    def sniff(self, sample: list[str], filename: str = "", head: bytes = b"") -> float:
        """Return a confidence 0..1 that this parser handles the file."""
        ...

    def parse(self, lines: Iterable[str]) -> Iterator[ParsedEvent]:
        ...


class BaseParser:
    name = "base"
    family = "generic"
    binary = False  # True if parse_bytes must be used (EVTX)
    # True when the file may be read in pieces by several processes: once `parse` has warmed up on the head,
    # a record depends on its own lines only, and `unfinished` can say where a piece may end.
    chunkable = False
    # The format quotes fields, so a record may legally span newlines. Chunk boundaries then also have to
    # land where the running count of double quotes is even.
    quoted = False
    # True when this parser has anonymous COLUMNS an analyst can name — i.e. when the MAP state is a
    # question they can actually answer. Everything else already names its own fields (syslog, nginx,
    # EVTX, JSONL…) or has no fields at all (plain text), and putting one of those in MAP asks for a
    # mapping the screen cannot even offer: the editor is driven by `Source.guessedFields`, which is
    # populated by the delimited parser and nothing else. See registry.state_for.
    mappable = False
    # True for the TERMINAL choice — the parser that gets the file when nothing else claimed it. Its
    # confidence measures how much structure it found, NOT doubt about the parser choice, so it must
    # never gate the state: a plain text log is finished, not awaiting a decision.
    fallback = False

    def sniff(self, sample: list[str], filename: str = "", head: bytes = b"") -> float:
        return 0.0

    def parse(self, lines: Iterable[str]) -> Iterator[ParsedEvent]:
        return iter(())

    def resume(self, lines: Iterable[str]) -> Iterator[ParsedEvent]:
        """Parse a later piece of the file whose head `parse` has already read on this instance."""
        return self.parse(lines)

    @staticmethod
    def unfinished(lines: list[str]) -> int:
        """How many lines at the end of a piece of the file belong with what follows it."""
        return 0

    def advance(self, chunk: bytes) -> None:
        """See a piece another process will parse, for whatever it changes about the pieces after it."""

    def parse_bytes(self, data: bytes) -> Iterator[ParsedEvent]:
        # utf-8-sig: a leading byte-order mark is dropped, not glued to the first header (textcodec)
        text = data.decode("utf-8-sig", errors="replace")
        return self.parse(text.splitlines())


def clean(s: object) -> str:
    if type(s) is str:          # the common case: a cell that is already text
        return s.strip()
    if s is None:
        return ""
    return str(s).strip()


def put_field(fields: dict[str, str], name: str, value: str) -> None:
    """Adds a value under `name`, or `name_2` and so on where another value already has that name."""
    if fields.setdefault(name, value) != value:
        n = 2
        while fields.setdefault(f"{name}_{n}", value) != value:
            n += 1


def memory_is_short() -> str:
    """Why a parser should stop here, or ''. A process that runs out of memory is killed, not told.
    `IRIS_MEMORY_FLOOR_MB=0` switches this off, as it does for text logs."""
    from ..enrich import memory_floor_bytes      # enrich imports the parsers

    free = resources.available_bytes()
    if not free or free >= min(memory_floor_bytes(), 512 << 20):
        return ""
    return f"only {free / 1e6:,.0f} MB of memory is left"


def flatten(obj: object, prefix: str = "", out: Optional[dict[str, str]] = None, depth: int = 0) -> dict[str, str]:
    """Flatten nested JSON into dotted keys with string values.

    The recursion is kept for containers; a SCALAR value of a dict is written in place rather than
    through a recursive call, because scalars are the leaves and there is one per key - on a
    CloudTrail record that was 21 Python frames per record for 21 assignments (32 us of a 50 us
    parse). The in-place branch reproduces the recursive one exactly: a leaf one level down is written
    only when `depth + 1 <= 6`, `None` becomes "", a str is itself, everything else is `str(x)`.
    `tests/test_parse_speed.py` fuzzes this against the original recursive definition.
    """
    if out is None:
        out = {}
    if depth > 6:
        return out
    if isinstance(obj, dict):
        leaf_ok = depth < 6
        for k, v in obj.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            t = type(v)
            if t is str:
                if leaf_ok and key:
                    out[key] = v
            elif t is dict or t is list or isinstance(v, (dict, list)):
                flatten(v, key, out, depth + 1)
            elif leaf_ok and key:      # `key` is "" only for an empty top-level key, which the
                out[key] = "" if v is None else str(v)   # recursive form never wrote either
    elif isinstance(obj, list):
        if all(not isinstance(x, (dict, list)) for x in obj):
            out[prefix] = ",".join(str(x) for x in obj)
        else:
            for i, v in enumerate(obj[:20]):
                flatten(v, f"{prefix}[{i}]", out, depth + 1)
    else:
        if prefix:
            out[prefix] = "" if obj is None else str(obj)
    return out


# ---------------------------------------------------------------- OOXML containers
# An .xlsx/.docx is a ZIP with a very particular layout. A file that is a zip but NOT that layout --
# a plain archive someone renamed, an OpenDocument .ods/.odt, a Numbers export -- reaches openpyxl or
# python-docx and dies with a message about the ZIP's internals:
#     KeyError: "There is no item named '[Content_Types].xml' in the archive"
# That names an implementation detail of a library the analyst did not choose, says nothing about
# which file failed or why, and reads like a bug in Iris. Identify the container instead and say what
# it actually is.
OOXML_PARTS = {
    "xl/workbook.xml": "Excel workbook",
    "word/document.xml": "Word document",
    "ppt/presentation.xml": "PowerPoint presentation",
}
_ODF_MIME = {
    "application/vnd.oasis.opendocument.spreadsheet": "OpenDocument spreadsheet (.ods)",
    "application/vnd.oasis.opendocument.text": "OpenDocument text (.odt)",
    "application/vnd.oasis.opendocument.presentation": "OpenDocument presentation (.odp)",
}


def describe_zip(data: bytes) -> tuple[str, str]:
    """What is this zip, really? -> (kind, human description).

    kind is one of: 'xlsx' | 'docx' | 'pptx' | 'odf' | 'zip' | 'notzip' | 'corrupt'.
    Used to turn a library's internal KeyError into a sentence naming the file's real type and the
    way forward. Never raises.
    """
    import zipfile
    if not data[:4].startswith(b"PK\x03\x04"):
        return "notzip", "not a ZIP container at all"
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            names = set(z.namelist())
            if "xl/workbook.xml" in names:
                return "xlsx", "Excel workbook"
            if "xl/workbook.bin" in names:
                return "xlsb", "binary Excel workbook (.xlsb)"
            if "word/document.xml" in names:
                return "docx", "Word document"
            if "ppt/presentation.xml" in names:
                return "pptx", "PowerPoint presentation"
            if "mimetype" in names:
                try:
                    mime = z.read("mimetype").decode("ascii", "replace").strip()
                except Exception:
                    mime = ""
                return "odf", _ODF_MIME.get(mime, f"OpenDocument file ({mime or 'unknown type'})")
            n = len(names)
            return "zip", f"a plain ZIP archive ({n} entr{'y' if n == 1 else 'ies'})"
    except zipfile.BadZipFile:
        return "corrupt", "a damaged or truncated ZIP container"
    except Exception:
        return "corrupt", "an unreadable ZIP container"


OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


def describe_ole2(data: bytes) -> str:
    """'encrypted' | 'doc' | '' for a compound file: the stream names stand in its directory as UTF-16."""
    if data.startswith(OLE2_MAGIC):
        for stream, kind in (("EncryptedPackage", "encrypted"), ("WordDocument", "doc")):
            if stream.encode("utf-16-le") in data:
                return kind
    return ""


def ooxml_error(data: bytes, expected: str, exc: BaseException) -> RuntimeError:
    """The message an analyst gets when an Office parser is handed something that is not that format."""
    ole = describe_ole2(data)
    if ole == "encrypted":
        return RuntimeError("this Office file is protected with a password, so its contents cannot be read. "
                            "Open it with the password, save a copy without one, and upload that.")
    if ole == "doc":
        return RuntimeError(f"this file is a Word 97-2003 document (.doc) despite the .{expected} name. "
                            f"Open it in Word, save it as .docx, then re-upload.")
    kind, what = describe_zip(data)
    if kind == expected:
        # Right container, still unreadable: keep the library's reason, it is the informative part.
        return RuntimeError(f"this {what} could not be read: {exc}")
    noun = {"xlsx": "an Excel workbook", "docx": "a Word document"}.get(expected, f"a .{expected} file")
    if kind == "zip":
        return RuntimeError(
            f"this file is {what}, not {noun}. "
            f"Rename it to .zip and Iris will expand it and parse what is inside.")
    if kind == "notzip":
        return RuntimeError(
            f"this file is {what}, so it is not {noun} despite the .{expected} name. Give it the "
            f"extension its format actually uses and re-upload.")
    if kind == "corrupt":
        return RuntimeError(f"this file is {what} - the upload may be incomplete.")
    article = "an" if what[:1].lower() in "aeiou" else "a"
    return RuntimeError(
        f"this file is {article} {what}, not {noun}. Open it in its own application and "
        f"save/export it as .{expected}, then re-upload.")
