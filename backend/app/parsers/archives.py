"""Archive expansion: turn an uploaded container into the log files inside it.

One entry point, `expand(filename, data)`, returns the members to ingest AND the problems worth telling the
analyst about (`Expanded.errors`). Errors are never swallowed: a password-protected archive, a member that
tried to escape the extraction root, or a bomb that tripped the caps all come back as a plain-English string
that the upload endpoints turn into an ERROR source, so the UI shows it instead of silently ingesting nothing.

Member names carry the provenance: `incident.zip!var/log/auth.log`, and for nesting
`outer.zip!inner.tar.gz!var/log/auth.log`. That string becomes Source.file / Event.file, so a line can always
be traced back to the archive it came from.

Guards:
  * zip-slip  - absolute paths, drive letters and any `..` component are refused, per member.
  * zip bomb  - UNCAPPED by default (see MAX_ENTRIES); set the IRIS_ARCHIVE_MAX_* env vars to cap. Tripping a cap stops
                the expansion and reports it rather than eating the machine's RAM.
  * nesting   - archives inside archives are expanded to MAX_DEPTH levels, then reported as too deep.

7z and RAR need optional third-party packages. The imports are guarded and their absence is reported as an
unsupported-format message; the app never depends on them.
"""
from __future__ import annotations

import bz2
import io
import lzma
import os
import re
import tarfile
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Iterable, Iterator, Optional

from .. import resources
from . import textcodec


def _cap(name: str, default: int) -> int:
    """An expansion cap from the environment. 0 means NO LIMIT."""
    try:
        return max(0, int(os.environ.get(name, "") or default))
    except ValueError:
        return default


# NO SIZE OR COUNT LIMIT by default, on the analyst's instruction: "remove the archive expansion
# limit". These were a zip-bomb defence, and the trade they made is wrong for this app — a bomb is a
# hypothetical, while an archive of evidence that Iris refuses to open is the everyday case, and the
# refusal ("extract it yourself and upload the files you need") hands the analyst a chore Iris exists
# to do. An operator who wants the guard back sets the env vars; 0 is no limit.
#
# DEPTH is the exception and stays, raised to 8. With the count and byte caps gone it is the only
# thing standing between the expander and a self-referential archive — a zip quine expands forever,
# and "forever" is not a trade-off, it is a hang.
MAX_DEPTH = _cap("IRIS_ARCHIVE_MAX_DEPTH", 8)                        # outer archive = depth 0
MAX_ENTRIES = _cap("IRIS_ARCHIVE_MAX_ENTRIES", 0)                    # members across the expansion
MAX_TOTAL_BYTES = _cap("IRIS_ARCHIVE_MAX_TOTAL_MB", 0) * 1024 * 1024  # uncompressed, whole expansion
MAX_MEMBER_BYTES = _cap("IRIS_ARCHIVE_MAX_MEMBER_MB", 0) * 1024 * 1024  # uncompressed, one member

ZIP_MAGIC = b"PK\x03\x04"
GZIP_MAGIC = b"\x1f\x8b"
BZIP2_MAGIC = b"BZh"
XZ_MAGIC = b"\xfd7zXZ\x00"
SEVENZ_MAGIC = b"7z\xbc\xaf\x27\x1c"
RAR_MAGIC = b"Rar!\x1a\x07"
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
LZMA_ALONE_MAGIC = b"\x5d\x00\x00"        # .lzma, the format before .xz

TAR_EXTENSIONS = (".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz", ".tbz2", ".tar.xz", ".txz", ".tar.zst")
ARCHIVE_EXTENSIONS = (".zip", ".gz", ".bz2", ".xz", ".7z", ".rar", ".zst") + TAR_EXTENSIONS

SEVENZ_MISSING = ("7-Zip archives need the optional 'py7zr' package (pip install py7zr). "
                  "Re-pack the evidence as .zip or .tar.gz to ingest it now.")
RAR_MISSING = ("RAR archives are not supported out of the box: extracting one needs the 'rarfile' package "
               "(pip install rarfile) AND an external unrar binary, whose licence is non-free, so Iris does "
               "not ship it. Install rarfile plus unrar (or the BSD-licensed bsdtar: apt install "
               "libarchive-tools) on the host, or re-pack the evidence as .zip, .7z or .tar.gz.")
ZSTD_MISSING = ("Zstandard archives need the optional 'zstandard' package (pip install zstandard). "
                "Re-compress the evidence as .gz or .xz to ingest it now.")

OOXML_MARKER = b"[Content_Types].xml"
# Documents: a zip whose parser wants the WHOLE file, never its entries.
DOCUMENT_EXTENSIONS = (".xlsx", ".xlsm", ".docx", ".docm", ".pptx", ".pptm", ".odt", ".ods", ".odp")
# Packages: also zips, also kept whole - but because their entries are code and metadata, not evidence.
# Expanding a .jar into the pool puts hundreds of .class files in front of the analyst.
PACKAGE_EXTENSIONS = (".epub", ".jar", ".apk", ".vsix", ".nupkg", ".whl")
OFFICE_EXTENSIONS = DOCUMENT_EXTENSIONS + PACKAGE_EXTENSIONS

# What `zip_kind` can answer. 'zip' = a plain archive; 'unknown' = the directory could not be read
# (a truncated sniff head, a damaged container), which is NOT the same as "not a document".
DOCUMENT_KINDS = ("xlsx", "docx", "pptx", "odf")

_TEXT_EXTENSIONS = (".log", ".txt", ".csv", ".tsv", ".json", ".jsonl", ".xml", ".evtx.xml")


def is_ooxml(data: bytes) -> bool:
    """True for Office Open XML containers (xlsx/docx/pptx): a zip whose directory lists [Content_Types].xml."""
    if not data.startswith(ZIP_MAGIC):
        return False
    if OOXML_MARKER in data[:4096]:
        return True
    return OOXML_MARKER in data[-65536:]  # central directory sits at the end


def zip_kind(data: bytes) -> str:
    """What a zip REALLY is, from its own directory: xlsx|docx|pptx|odf|zip|unknown.

    `[Content_Types].xml` says "some OOXML package", not "an Excel workbook" - a .vsix, a .nupkg and an
    .apk all carry it. Routing on that marker plus the extension is what handed openpyxl a container it
    could only fail on, with a message about the ZIP's internals. Ask the namelist instead.

    'unknown' means the question could not be answered here (the caller holds a 64 KB sniff head, or the
    container is damaged); it must never be read as "not a document".
    """
    return zip_kind_fh(io.BytesIO(data))


def zip_kind_fh(fh) -> str:
    """`zip_kind` for an open seekable file - the central directory is at the END, so this needs the file."""
    try:
        fh.seek(0)
        if fh.read(4) != ZIP_MAGIC:
            return "unknown"
        fh.seek(0)
        with zipfile.ZipFile(fh) as z:
            names = set(z.namelist())
            if "xl/workbook.xml" in names or "xl/workbook.bin" in names:
                return "xlsx"
            if "word/document.xml" in names:
                return "docx"
            if "ppt/presentation.xml" in names:
                return "pptx"
            if "mimetype" in names:
                try:
                    if z.read("mimetype").startswith(b"application/vnd.oasis.opendocument"):
                        return "odf"
                except Exception:
                    return "unknown"
            return "zip"
    except Exception:
        return "unknown"


def is_document(name: str, data: bytes) -> bool:
    """True when this file is an Office/ODF DOCUMENT and must be handed to its parser whole.

    Detected from the container, never from the extension alone: a plain .zip full of logs that someone
    named `report.xlsx` is a zip, and the useful outcome is to EXPAND it and parse what is inside -
    not to fail the file (and, before this, the whole upload it arrived in) with "rename it to .zip".
    """
    lower = name.lower()
    if not data[:4].startswith(ZIP_MAGIC):
        # Not a zip at all. Claimed by name so the Office parser can explain the mismatch by name;
        # nothing here can expand it either way.
        return lower.endswith(DOCUMENT_EXTENSIONS)
    kind = zip_kind(data)
    if kind in DOCUMENT_KINDS:
        return True
    if kind == "unknown":  # unreadable directory: trust the name rather than shredding a real document
        return lower.endswith(DOCUMENT_EXTENSIONS) or is_ooxml(data)
    return False


@dataclass
class Expanded:
    """Members to ingest plus every problem worth showing the analyst."""

    members: list[tuple[str, bytes]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    # `expand_path` only: this file is NOT a container and its single member IS the file on disk, so
    # `members` is empty and the caller should read (or stream) the path itself. It exists so that
    # deciding "this 1.9 GB capture is not an archive" costs a 64 KB read instead of 1.9 GB — which is
    # the whole point of having a path-based entry point at all.
    passthrough: bool = False
    # `expand`/`expand_path`: the single member IS the file, but its BYTES are not — a UTF-16 text export
    # was transcoded to UTF-8 in memory. Anything that re-reads the file (phase 2, a remap, the raw
    # viewer) must re-apply the transcode, or it reads the raw UTF-16 as UTF-8 and every line comes
    # back full of NULs while the source still reports `enriched`. See `TRANSCODE_MEMBER`.
    transcoded: bool = False
    # ...and FROM WHAT: 'utf-16', 'utf-16-le', 'utf-16-be' or 'cp1252' (see parsers/textcodec.py).
    # Recorded as the `#<codec>` member so a re-read applies the same transcode.
    codec: str = ""
    # The same for a member INSIDE a container: its name -> the codec it was transcoded from. The
    # reference that reads it back ends in `!#<codec>`.
    codecs: dict[str, str] = field(default_factory=dict)
    # `expand_path` only: (payload name, codec) — this file is ONE compressed text payload and the
    # caller should READ IT AS A STREAM (`open_single`) instead of holding it. `members` is empty.
    # Set only when the bytes path would have produced exactly one plain member: see `stream_single`.
    stream: Optional[tuple[str, str]] = None

    @property
    def ok(self) -> bool:
        return not self.errors


# The pseudo member name `read_member` accepts for "the whole file, transcoded from UTF-16". Recorded
# as `<file>!<marker>` in `Store.source_member` so the re-read path is the same as for an archive member.
# Generalised to `#<codec>` for every transcode textcodec.sniff can ask for; `#utf-16` (what sources
# already on disk carry) is the same rule with codec 'utf-16'.
TRANSCODE_MEMBER = "#utf-16"


def transcode_member(codec: str) -> str:
    return "#" + (codec or "utf-16")


# Only these mark a transcode. Any other name starting with `#` is a file somebody called that.
_MARKERS = frozenset(transcode_member(c) for c in ("utf-16", "utf-16-le", "utf-16-be", "cp1252"))


def split_transcode(member: str) -> tuple[str, str]:
    """(the member without its transcode mark, the codec or ''). 'b.zip!a.log!#cp1252' -> ('b.zip!a.log',
    'cp1252'); 'a.log!#utf-16' -> ('a.log', 'utf-16'), which names the staged file itself."""
    head, bang, last = member.rpartition("!")
    return (head, last[1:]) if bang and last in _MARKERS else (member, "")


class _Budget:
    """Shared caps for one expansion (including everything nested inside it)."""

    def __init__(self) -> None:
        self.entries = 0
        self.total = 0
        self.tripped = ""

    def take(self, size: int) -> bool:
        if self.tripped:
            return False
        if MAX_ENTRIES and self.entries >= MAX_ENTRIES:
            self.tripped = (f"archive stopped after {MAX_ENTRIES:,} files - it holds more entries than Iris will "
                            "expand in one upload (possible zip bomb). Extract it yourself and upload the files "
                            "you need.")
            return False
        if MAX_TOTAL_BYTES and self.total + size > MAX_TOTAL_BYTES:
            self.tripped = (f"archive stopped at the {MAX_TOTAL_BYTES // (1024 * 1024)} MB uncompressed limit "
                            "(possible zip bomb). Extract it yourself and upload the files you need.")
            return False
        self.entries += 1
        self.total += size
        return True


def safe_member_name(name: str) -> Optional[str]:
    """Normalize an archive member path, or None if it tries to escape the extraction root (zip-slip).

    Rejected: absolute POSIX paths, Windows drive letters, UNC paths, and any `..` component. Iris never
    writes members to their archive-relative path, but a traversal attempt is evidence in its own right and
    must be reported rather than quietly flattened.
    """
    raw = str(name or "").replace("\\", "/").strip()
    if not raw:
        return None
    if raw.startswith("/") or raw.startswith("//"):
        return None
    if re.match(r"^[A-Za-z]:", raw):
        return None
    parts = [p for p in PurePosixPath(raw).parts if p not in ("", ".")]
    if any(p == ".." for p in parts):
        return None
    return "/".join(parts) or None


def _join(outer: str, inner: str) -> str:
    return f"{outer}!{inner}"


def _named(entries: Iterable[tuple[object, str]]) -> Iterator[tuple[object, Optional[str]]]:
    """(entry, the name Iris gives it) in archive order; None = refused, see `safe_member_name`.

    An archive may hold one name twice (`tar -r`, a zip appended to). Both are evidence, so the second
    is `auth (2).log`. Expanding and reading back both number them here, so a name means one entry.
    """
    used = set(_MARKERS)
    again: dict[str, int] = {}
    for entry, raw in entries:
        name = base = safe_member_name(raw)
        if base is not None:
            leaf = PurePosixPath(base)
            while name in used:
                again[base] = again.get(base, 1) + 1
                name = str(leaf.with_name(f"{leaf.stem} ({again[base]}){leaf.suffix}"))
            used.add(name)
        yield entry, name


def _is_noise(name: str, blob: bytes) -> bool:
    """macOS bookkeeping. Every other dotfile (.bash_history, .ssh/known_hosts) is evidence."""
    leaf = name.rsplit("/", 1)[-1]
    return (leaf.startswith("._") and blob.startswith(b"\x00\x05\x16\x07")) or \
           (leaf == ".DS_Store" and blob[4:8] == b"Bud1")


def _no_room(size: int) -> str:
    """Why `size` bytes cannot be held in memory right now, or ''. A process that runs out here is
    killed, not told, and takes every loaded source with it."""
    if size < 64 << 20:
        return ""
    free = resources.available_bytes()
    if not free or size < free - (512 << 20):
        return ""
    return f"it needs {size / 1e9:.1f} GB of memory and only {free / 1e9:.1f} GB is free"


def _looks_like_archive(name: str, data: bytes) -> bool:
    lower = name.lower()
    if lower.endswith(PACKAGE_EXTENSIONS) or is_document(name, data):
        return False
    if lower.endswith(ARCHIVE_EXTENSIONS):
        return True
    return bool(data[:8].startswith((ZIP_MAGIC, GZIP_MAGIC, BZIP2_MAGIC, XZ_MAGIC, SEVENZ_MAGIC, RAR_MAGIC))
                or _is_tar(data))


def _is_container(data: bytes) -> bool:
    return data[:8].startswith((ZIP_MAGIC, GZIP_MAGIC, BZIP2_MAGIC, XZ_MAGIC, ZSTD_MAGIC, SEVENZ_MAGIC,
                                RAR_MAGIC)) or _is_tar(data)


def _is_tar(data: bytes) -> bool:
    return len(data) > 262 and data[257:262] == b"ustar"


def _strip_compression_suffix(name: str) -> str:
    lower = name.lower()
    for suffix in (".gz", ".bz2", ".xz", ".lzma", ".zst", ".z"):
        if lower.endswith(suffix):
            return name[: -len(suffix)]
    return name


def expand(filename: str, data: bytes) -> Expanded:
    """Expand an uploaded file. Non-archives come back as the single member they are."""
    out = Expanded()
    budget = _Budget()
    _expand_into(out, budget, filename, data, depth=0)
    return _finish(out, budget, filename)


def _finish(out: Expanded, budget: _Budget, filename: str) -> Expanded:
    if budget.tripped:
        out.errors.append(f"{filename}: {budget.tripped}")
    elif not out.members and not out.errors:
        out.errors.append(f"{filename}: this archive opened, but there is no file with anything in it.")
    return out


# How much of a container is read to decide WHAT it is. Every sniff here looks at a magic number, an
# extension or the tar header at offset 257 — none of them needs more than a few hundred bytes.
SNIFF_BYTES = 64 * 1024


def expand_path(filename: str, path) -> Expanded:
    """`expand`, reading the container from DISK instead of from a copy of it in memory.

    The 3.35 GB packet-capture bundle is what this exists for. `expand(filename, data)` needs the whole
    container as one `bytes` before it can look at the first member — so staging that archive meant 3.6
    GB of RAM on top of the members it produced, on a VM that segfaults under exactly that pressure.

    zip and tar are the two containers that can be READ member at a time from an open file, and they are
    also the two that arrive big, so those open the path directly and never hold more than one member.
    Everything else falls back to `expand()` over the file's bytes, deliberately: the single-file
    compressors (gz/bz2/xz/zst) decompress into memory whatever we do, 7z and RAR are third-party
    readers with their own file handling, and a NON-container is about to be parsed from this same path
    anyway. All of them are already bounded by MAX_MEMBER_BYTES; the outer container was not.
    """
    try:
        with open(path, "rb") as fh:
            head = fh.read(SNIFF_BYTES)
    except OSError as exc:
        out = Expanded()
        out.errors.append(f"{filename}: could not be read ({type(exc).__name__}: {exc}).")
        return out

    lower = filename.lower()
    # An Office/OOXML package is a zip that is a DOCUMENT — its parser wants the whole file, not its
    # entries. Which it is lives in the central directory at the END of the file, which a 64 KB head
    # does not contain, so the question is asked of the open file rather than of the sniff head.
    is_zip = head.startswith(ZIP_MAGIC) or lower.endswith(".zip")
    if is_zip and not lower.endswith(PACKAGE_EXTENSIONS):
        out, budget = Expanded(), _Budget()
        try:
            with open(path, "rb") as fh:
                kind = zip_kind_fh(fh)
                if kind in DOCUMENT_KINDS or (kind == "unknown" and lower.endswith(DOCUMENT_EXTENSIONS)):
                    # A real document: its parser reads it from this same path, so never load it here.
                    return Expanded(passthrough=True)
                fh.seek(0)
                _expand_zip(out, budget, filename, None, 0, fileobj=fh)
        except OSError as exc:
            out.errors.append(f"{filename}: could not be read ({type(exc).__name__}: {exc}).")
        return _finish(out, budget, filename)

    if _is_tar(head) or _compressed_tar(head) or (lower.endswith(TAR_EXTENSIONS)
                                                  and not head.startswith(ZSTD_MAGIC)):
        out, budget = Expanded(), _Budget()
        opened = False
        try:
            with open(path, "rb") as fh:
                opened = _expand_tar(out, budget, filename, None, 0, fileobj=fh)
        except OSError as exc:
            out.errors.append(f"{filename}: could not be read ({type(exc).__name__}: {exc}).")
            return out
        if opened:
            return _finish(out, budget, filename)
        # not actually a tar after all — fall through and let the byte path decide

    # A single compressed TEXT payload is read as a stream. "gz/bz2/xz decompress into memory whatever
    # we do" was true of `expand()` and false of the file: a 549 MB conn.log.gz was held as its 549 MB
    # AND as a 2.7 GB decompressed `bytes` for the whole raw read — 3.2 GB on top of the events, on the
    # VM that then died. Only when the bytes path would have produced one plain member; anything it
    # would recurse into, cap or refuse still goes the old way below.
    if head.startswith((GZIP_MAGIC, BZIP2_MAGIC, XZ_MAGIC)):
        single = stream_single(filename, path)
        if single is not None:
            return Expanded(stream=single)

    # The formats that still need the whole file in memory. Each one either decompresses into RAM
    # regardless (gz/bz2/xz/zst), is handled by a third-party reader with its own file handling
    # (7z/rar), or rewrites the bytes before anything else sees them (a UTF-16 text export). All are
    # bounded by MAX_MEMBER_BYTES once expanded; none of them is the multi-gigabyte case.
    if (head.startswith((GZIP_MAGIC, BZIP2_MAGIC, XZ_MAGIC, ZSTD_MAGIC, SEVENZ_MAGIC, RAR_MAGIC))
            or lower.endswith((".lzma", ".7z", ".rar"))
            or _codec_of_file(filename, path, head)):
        try:
            return expand(filename, _read_all(path))
        except OSError as exc:
            out = Expanded()
            out.errors.append(f"{filename}: could not be read ({type(exc).__name__}: {exc.strerror or exc}).")
            return out

    # Not a container. Say so instead of reading it: the caller has the path and is about to parse
    # from it anyway, and this is the branch every large log takes.
    return Expanded(passthrough=True)


def _codec_of_file(name: str, path, head: bytes) -> str:
    try:
        with open(path, "rb") as fh:
            fh.seek(len(head))
            return _codec_of(name, head, fh)
    except OSError:
        return ""                     # the caller is about to read it, and reports that


def _read_all(path) -> bytes:
    with open(path, "rb") as fh:      # an unreadable file is the CALLER's error to report, by name
        return fh.read()


def _bytes_of(data: Optional[bytes], fileobj) -> bytes:
    """The container's own bytes, loaded only on the branch that actually keeps them as a member."""
    if data is not None:
        return data
    if fileobj is None:
        return b""
    try:
        fileobj.seek(0)
        return fileobj.read()
    except Exception:
        return b""


def single_codec(head: bytes) -> str:
    """'gzip' | 'bzip2' | 'xz' from the MAGIC, '' otherwise. Never from the extension: a file named .gz
    that is not gzip is a plain file somebody already unpacked."""
    if head.startswith(GZIP_MAGIC):
        return "gzip"
    if head.startswith(BZIP2_MAGIC):
        return "bzip2"
    if head.startswith(XZ_MAGIC):
        return "xz"
    return ""


def _decompressor(codec: str):
    if codec == "gzip":
        return zlib.decompressobj(31)
    if codec == "bzip2":
        return bz2.BZ2Decompressor()
    if codec == "zstd":
        import zstandard                    # guarded at expansion time
        return zstandard.ZstdDecompressor().decompressobj()
    return lzma.LZMADecompressor()


def inflate_to_the_damage(d, data: bytes) -> bytes:
    """What `d` (a zlib decompressor that has not seen `data`) can still read of `data`, which holds the
    damage. A failing call returns nothing, so the bytes go in one at a time."""
    out = []
    try:
        for i in range(len(data)):
            out.append(d.decompress(data[i:i + 1]))
    except zlib.error:
        pass
    return b"".join(out)


class SingleReader:
    """The file inside a .gz/.bz2/.xz/.zst, decompressed as it is read: every stream in it, in order.

    Damage ends the read instead of raising: half of a cut-off log is evidence. `damage` then says what
    was wrong, for the caller to report.
    """

    _IN, _OUT = 1 << 16, 1 << 20

    def __init__(self, fh, codec: str, path=None) -> None:
        self._fh, self._codec, self._path = fh, codec, path
        self._d = _decompressor(codec)
        self._in = self._piece = b""
        self._at = self._total = 0
        self._more = True
        self.damage = ""

    def __enter__(self) -> "SingleReader":
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def close(self) -> None:
        self._fh.close()

    def read(self, n: int = -1) -> bytes:
        parts: list[bytes] = []
        left = n if n is not None and n >= 0 else float("inf")
        while left > 0:
            if self._at >= len(self._piece):
                self._piece, self._at = self._next(), 0
                if not self._piece:
                    break
            got = self._piece if not self._at and len(self._piece) <= left else \
                self._piece[self._at:self._at + int(min(left, len(self._piece)))]
            self._at += len(got)
            left -= len(got)
            parts.append(got)
        return parts[0] if len(parts) == 1 else b"".join(parts)

    def _next(self) -> bytes:
        while self._more:
            if self._d.eof and not self._next_stream():
                break
            fed = self._in
            if not fed and getattr(self._d, "needs_input", True):
                fed = self._fh.read(self._IN)
                if not fed and self._codec != "gzip":       # zlib may still hold output of its own
                    return self._stop("its compressed data ends early")
            spare = self._d.copy() if self._codec == "gzip" else None
            try:
                data = self._d.decompress(fed) if self._codec == "zstd" else self._d.decompress(fed, self._OUT)
            except Exception as exc:  # noqa: BLE001 - each codec raises its own
                data = inflate_to_the_damage(spare, fed) if spare is not None else b""
                self._total += len(data)
                self._stop(str(exc) or type(exc).__name__)
                return data
            self._in = self._d.unconsumed_tail if self._codec == "gzip" else b""
            if data:
                self._total += len(data)
                return data
            if not fed and not self._d.eof and self._codec == "gzip":
                return self._stop("its compressed data ends early")
        return b""

    def _next_stream(self) -> bool:
        """At the end of one stream: start the next, if there is one. Zeros between them are padding."""
        rest = self._d.unused_data.lstrip(b"\0")
        while len(rest) < 6:
            got = self._fh.read(self._IN)
            if not got:
                break
            rest = (rest + got).lstrip(b"\0")
        if rest and (single_codec(rest) or ("zstd" if rest.startswith(ZSTD_MAGIC) else "")) != self._codec:
            size = len(rest)
            while got := self._fh.read(self._OUT):
                size += len(got)
            self._more = False
            self._note(f"{size:,} bytes after the end of its compressed data are something else and were not read.")
            return False
        if not rest:
            self._more = False
            return False
        self._d, self._in = _decompressor(self._codec), rest
        return True

    def _stop(self, why: str) -> bytes:
        self._more = False
        self._note(f"the file is damaged after {self._total:,} bytes of its contents ({why}). What came "
                   "before that was read; the rest could not be.")
        return b""

    def _note(self, text: str) -> None:
        self.damage = text
        if self._path is not None:
            _DAMAGED[str(self._path)] = text


_DAMAGED: dict[str, str] = {}


def damage_in(path) -> str:
    """What was wrong with the compressed file at `path`, once a reader from `open_single` reached it."""
    return _DAMAGED.get(str(path), "")


def open_single(path, codec: str) -> SingleReader:
    """The payload of a compressed file, as a stream. See `SingleReader`."""
    _DAMAGED.pop(str(path), None)
    return SingleReader(open(path, "rb"), codec, path)


def _unpack(data: bytes, codec: str) -> tuple[bytes, str]:
    """(the payload, what was wrong with it or '')."""
    reader, out = SingleReader(io.BytesIO(data), codec), io.BytesIO()
    check = 256 << 20
    while piece := reader.read(1 << 20):
        out.write(piece)
        if out.tell() > check:
            check += 256 << 20
            why = _no_room(256 << 20)
            if why:
                return out.getvalue(), f"reading stopped after {out.tell():,} bytes: {why}."
    return out.getvalue(), reader.damage


def single_payload_name(filename: str) -> str:
    """What `_expand_single` names the payload at depth 0 — the provenance must not change."""
    inner = _strip_compression_suffix(filename)
    return inner if inner != filename else f"{filename}.out"


def stream_single(filename: str, path) -> Optional[tuple[str, str]]:
    """(payload name, codec) when `path` is one compressed payload that the bytes path would have
    emitted as ONE PLAIN MEMBER, else None (and the caller expands it the old way).

    Exactly the conditions under which `_expand_single` -> `_emit` appends the payload unchanged:
    no per-member or total cap is configured (those need the size, which a stream does not have
    up front — the defaults are 0, i.e. none), the payload decompresses, it is not empty, and its
    head is not itself a container (`_looks_like_archive`, plus zstd and a tar header). A tar inside
    a .gz never gets here: `expand_path` routes it to the tar branch first.
    """
    if MAX_MEMBER_BYTES or MAX_TOTAL_BYTES:
        return None
    try:
        with open(path, "rb") as fh:
            codec = single_codec(fh.read(8))
        if not codec:
            return None
        inner = single_payload_name(filename)
        with open_single(path, codec) as fh:
            phead = fh.read(SNIFF_BYTES)
            if not phead or fh.damage:
                return None
            if _looks_like_archive(inner, phead) or phead.startswith(ZSTD_MAGIC):
                return None
            # reading on to look for a late accent decompresses the file twice: small ones only
            if _codec_of(inner, phead, fh if os.path.getsize(path) <= 8 << 20 else None):
                return None
    except Exception:  # noqa: BLE001 — the bytes path reports it, by name
        return None
    return inner, codec


def open_member_stream(path, member: str):
    """A decompressing stream over `member` when it is the single payload of a gz/bz2/xz file, else
    None (the caller falls back to `read_member`). Lets a reader that wants a PREFIX, or wants the
    payload a chunk at a time, avoid decompressing a multi-gigabyte member whole."""
    if member.count("!") != 1 or split_transcode(member)[1]:
        return None
    try:
        with open(path, "rb") as fh:
            head = fh.read(SNIFF_BYTES)
        codec = single_codec(head)
        if not codec or _compressed_tar(head):
            return None
        with open_single(path, codec) as fh:
            if _is_container(fh.read(SNIFF_BYTES)):
                return None             # logs.zip.gz: the stream is the zip, and the member is inside it
        return open_single(path, codec)
    except (OSError, EOFError, lzma.LZMAError, zlib.error):
        return None


def read_member(path, member: str) -> bytes:
    """The bytes of ONE member of a staged container, read from disk.

    `member` is the provenance path Iris already puts on the source — `bundle.zip!var/log/auth.log`, and
    for nesting `outer.zip!inner.tar!var/log/auth.log`. The first segment names the container itself and
    is dropped; what follows is walked one level at a time.

    This is what makes a staged archive's members honest. `Store.source_paths[sid]` for such a member is
    the CONTAINER, so anything that re-read "the source's file" got the archive: phase 2 replaced a
    perfectly parsed syslog member with lines of decoded zip binary and reported the source `enriched`.
    Reading the member back is also the bounded thing to do — MAX_MEMBER_BYTES, not the archive's size.
    """
    member, codec = split_transcode(member)
    parts = member.split("!")
    if len(parts) < 2 and not codec:
        raise ValueError(f"{member!r} does not name a member inside a container")
    with open(path, "rb") as fh:
        blob = fh.read() if len(parts) < 2 else _walk(fh, parts[1:])
    if blob is None:
        raise KeyError(f"{member!r} is not in the container")
    # text that was not UTF-8: the SAME bytes the parsers first saw
    return textcodec.transcode(blob, codec) if codec else blob


def _walk(fh, parts: list[str]) -> Optional[bytes]:
    """The member `parts` lead to. A name may hold a `!` of its own, so when one part finds nothing the
    next is taken as the rest of the same name."""
    for n in range(1, len(parts) + 1):
        fh.seek(0)
        blob = _read_one(fh, "!".join(parts[:n]))
        if blob is not None and n < len(parts):
            blob = _walk(io.BytesIO(blob), parts[n:])
        if blob is not None:
            return blob
    return None


def _read_one(fh, want: str) -> Optional[bytes]:
    """One member out of an open zip, tar, or single-file compressor, by its (sanitised) inner path.

    A .gz/.bz2/.xz/.zst that is NOT a tar has exactly one payload, and that payload is the member —
    `_expand_single` names it after the file minus its suffix. This used to be unreachable: only zip
    and tar were walked, so a `auth.log.gz` staged into the library parsed fine in phase 1 and then
    failed phase 2 with "'auth.log' does not name a member inside a container" — every compressed
    log, every time, on the path uploads now take by default.
    """
    head = fh.read(SNIFF_BYTES)
    fh.seek(0)
    if head.startswith(ZIP_MAGIC):
        with zipfile.ZipFile(fh) as zf:
            for info, name in _zip_files(zf):
                if name == want:
                    return _zip_read(zf, info)[0]
        return None
    if head.startswith(SEVENZ_MAGIC):
        import py7zr        # it was expanded once, so the package is here
        with py7zr.SevenZipFile(fh) as archive:
            for (inner, _size), name in _named((e, e[0]) for e in _sevenz_entries(archive)):
                if name == want:
                    return _sevenz_read(archive, [inner]).get(inner)
        return None
    if head.startswith(RAR_MAGIC):
        import rarfile
        with rarfile.RarFile(fh) as rf:
            for info, name in _rar_files(rf):
                if name == want:
                    return rf.read(info)
        return None
    if head.startswith((GZIP_MAGIC, BZIP2_MAGIC, XZ_MAGIC, ZSTD_MAGIC, LZMA_ALONE_MAGIC)):
        try:
            if head.startswith(ZSTD_MAGIC):
                raise tarfile.ReadError("zstd")       # tarfile cannot open zstd; the payload path handles it
            with tarfile.open(fileobj=fh, mode="r:*") as tf:
                return _read_tar_member(tf, want)
        except tarfile.ReadError:
            fh.seek(0)
            blob = _decompress_single(fh.read())
            # the payload may itself be a container (a zipped log inside a .gz): keep walking
            if not _is_container(blob):
                return blob
            found = _read_one(io.BytesIO(blob), want)
            if found is None and (want.lower().endswith(PACKAGE_EXTENSIONS) or is_document(want, blob)):
                return blob                         # report.xlsx.gz: the document itself is the member
            return found
    try:
        with tarfile.open(fileobj=fh, mode="r:*") as tf:
            return _read_tar_member(tf, want)
    except tarfile.ReadError:
        return None                                 # not a container: nothing by that name in it


def _read_tar_member(tf, want: str) -> Optional[bytes]:
    for m, name in _tar_files(tf, []):
        if name == want:
            return _tar_read(tf, m)[0]
    return None


def _decompress_single(data: bytes) -> bytes:
    return _unpack(data, single_codec(data) or ("zstd" if data.startswith(ZSTD_MAGIC) else "xz"))[0]


# ------------------------------------------------------------------------ internals
def _emit(out: Expanded, budget: _Budget, name: str, blob: bytes, depth: int) -> None:
    """Add a member, recursing when it is itself an archive."""
    if MAX_MEMBER_BYTES and len(blob) > MAX_MEMBER_BYTES:
        out.errors.append(f"{name}: member is larger than the "
                          f"{MAX_MEMBER_BYTES // (1024 * 1024)} MB per-file limit and was skipped.")
        return
    if not budget.take(len(blob)):
        return
    if depth < MAX_DEPTH and _looks_like_archive(name, blob):
        before = len(out.members)
        _expand_into(out, budget, name, blob, depth + 1)
        if len(out.members) != before or budget.tripped:
            return
        # nothing came out of it (empty container) - keep the bytes so the analyst still sees the file
    elif depth >= MAX_DEPTH and _looks_like_archive(name, blob):
        out.errors.append(f"{name}: nested archives deeper than {MAX_DEPTH} levels are not expanded; "
                          "the container was kept as-is.")
    _add_text(out, name, blob)


def _add_text(out: Expanded, name: str, blob: bytes) -> None:
    """Add a member that is not a container. Text that is not UTF-8 (PowerShell's Out-File, Windows-1252)
    is transcoded once, here, so every parser reads UTF-8. See textcodec."""
    codec = _codec_of(name, blob)
    if codec:
        out.codecs[name] = codec
        blob = textcodec.transcode(blob, codec)
    out.members.append((name, blob))


def _codec_of(name: str, data: bytes, fh=None) -> str:
    """The codec to transcode from, or ''. `fh`: read on through this when `data` is only the head."""
    codec = textcodec.sniff_file(fh, data) if fh is not None else textcodec.sniff(data)
    if codec == "cp1252":
        # a mail names the charset of every part itself, and converting it first makes that a lie
        from .eml import looks_like_mail
        if data.startswith(b"%PDF-") or looks_like_mail(name, data[:SNIFF_BYTES]):
            return ""
    return codec


def _expand_into(out: Expanded, budget: _Budget, filename: str, data: bytes, depth: int) -> None:
    lower = filename.lower()

    # Office documents and packages are zips, but they are not evidence CONTAINERS - keep them whole and
    # hand them to their parser. Anything else that merely looks like one (a plain zip named .xlsx, an
    # OOXML package that is not a document) falls through and is expanded like the archive it is.
    if lower.endswith(PACKAGE_EXTENSIONS) or is_document(filename, data):
        out.members.append((filename, data))
        return

    if data.startswith(SEVENZ_MAGIC) or lower.endswith(".7z"):
        _expand_7z(out, budget, filename, data, depth)
        return
    if data.startswith(RAR_MAGIC) or lower.endswith(".rar"):
        _expand_rar(out, budget, filename, data, depth)
        return
    if data.startswith(ZIP_MAGIC) or lower.endswith(".zip"):
        _expand_zip(out, budget, filename, data, depth)
        return

    # tarballs, including the compressed flavours tarfile opens transparently
    if _is_tar(data) or _compressed_tar(data) or (lower.endswith(TAR_EXTENSIONS)
                                                  and not data.startswith(ZSTD_MAGIC)):
        if _expand_tar(out, budget, filename, data, depth):
            return

    # By magic, not by name: `access.log.gz` that a browser already unpacked is a log.
    codec = single_codec(data)
    if codec or (lower.endswith(".lzma") and data.startswith(LZMA_ALONE_MAGIC)):
        _expand_single(out, budget, filename, data, depth, codec or "xz")
        return
    if data.startswith(ZSTD_MAGIC):
        try:
            import zstandard  # noqa: F401
        except Exception:
            out.errors.append(f"{filename}: {ZSTD_MISSING}")
            out.members.append((filename, data))
            return
        _expand_single(out, budget, filename, data, depth, "zstd")
        return

    _add_text(out, filename, data)
    if depth == 0 and filename in out.codecs:
        out.codec = out.codecs.pop(filename)
        out.transcoded = True


def _compressed_tar(data: bytes) -> bool:
    """A .gz/.bz2/.xz stream whose first block is a tar header (named e.g. `logs.gz` by accident)."""
    if not data[:8].startswith((GZIP_MAGIC, BZIP2_MAGIC, XZ_MAGIC)):
        return False
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
            return tf.next() is not None
    except Exception:
        return False


def _expand_single(out: Expanded, budget: _Budget, filename: str, data: bytes, depth: int, codec: str) -> None:
    """One-file compressors (gz/bz2/xz/zst): the payload keeps the outer name minus the suffix."""
    blob, damage = _unpack(data, codec)
    if damage and not blob:
        out.errors.append(f"{filename}: {codec} stream could not be decompressed: {damage}")
        out.members.append((filename, data))
        return
    if damage:
        out.errors.append(f"{filename}: {damage}")
    inner = single_payload_name(filename)
    # inside a container `filename` is the whole path to it; the payload takes the last name of that
    name = inner if depth == 0 else _join(filename, re.split(r"[!/]", inner)[-1])
    _emit(out, budget, name, blob, depth)


def _zip_files(zf: zipfile.ZipFile):
    return _named((i, i.filename) for i in zf.infolist() if not i.is_dir())


def _zip_read(zf: zipfile.ZipFile, info: zipfile.ZipInfo) -> tuple[bytes, str]:
    """(bytes, what was wrong or ''). A member that fails its checksum or breaks off keeps what it has."""
    why = _no_room(info.file_size)
    if why:
        return b"", why
    try:
        return zf.read(info), ""
    except (zipfile.BadZipFile, zlib.error, EOFError, lzma.LZMAError, OSError) as exc:
        got = io.BytesIO()
        try:
            with zf.open(info) as fh:
                fh._expected_crc = None             # the mismatch is what `exc` already says
                while piece := fh.read(512):
                    got.write(piece)
        except Exception:  # noqa: BLE001 - this is where the damage is
            pass
        return got.getvalue(), f"{type(exc).__name__}: {exc}"


def _expand_zip(out: Expanded, budget: _Budget, filename: str, data: Optional[bytes], depth: int,
                fileobj=None) -> None:
    """`data` may be None when `fileobj` is an open file: a 3.35 GB zip must never be read into RAM
    whole just to list what is inside it. The only branch that still needs the bytes is the one that
    keeps an unreadable container as its own member, and it loads them there."""
    try:
        zf = zipfile.ZipFile(fileobj if fileobj is not None else io.BytesIO(data or b""))
    except zipfile.BadZipFile as exc:
        out.errors.append(f"{filename}: not a readable zip archive ({exc}).")
        out.members.append((filename, _bytes_of(data, fileobj)))
        return
    encrypted: list[str] = []
    traversal: list[str] = []
    with zf:
        for info, safe in _zip_files(zf):
            if budget.tripped:
                break
            if safe is None:
                traversal.append(info.filename)
                continue
            if info.flag_bits & 0x1:
                encrypted.append(safe)
                continue
            if MAX_MEMBER_BYTES and info.file_size > MAX_MEMBER_BYTES:
                out.errors.append(f"{_join(filename, safe)}: member is larger than the "
                                  f"{MAX_MEMBER_BYTES // (1024 * 1024)} MB per-file limit and was skipped.")
                continue
            try:
                blob, why = _zip_read(zf, info)
            except RuntimeError as exc:
                if "encrypted" in str(exc).lower():
                    encrypted.append(safe)
                else:
                    out.errors.append(f"{_join(filename, safe)}: could not be extracted ({exc}).")
                continue
            except Exception as exc:
                out.errors.append(f"{_join(filename, safe)}: could not be extracted "
                                  f"({type(exc).__name__}: {exc}).")
                continue
            if why:
                out.errors.append(f"{_join(filename, safe)}: " + (
                    f"damaged ({why}). The {len(blob):,} bytes that could be read were kept." if blob
                    else f"could not be extracted ({why})."))
            if not blob or _is_noise(safe, blob):
                continue
            _emit(out, budget, _join(filename, safe), blob, depth)
    if encrypted:
        out.errors.append(
            f"{filename} is password protected (encrypted zip): {len(encrypted)} file(s) were NOT ingested "
            f"- {', '.join(encrypted[:5])}{' ...' if len(encrypted) > 5 else ''}. "
            "Iris cannot decrypt archives; extract it with the password and upload the contents."
        )
    if traversal:
        out.errors.append(
            f"{filename}: {len(traversal)} member(s) use a path that escapes the archive root and were "
            f"refused - {', '.join(traversal[:3])}. This is a path-traversal (zip-slip) attempt."
        )


def _tar_files(tf: tarfile.TarFile, notes: list[str]):
    """(member, name) for every regular file. tarfile stops at the first block that is not a header, and
    what follows - a second tar appended with `cat`, the files after one damaged header - went unsaid."""
    def files():
        resumed = False
        while True:
            m = tf.next()
            if m is None and not resumed:
                resumed = tf.ignore_zeros = True        # skip to the next header, if any
                at = tf.offset
                tf.fileobj.seek(at)
                block = tf.fileobj.read(tarfile.BLOCKSIZE)
                if block.strip(b"\0"):
                    notes.append(f"the entry at byte {at:,} is damaged and could not be read")
            elif m is None:
                return
            elif m.isfile():                            # links and devices are never materialised
                yield m, m.name
    return _named(files())


def _tar_read(tf: tarfile.TarFile, m: tarfile.TarInfo) -> tuple[bytes, str]:
    """(bytes, what was wrong or ''). A member the archive breaks off in keeps the part that is there."""
    why = _no_room(m.size)
    if why:
        return b"", why
    try:
        fh = tf.extractfile(m)
        return (fh.read() if fh is not None else b""), ""
    except Exception as exc:  # noqa: BLE001 - tar, gzip, bz2 and xz each raise their own
        got = io.BytesIO()
        if not m.issparse():
            try:
                tf.fileobj.seek(m.offset_data)
                while got.tell() < m.size and (piece := tf.fileobj.read(min(512, m.size - got.tell()))):
                    got.write(piece)
            except Exception:  # noqa: BLE001 - the cut
                pass
        return got.getvalue(), str(exc) or type(exc).__name__


def _expand_tar(out: Expanded, budget: _Budget, filename: str, data: Optional[bytes], depth: int,
                fileobj=None) -> bool:
    try:
        tf = tarfile.open(fileobj=(fileobj if fileobj is not None else io.BytesIO(data or b"")), mode="r:*")
    except Exception as exc:
        out.errors.append(f"{filename}: not a readable tar archive ({type(exc).__name__}: {exc}).")
        return False
    traversal: list[str] = []
    notes: list[str] = []
    cut = False
    with tf:
        files = _tar_files(tf, notes)
        while not budget.tripped:
            try:
                member, safe = next(files, (None, None))
            except Exception as exc:
                if not cut:
                    out.errors.append(f"{filename}: tar stream ended early ({type(exc).__name__}: {exc}).")
                break
            if member is None:
                break
            if safe is None:
                traversal.append(member.name)
                continue
            if MAX_MEMBER_BYTES and member.size > MAX_MEMBER_BYTES:
                out.errors.append(f"{_join(filename, safe)}: member is larger than the "
                                  f"{MAX_MEMBER_BYTES // (1024 * 1024)} MB per-file limit and was skipped.")
                continue
            blob, why = _tar_read(tf, member)
            if why:
                cut = True
                out.errors.append(f"{_join(filename, safe)}: " + (
                    f"the archive is cut off inside this file ({why}). The first {len(blob):,} of its "
                    f"{member.size:,} bytes were kept." if blob else f"could not be extracted ({why})."))
            if not blob or _is_noise(safe, blob):
                continue
            _emit(out, budget, _join(filename, safe), blob, depth)
    out.errors.extend(f"{filename}: {n}. Files after it were looked for and added." for n in notes)
    if traversal:
        out.errors.append(
            f"{filename}: {len(traversal)} member(s) use a path that escapes the archive root and were "
            f"refused - {', '.join(traversal[:3])}. This is a path-traversal (tar-slip) attempt."
        )
    return True


def _expand_7z(out: Expanded, budget: _Budget, filename: str, data: bytes, depth: int) -> None:
    try:
        import py7zr
    except Exception:
        out.errors.append(f"{filename}: {SEVENZ_MISSING}")
        out.members.append((filename, data))
        return
    try:
        archive = py7zr.SevenZipFile(io.BytesIO(data))
    except Exception as exc:
        text = f"{type(exc).__name__}: {exc}"
        if "password" in text.lower() or "encrypt" in text.lower():
            out.errors.append(f"{filename} is password protected (encrypted 7-Zip archive) and was NOT "
                              "ingested. Extract it with the password and upload the contents.")
        else:
            out.errors.append(f"{filename}: not a readable 7-Zip archive ({text}).")
        out.members.append((filename, data))
        return
    traversal: list[str] = []
    with archive:
        try:
            if archive.needs_password():
                out.errors.append(f"{filename} is password protected (encrypted 7-Zip archive) and was NOT "
                                  "ingested. Extract it with the password and upload the contents.")
                out.members.append((filename, data))
                return
            entries = _sevenz_entries(archive)
        except Exception as exc:
            out.errors.append(f"{filename}: 7-Zip archive could not be read "
                              f"({type(exc).__name__}: {exc}).")
            out.members.append((filename, data))
            return

        # Plan first, decompress second: the member list carries the uncompressed sizes, so an over-sized
        # member or a bomb is refused BEFORE its bytes are ever expanded into RAM.
        planned: list[tuple[str, str]] = []  # (archive name, safe name)
        running = budget.total
        overflow = 0
        sizes = dict(entries)
        for (inner, size), safe in _named((e, e[0]) for e in entries):
            if safe is None:
                traversal.append(str(inner))
                continue
            if MAX_MEMBER_BYTES and size > MAX_MEMBER_BYTES:
                out.errors.append(f"{_join(filename, safe)}: member is larger than the "
                                  f"{MAX_MEMBER_BYTES // (1024 * 1024)} MB per-file limit and was skipped.")
                continue
            if MAX_TOTAL_BYTES and running + size > MAX_TOTAL_BYTES:
                overflow = max(overflow, size)
                continue
            planned.append((inner, safe))
            running += size

        contents: dict[str, bytes] = {}
        if planned:
            try:
                contents = _sevenz_read(archive, [inner for inner, _ in planned])
            except Exception as exc:
                out.errors.append(f"{filename}: 7-Zip archive could not be read "
                                  f"({type(exc).__name__}: {exc}).")
                out.members.append((filename, data))
                return
        for inner, safe in planned:
            if budget.tripped:
                break
            blob = contents.get(inner) or b""
            if not blob and sizes.get(inner):
                out.errors.append(f"{_join(filename, safe)}: could not be extracted (nothing came out of it).")
            if not blob or _is_noise(safe, blob):
                continue
            _emit(out, budget, _join(filename, safe), blob, depth)
        if overflow and not budget.tripped:
            budget.take(overflow)  # trips the cap so the analyst is told the archive was cut short
    if traversal:
        out.errors.append(f"{filename}: {len(traversal)} member(s) escape the archive root and were refused "
                          f"- {', '.join(traversal[:3])}.")


def _sevenz_entries(archive) -> list[tuple[str, int]]:
    """[(member name, uncompressed size)] for the files in a 7z archive (directories excluded)."""
    out: list[tuple[str, int]] = []
    for info in archive.list() or []:
        if getattr(info, "is_directory", False):
            continue
        name = str(getattr(info, "filename", "") or "")
        if not name:
            continue
        out.append((name, int(getattr(info, "uncompressed", 0) or 0)))
    return out


def _sevenz_read(archive, names: list[str]) -> dict[str, bytes]:
    """Decompress the named members to bytes across BOTH py7zr generations.

    py7zr 1.0 deleted `read()`/`readall()` in favour of `extract(factory=...)` with a `WriterFactory`
    (py7zr.io.BytesIOFactory). Supporting only the old call silently returned zero members on a modern
    install, so both are handled and the archive is rewound between attempts.
    """
    if hasattr(archive, "readall") or hasattr(archive, "read"):
        try:
            reader = getattr(archive, "read", None)
            contents = reader(targets=names) if reader is not None else archive.readall()
            out: dict[str, bytes] = {}
            for name, buf in (contents or {}).items():
                try:
                    buf.seek(0)
                except Exception:
                    pass
                out[str(name)] = buf.read() or b""
            if out:
                return out
        except Exception:
            pass
        try:
            archive.reset()
        except Exception:
            pass
    from py7zr.io import BytesIOFactory  # py7zr >= 1.0

    factory = BytesIOFactory(MAX_MEMBER_BYTES or (1 << 62))
    archive.extract(targets=list(names), factory=factory)
    out = {}
    for name in names:
        try:
            buf = factory.get(name)
        except Exception:
            continue
        try:
            buf.seek(0)
            out[name] = buf.read() or b""
        except Exception:
            continue
    return out


def _rar_files(rf):
    return _named((i, i.filename) for i in rf.infolist() if not getattr(i, "isdir", lambda: False)())


def _expand_rar(out: Expanded, budget: _Budget, filename: str, data: bytes, depth: int) -> None:
    try:
        import rarfile
    except Exception:
        out.errors.append(f"{filename}: {RAR_MISSING}")
        out.members.append((filename, data))
        return
    try:
        rf = rarfile.RarFile(io.BytesIO(data))
    except Exception as exc:
        out.errors.append(f"{filename}: not a readable RAR archive ({type(exc).__name__}: {exc}).")
        out.members.append((filename, data))
        return
    with rf:
        try:
            if rf.needs_password():
                out.errors.append(f"{filename} is password protected (encrypted RAR archive) and was NOT "
                                  "ingested. Extract it with the password and upload the contents.")
                out.members.append((filename, data))
                return
            infos = list(_rar_files(rf))
        except Exception as exc:
            out.errors.append(f"{filename}: RAR archive could not be read ({type(exc).__name__}: {exc}).")
            out.members.append((filename, data))
            return
        traversal: list[str] = []
        for info, safe in infos:
            if budget.tripped:
                break
            if safe is None:
                traversal.append(info.filename)
                continue
            if getattr(info, "needs_password", False):
                out.errors.append(f"{_join(filename, safe)} is password protected and was NOT ingested.")
                continue
            try:
                blob = rf.read(info)
            except Exception as exc:
                text = f"{type(exc).__name__}: {exc}"
                if "password" in text.lower():
                    out.errors.append(f"{filename} is password protected (encrypted RAR archive) and was "
                                      "NOT ingested.")
                else:
                    out.errors.append(f"{_join(filename, safe)}: could not be extracted ({text}).")
                continue
            if not blob or _is_noise(safe, blob):
                continue
            _emit(out, budget, _join(filename, safe), blob, depth)
    if traversal:
        out.errors.append(f"{filename}: {len(traversal)} member(s) escape the archive root and were refused "
                          f"- {', '.join(traversal[:3])}.")
