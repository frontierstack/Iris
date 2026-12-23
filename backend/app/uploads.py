"""An upload goes from the socket into ONE file under the data folder.

The framework's form parser writes the whole body to the system temp folder first, and a handler then
copies it from there: two full writes of a multi-gigabyte log, the first of them inside the container's
own disk. It also leaves nothing to say when the body stops half way, so the job sat at "uploading"
until a timeout. Here the body is split as it arrives, off the event loop, straight into `incoming/`,
which nothing else reads: a file is only seen by the library once it is whole.
"""
from __future__ import annotations

import errno
import os
import re
import shutil
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from fastapi import HTTPException
from python_multipart.multipart import MultipartParser, parse_options_header
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from . import config
from .jobs import REGISTRY

BATCH = 4 << 20             # body bytes handed to the writing thread at a time
NAME_MAX = 150              # characters of the original name kept on disk (a file name may be 255 bytes)

# What FastAPI would have written into the API schema for `files: list[UploadFile]`.
OPENAPI = {"requestBody": {"required": True, "content": {"multipart/form-data": {"schema": {
    "type": "object", "required": ["files"],
    "properties": {"files": {"type": "array", "items": {"type": "string", "format": "binary"}}}}}}}}


@dataclass
class Incoming:
    name: str               # as the browser sent it
    path: Path
    size: int = 0

    def move_to(self, folder: Path) -> Path:
        """Into `folder` under a name of its own. A rename, so it costs nothing whatever the size."""
        folder.mkdir(parents=True, exist_ok=True)
        dest = folder / f"{uuid.uuid4().hex[:8]}_{disk_name(self.name)}"
        _move(self.path, dest)
        return dest


def _move(src: Path, dest: Path) -> None:
    for wait in (0.05, 0.2, 0.5, 0):
        try:
            os.replace(src, dest)
            return
        except PermissionError:         # Windows: a virus scanner still has the file open
            if not wait:
                raise
            time.sleep(wait)
        except OSError as exc:
            if exc.errno != errno.EXDEV:
                raise
            shutil.move(src, dest)      # the library is mounted from another disk: a copy
            return


def set_aside(path: Path) -> Path:
    """Take a file out of the library in one step, before anything about it is forgotten. Raises, with
    the file still in place, when another program has it open."""
    incoming_dir().mkdir(parents=True, exist_ok=True)
    gone = incoming_dir() / uuid.uuid4().hex
    _move(path, gone)
    return gone


def disk_name(original: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", Path(original).name) or "upload.log"
    if len(safe) <= NAME_MAX:
        return safe
    return safe[:NAME_MAX - 40] + "_" + safe[-39:]          # the end carries `.log.gz`


def incoming_dir() -> Path:
    return config.DATA_DIR / "incoming"


def sweep() -> int:
    """At startup: remove what a stopped process left half received (a live transfer writes all the time)."""
    gone = 0
    try:
        for p in incoming_dir().iterdir():
            if time.time() - p.stat().st_mtime > 60:
                p.unlink()
                gone += 1
    except OSError:
        pass
    return gone


def discard(files: list[Incoming]) -> None:
    for f in files:
        try:
            f.path.unlink(missing_ok=True)
        except OSError as exc:
            print(f"[iris] upload leftover not removed: {config.safe_os_error(exc)}", flush=True)


def _free_bytes() -> int:
    try:
        return shutil.disk_usage(config.DATA_DIR).free
    except OSError:
        return 1 << 62


class _Body:
    """The multipart body, cut into files as it arrives. Runs in a worker thread, one batch at a time."""

    def __init__(self, boundary: bytes) -> None:
        self.files: list[Incoming] = []
        self.complete = False
        self._out = None
        self._head: dict[str, str] = {}
        self._field = self._value = b""
        self._parser = MultipartParser(boundary, {
            "on_header_field": self._on_field, "on_header_value": self._on_value, "on_header_end": self._on_header,
            "on_headers_finished": self._open, "on_part_data": self._data, "on_part_end": self._close,
            "on_end": self._end})

    def feed(self, chunks: list[bytes]) -> None:
        for chunk in chunks:
            self._parser.write(chunk)

    def abandon(self) -> None:
        if self._out is not None:
            try:
                self._out.close()
            except OSError:         # a full disk refuses the last flush too
                pass
        discard(self.files)

    # ---- called by the parser
    def _on_field(self, data: bytes, start: int, end: int) -> None:
        self._field += data[start:end]

    def _on_value(self, data: bytes, start: int, end: int) -> None:
        self._value += data[start:end]

    def _on_header(self) -> None:
        self._head[self._field.decode("latin-1").lower()] = self._value.decode("latin-1")
        self._field = self._value = b""

    def _open(self) -> None:
        _, options = parse_options_header(self._head.get("content-disposition"))
        self._head = {}
        name = options.get(b"filename", b"")
        if options.get(b"name") != b"files" or not name:
            return
        try:
            shown = name.decode("utf-8")
        except UnicodeDecodeError:
            shown = name.decode("latin-1")
        got = Incoming(shown, incoming_dir() / uuid.uuid4().hex)
        self._out = open(got.path, "wb", buffering=1 << 20)
        self.files.append(got)

    def _data(self, data: bytes, start: int, end: int) -> None:
        if self._out is not None:
            self._out.write(memoryview(data)[start:end])

    def _close(self) -> None:
        if self._out is not None:
            self._out.close()
            self._out = None
            self.files[-1].size = self.files[-1].path.stat().st_size

    def _end(self) -> None:
        self.complete = True


async def receive(request, job_ids: Optional[list[str]] = None) -> list[Incoming]:
    """Every file of the request, whole and on disk, or an HTTPException the jobs carry too."""
    kind, options = parse_options_header(request.headers.get("content-type"))
    boundary = options.get(b"boundary")
    if kind != b"multipart/form-data" or not boundary:
        raise HTTPException(422, "send the files as multipart/form-data, field name 'files'")
    declared = int(request.headers.get("content-length") or 0)
    body = _Body(boundary)
    got = 0
    try:
        free = _free_bytes()
        if declared > free:
            raise HTTPException(507, f"not enough disk space: the upload is {_mb(declared)} and "
                                     f"{_mb(free)} is free in the data folder")
        await run_in_threadpool(incoming_dir().mkdir, parents=True, exist_ok=True)
        batch: list[bytes] = []
        held = 0
        async for chunk in request.stream():
            batch.append(chunk)
            held += len(chunk)
            got += len(chunk)
            if held >= BATCH:
                await run_in_threadpool(body.feed, batch)
                batch, held = [], 0
        await run_in_threadpool(body.feed, batch)
        if not body.complete:
            raise HTTPException(400, f"{_names(body)} did not arrive whole: the request ended early")
        if not body.files:
            raise HTTPException(422, "no files in the request (field name 'files')")
        return body.files
    except BaseException as exc:
        await run_in_threadpool(body.abandon)
        problem = _explain(exc, body, got, declared)
        if problem is None:
            raise
        for jid in job_ids or []:
            REGISTRY.fail(jid, str(problem.detail))
        await _read_out(request)
        raise problem from exc


async def _read_out(request) -> None:
    """Take the rest of a refused body: a browser still sending never sees the answer."""
    try:
        async for _ in request.stream():
            pass
    except (ClientDisconnect, RuntimeError):        # nobody there, or all of it was read already
        pass


def _explain(exc: BaseException, body: _Body, got: int, declared: int) -> Optional[HTTPException]:
    if isinstance(exc, HTTPException):
        return exc
    if isinstance(exc, ClientDisconnect):
        of = f" of {_mb(declared)}" if declared else ""
        return HTTPException(400, f"the transfer stopped after {_mb(got)}{of}: the tab was closed or the "
                                  "connection dropped. Nothing was kept, upload the file again")
    if isinstance(exc, OSError):
        if exc.errno == errno.ENOSPC:
            return HTTPException(507, f"the disk is full: {_names(body)} could not be stored")
        return HTTPException(500, f"could not store {_names(body)} ({config.safe_os_error(exc)})")
    if isinstance(exc, ValueError):         # the parser's own errors
        return HTTPException(400, f"the upload could not be read: {exc}")
    return None


def _names(body: _Body) -> str:
    return body.files[-1].name if body.files else "the upload"


def _mb(n: int) -> str:
    return f"{n / (1 << 30):.1f} GB" if n >= 1 << 30 else f"{n / (1 << 20):.1f} MB"
