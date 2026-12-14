from __future__ import annotations

import asyncio
import math
import re
from collections.abc import Awaitable, Callable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from threading import Condition
from types import TracebackType
from typing import Literal, Self, TypeVar
from urllib.parse import unquote, urlsplit

from . import _native
from ._errors import (
    _ERROR_TYPES,
    SmbCleanupError,
    SmbCloseError,
    SmbError,
    SmbPermissionError,
    SmbTimeoutError,
)

Mode = Literal["r", "r+", "x"]
Buffer = bytes | bytearray | memoryview
_T = TypeVar("_T")
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_EXECUTOR = ThreadPoolExecutor(thread_name_prefix="smb-rs")
_CLOSE_EXECUTOR = ThreadPoolExecutor(thread_name_prefix="smb-rs-close")


@dataclass(frozen=True, slots=True)
class Stat:
    kind: Literal["file", "directory"]
    size: int
    created: datetime | None
    accessed: datetime | None
    modified: datetime | None


def _datetime(micros: int | None) -> datetime | None:
    return None if micros is None else _EPOCH + timedelta(microseconds=micros)


def _parse_target(url: str) -> tuple[str, str]:
    error = "target must be smb://server[:port]/share without credentials, query or fragment"
    if (
        not url.lower().startswith("smb://")
        or any(ord(char) < 32 or ord(char) == 127 for char in url)
        or any(char in url for char in "?#\\")
    ):
        raise ValueError(error)
    try:
        parts = urlsplit(url)
        host = parts.hostname
        port = parts.port
    except ValueError:
        raise ValueError(error) from None
    if (
        not host
        or any(char.isspace() for char in parts.netloc)
        or "@" in parts.netloc
        or "%" in parts.netloc
        or parts.netloc.endswith(":")
        or port == 0
        or (":" in host and not parts.netloc.startswith("["))
        or (
            parts.netloc.startswith("[")
            and not re.fullmatch(r"\[[^\]]+\](?::[0-9]+)?", parts.netloc)
        )
    ):
        raise ValueError(error)
    encoded_share = parts.path.removeprefix("/")
    if not encoded_share or re.search(r"%(?![0-9A-Fa-f]{2})", encoded_share):
        raise ValueError(error)
    try:
        share = unquote(encoded_share, errors="strict")
    except UnicodeDecodeError:
        raise ValueError(error) from None
    _path(share)
    if "/" in share or not share.strip():
        raise ValueError(error)
    endpoint = f"[{host}]" if ":" in host else host.encode("idna").decode("ascii")
    return endpoint if port is None else f"{endpoint}:{port}", share


def _path(path: str, *, root: bool = False) -> str:
    if not isinstance(path, str):
        raise TypeError("SMB paths must be strings")
    if path == "" and root:
        return path
    if any(part in ("", ".", "..") for part in path.split("/")) or any(
        char in path for char in "\\:\0"
    ):
        raise ValueError("expected a share-relative path separated by '/'")
    return path


def _timeout(seconds: float) -> float:
    value = float(seconds)
    if not math.isfinite(value) or value <= 0:
        raise ValueError("timeout must be positive and finite")
    return value


def _payload(data: Buffer) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    raise TypeError("data must be bytes, bytearray or memoryview")


def _native_call(
    operation: str, path: str | None, call: Callable[..., _T], *args: object
) -> _T:
    try:
        return call(*args)
    except _native.NativeCleanupError as error:
        raise SmbCleanupError(
            operation, path, _smb_error(error.args[0], "close", path)
        ) from None
    except _native.NativeError as error:
        raise _smb_error(error, operation, path) from None


def _smb_error(
    error: _native.NativeError, operation: str, path: str | None
) -> SmbError:
    kind, message, ntstatus, unknown, written = error.args
    cls = _ERROR_TYPES.get(kind, SmbError)
    return cls(
        message,
        operation=operation,
        path=path,
        ntstatus=ntstatus,
        outcome_unknown=unknown,
        completed_bytes=written,
    )


def _close_on_exit(close: Callable[[], None], original: BaseException | None) -> None:
    try:
        close()
    except SmbError as error:
        _report_cleanup_error(error, original)


async def _async_close_on_exit(
    close: Callable[[], Awaitable[None]], original: BaseException | None
) -> None:
    try:
        await close()
    except SmbError as error:
        _report_cleanup_error(error, original)


def _report_cleanup_error(error: SmbError, original: BaseException | None) -> None:
    if original is None:
        raise error
    original.add_note(f"SMB cleanup also failed: {error}")
    original.__dict__["smb_close_error"] = error


def _closed(operation: str, path: str | None) -> SmbError:
    return SmbError(
        "SMB handle is closing or closed",
        operation=operation,
        path=path,
        completed_bytes=0 if operation == "write_at" else None,
    )


class _CloseState:
    def __init__(self, condition: Condition) -> None:
        self.condition = condition
        self.started = self.running = self.done = False

    def stop_admission(self, stop_native: Callable[[], None]) -> None:
        with self.condition:
            if not self.started:
                stop_native()
                self.started = True

    @contextmanager
    def claim(self) -> Iterator[bool]:
        owner = completed = False
        try:
            with self.condition:
                self.condition.wait_for(lambda: not self.running)
                if not self.done:
                    owner = True
                    self.running = True
            yield owner
            completed = True
        finally:
            if owner:
                with self.condition:
                    # Keep admission closed, but let a waiter take over if this
                    # caller was interrupted before finishing teardown.
                    self.done = completed
                    self.running = False
                    self.condition.notify_all()


class Client:
    """Thread-safe connection to one SMB share."""

    def __init__(self, native: _native.NativeClient, operation_timeout: float) -> None:
        self._native = native
        self._timeout = operation_timeout
        self._condition = Condition()
        self._close = _CloseState(self._condition)
        self._files: set[File] = set()
        self._failures: list[SmbError] = []

    @classmethod
    def connect(
        cls,
        url: str,
        *,
        username: str,
        password: str,
        domain: str | None = None,
        connect_timeout: float = 10,
        operation_timeout: float = 30,
    ) -> Self:
        return cls._connect(
            url,
            username,
            password,
            domain,
            _native.NativeDeadline(_timeout(connect_timeout)),
            operation_timeout,
        )

    @classmethod
    def _connect(
        cls,
        url: str,
        username: str,
        password: str,
        domain: str | None,
        deadline: _native.NativeDeadline,
        operation_timeout: float,
    ) -> Self:
        server, share = _parse_target(url)
        operation_timeout = _timeout(operation_timeout)
        if not isinstance(username, str) or not isinstance(password, str):
            raise TypeError("username and password must be strings")
        if not username.strip() or any(char in username for char in "\\/@\0"):
            raise ValueError(
                "username must be a named account without a domain qualifier"
            )
        if domain is not None:
            if not isinstance(domain, str):
                raise TypeError("domain must be a string or None")
            if not domain.strip() or any(char in domain for char in "\\/@\0"):
                raise ValueError("invalid NTLM domain")
            username = f"{domain}\\{username}"
        native = _native_call(
            "connect",
            None,
            _native.NativeClient.connect,
            server,
            share,
            username,
            password,
            deadline,
        )
        return cls(native, operation_timeout)

    def _check_open(
        self, operation: str, path: str | None, file: File | None = None
    ) -> None:
        with self._condition:
            if self._close.started or (file is not None and file._close.started):
                raise _closed(operation, path)

    def _call(
        self,
        operation: str,
        path: str,
        call: Callable[..., _T],
        *args: object,
        file: File | None = None,
    ) -> _T:
        self._check_open(operation, path, file)
        admitted = _native.NativeOperation()
        try:
            return _native_call(operation, path, call, *args, admitted)
        except SmbError as error:
            if error.outcome_unknown:
                with self._condition:
                    failure = error._copy()
                    self._failures.append(failure)
                    if file is not None:
                        file._failures.append(failure)
            raise
        finally:
            admitted.release()

    def listdir(self, path: str = "") -> list[str]:
        return self._listdir(path, _native.NativeDeadline(self._timeout))

    def _listdir(self, path: str, deadline: _native.NativeDeadline) -> list[str]:
        path = _path(path, root=True)
        return self._call("listdir", path, self._native.listdir, path, deadline)

    def stat(self, path: str) -> Stat:
        return self._stat(path, _native.NativeDeadline(self._timeout))

    def _stat(self, path: str, deadline: _native.NativeDeadline) -> Stat:
        path = _path(path, root=True)
        kind, size, created, accessed, modified = self._call(
            "stat", path, self._native.stat, path, deadline
        )
        return Stat(
            kind, size, _datetime(created), _datetime(accessed), _datetime(modified)
        )

    def open_file(self, path: str, mode: Mode = "r") -> File:
        return self._open_file(path, mode, _native.NativeDeadline(self._timeout))

    def _open_file(
        self, path: str, mode: Mode, deadline: _native.NativeDeadline
    ) -> File:
        path = _path(path)

        def open_owned(admitted: _native.NativeOperation) -> File:
            native = self._native.open_file(path, mode, deadline, admitted)
            file = File(self, native, path, mode)
            with self._condition:
                self._files.add(file)
            return file

        return self._call("open_file", path, open_owned)

    def rename(self, src: str, dst: str, *, replace: bool = False) -> None:
        self._rename(src, dst, replace, _native.NativeDeadline(self._timeout))

    def _rename(
        self, src: str, dst: str, replace: bool, deadline: _native.NativeDeadline
    ) -> None:
        src, dst = _path(src), _path(dst)
        self._call("rename", src, self._native.rename, src, dst, replace, deadline)

    def unlink(self, path: str) -> None:
        self._unlink(path, _native.NativeDeadline(self._timeout))

    def _unlink(self, path: str, deadline: _native.NativeDeadline) -> None:
        path = _path(path)
        self._call("unlink", path, self._native.unlink, path, deadline)

    def close(self) -> None:
        self._close.stop_admission(self._native.stop_admission)
        with self._close.claim() as owner:
            if owner:
                self._native.drain()
                with self._condition:
                    files = tuple(self._files)
                for file in files:
                    try:
                        file.close()
                    except SmbError:
                        # File.close records the error before releasing its handle.
                        pass
                try:
                    _native_call("close", None, self._native.close)
                except SmbError as error:
                    self._failures.append(error._copy())
        self._report_close()

    def _report_close(self) -> None:
        if self._failures:
            raise SmbCloseError(tuple(error._copy() for error in self._failures))

    def __enter__(self) -> Self:
        self._check_open("enter", None)
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        _close_on_exit(self.close, exc)


class File:
    """An open SMB file with positioned reads and writes."""

    def __init__(
        self, client: Client, native: _native.NativeFile, path: str, mode: Mode
    ) -> None:
        self._client = client
        self._native = native
        self._path = path
        self._mode = mode
        self._close = _CloseState(client._condition)
        self._failures: list[SmbError] = []

    def read_at(self, offset: int, size: int) -> bytes:
        return self._read_at(
            offset, size, _native.NativeDeadline(self._client._timeout)
        )

    def _read_at(
        self, offset: int, size: int, deadline: _native.NativeDeadline
    ) -> bytes:
        return self._client._call(
            "read_at",
            self._path,
            self._native.read_at,
            offset,
            size,
            deadline,
            file=self,
        )

    def _writeable_call(
        self,
        operation: str,
        call: Callable[..., _T],
        *args: object,
        deadline: _native.NativeDeadline,
    ) -> _T:
        def writeable(admitted: _native.NativeOperation) -> _T:
            if self._mode == "r":
                raise SmbPermissionError(
                    "file was opened in read-only mode",
                    operation=operation,
                    path=self._path,
                    completed_bytes=0 if operation == "write_at" else None,
                )
            return call(*args, deadline, admitted)

        return self._client._call(operation, self._path, writeable, file=self)

    def write_at(self, offset: int, data: Buffer) -> int:
        deadline = _native.NativeDeadline(self._client._timeout)
        return self._write_at(offset, _payload(data), deadline)

    def _write_at(
        self, offset: int, data: bytes, deadline: _native.NativeDeadline
    ) -> int:
        return self._writeable_call(
            "write_at", self._native.write_at, offset, data, deadline=deadline
        )

    def flush(self) -> None:
        self._flush(_native.NativeDeadline(self._client._timeout))

    def _flush(self, deadline: _native.NativeDeadline) -> None:
        self._writeable_call("flush", self._native.flush, deadline=deadline)

    def close(self) -> None:
        client = self._client
        self._close.stop_admission(self._native.stop_admission)
        with self._close.claim() as owner:
            if owner:
                self._native.drain()
                try:
                    _native_call(
                        "close", self._path, self._native.close, client._timeout
                    )
                except SmbError as error:
                    with client._condition:
                        failure = error._copy()
                        self._failures.append(failure)
                        client._failures.append(failure)
                with client._condition:
                    client._files.discard(self)
        self._report_close()

    def _report_close(self) -> None:
        if self._failures:
            raise SmbCloseError(
                tuple(error._copy() for error in self._failures), self._path
            )

    def __enter__(self) -> Self:
        self._client._check_open("enter", self._path, self)
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        _close_on_exit(self.close, exc)


def _cleanup_open(handle: Client | File) -> None:
    try:
        handle.close()
    except SmbError:
        # Client.close retains file cleanup failures for a later explicit close.
        pass


class _Deadline:
    def __init__(self, seconds: float, operation: str, path: str | None = None) -> None:
        self.native = _native.NativeDeadline(seconds)
        self.operation = operation
        self.path = path

    def error(self) -> SmbTimeoutError:
        return SmbTimeoutError(
            "SMB deadline expired before starting the operation",
            operation=self.operation,
            path=self.path,
            completed_bytes=0 if self.operation == "write_at" else None,
        )

    async def run(
        self,
        call: Callable[[_native.NativeDeadline], _T],
        *,
        abandoned: Callable[[_T], None] | None = None,
    ) -> _T:
        def start() -> _T:
            if self.native.remaining() == 0:
                raise self.error()
            return call(self.native)

        return await _submit(start, abandoned=abandoned, deadline=self)


async def _submit(
    call: Callable[[], _T],
    *,
    abandoned: Callable[[_T], None] | None = None,
    closing: bool = False,
    deadline: _Deadline | None = None,
) -> _T:
    executor = _CLOSE_EXECUTOR if closing else _EXECUTOR
    work = executor.submit(call)
    result = asyncio.wrap_future(work)
    try:
        if deadline is not None and not result.done():
            await asyncio.wait((result,), timeout=deadline.native.remaining())
            if not result.done() and work.cancel():
                raise deadline.error()
            # A running worker still uses the original Rust deadline. Wait
            # for its terminal result so acknowledged progress is retained.
        return await asyncio.shield(result)
    except asyncio.CancelledError:
        if not closing and not work.cancel() and abandoned is not None:

            def cleanup(future: Future[_T]) -> None:
                if not future.cancelled() and future.exception() is None:
                    _CLOSE_EXECUTOR.submit(abandoned, future.result())

            work.add_done_callback(cleanup)

        def consume(future: asyncio.Future[_T]) -> None:
            if not future.cancelled():
                future.exception()

        result.add_done_callback(consume)
        raise


class AsyncClient:
    """An SMB client for tasks on one asyncio event loop."""

    def __init__(self, client: Client, loop: asyncio.AbstractEventLoop) -> None:
        self._client = client
        self._loop = loop

    @classmethod
    async def connect(
        cls,
        url: str,
        *,
        username: str,
        password: str,
        domain: str | None = None,
        connect_timeout: float = 10,
        operation_timeout: float = 30,
    ) -> Self:
        loop = asyncio.get_running_loop()
        deadline = _Deadline(_timeout(connect_timeout), "connect")
        client = await deadline.run(
            lambda limit: Client._connect(
                url, username, password, domain, limit, operation_timeout
            ),
            abandoned=_cleanup_open,
        )
        return cls(client, loop)

    def _check_loop(self) -> None:
        if self._loop is not asyncio.get_running_loop():
            raise RuntimeError(
                "AsyncClient must be used on the event loop that created it"
            )

    def _check_open(self, operation: str, path: str, file: File | None = None) -> None:
        self._check_loop()
        self._client._check_open(operation, path, file)

    async def listdir(self, path: str = "") -> list[str]:
        self._check_open("listdir", path)
        deadline = _Deadline(self._client._timeout, "listdir", path)
        return await deadline.run(lambda limit: self._client._listdir(path, limit))

    async def stat(self, path: str) -> Stat:
        self._check_open("stat", path)
        deadline = _Deadline(self._client._timeout, "stat", path)
        return await deadline.run(lambda limit: self._client._stat(path, limit))

    async def open_file(self, path: str, mode: Mode = "r") -> AsyncFile:
        self._check_open("open_file", path)
        deadline = _Deadline(self._client._timeout, "open_file", path)
        file = await deadline.run(
            lambda limit: self._client._open_file(path, mode, limit),
            abandoned=_cleanup_open,
        )
        return AsyncFile(self, file)

    async def rename(self, src: str, dst: str, *, replace: bool = False) -> None:
        self._check_open("rename", src)
        deadline = _Deadline(self._client._timeout, "rename", src)
        await deadline.run(lambda limit: self._client._rename(src, dst, replace, limit))

    async def unlink(self, path: str) -> None:
        self._check_open("unlink", path)
        deadline = _Deadline(self._client._timeout, "unlink", path)
        await deadline.run(lambda limit: self._client._unlink(path, limit))

    async def close(self) -> None:
        self._check_loop()
        self._client._close.stop_admission(self._client._native.stop_admission)
        await _submit(self._client.close, closing=True)

    async def __aenter__(self) -> Self:
        self._check_loop()
        self._client.__enter__()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await _async_close_on_exit(self.close, exc)


class AsyncFile:
    """The asyncio counterpart to File."""

    def __init__(self, client: AsyncClient, file: File) -> None:
        self._client = client
        self._file = file

    async def read_at(self, offset: int, size: int) -> bytes:
        self._client._check_open("read_at", self._file._path, self._file)
        deadline = _Deadline(self._file._client._timeout, "read_at", self._file._path)
        return await deadline.run(
            lambda limit: self._file._read_at(offset, size, limit)
        )

    async def write_at(self, offset: int, data: Buffer) -> int:
        self._client._check_open("write_at", self._file._path, self._file)
        deadline = _Deadline(self._file._client._timeout, "write_at", self._file._path)
        snapshot = _payload(data)
        return await deadline.run(
            lambda limit: self._file._write_at(offset, snapshot, limit)
        )

    async def flush(self) -> None:
        self._client._check_open("flush", self._file._path, self._file)
        deadline = _Deadline(self._file._client._timeout, "flush", self._file._path)
        await deadline.run(self._file._flush)

    async def close(self) -> None:
        self._client._check_loop()
        self._file._close.stop_admission(self._file._native.stop_admission)
        await _submit(self._file.close, closing=True)

    async def __aenter__(self) -> Self:
        self._client._check_loop()
        self._file.__enter__()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await _async_close_on_exit(self.close, exc)
