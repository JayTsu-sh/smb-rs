from __future__ import annotations


class SmbError(OSError):
    """An SMB operation failed."""

    def __init__(
        self,
        message: str,
        *,
        operation: str,
        path: str | None = None,
        ntstatus: int | None = None,
        outcome_unknown: bool = False,
        completed_bytes: int | None = None,
    ) -> None:
        super().__init__(message)
        self.operation = operation
        self.path = path
        self.ntstatus = ntstatus
        self.outcome_unknown = outcome_unknown
        self.completed_bytes = completed_bytes

    def _copy(self) -> SmbError:
        return type(self)(
            self.args[0],
            operation=self.operation,
            path=self.path,
            ntstatus=self.ntstatus,
            outcome_unknown=self.outcome_unknown,
            completed_bytes=self.completed_bytes,
        )


class SmbFileNotFoundError(SmbError, FileNotFoundError):
    pass


class SmbFileExistsError(SmbError, FileExistsError):
    pass


class SmbPermissionError(SmbError, PermissionError):
    pass


class SmbIsADirectoryError(SmbError, IsADirectoryError):
    pass


class SmbTimeoutError(SmbError, TimeoutError):
    pass


class SmbCleanupError(SmbError):
    """The server confirmed the operation, but its handle could not be closed."""

    operation_completed = True

    def __init__(
        self, operation: str, path: str | None, cleanup_error: SmbError
    ) -> None:
        super().__init__(
            f"SMB {operation} succeeded but cleanup failed: {cleanup_error}",
            operation=operation,
            path=path,
        )
        self.cleanup_error = cleanup_error


class SmbCloseError(SmbError):
    """One or more operations could not be confirmed during close."""

    def __init__(self, errors: tuple[SmbError, ...], path: str | None = None) -> None:
        super().__init__(
            f"SMB close reported {len(errors)} failure(s): {errors[0]}",
            operation="close",
            path=path,
            outcome_unknown=any(error.outcome_unknown for error in errors),
        )
        self.errors = errors


_ERROR_TYPES = {
    "missing": SmbFileNotFoundError,
    "exists": SmbFileExistsError,
    "permission": SmbPermissionError,
    "is_directory": SmbIsADirectoryError,
    "timeout": SmbTimeoutError,
}
