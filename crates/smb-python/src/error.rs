use std::io::{self, ErrorKind};

use pyo3::{
    create_exception,
    exceptions::{PyException, PyRuntimeError, PyValueError},
    prelude::*,
};
use smb::{CloseReport, Error, error::NetworkFailure, protocol::Status};

create_exception!(_native, NativeError, PyException);
create_exception!(_native, NativeCleanupError, PyException);

#[derive(Debug, thiserror::Error)]
pub(crate) enum BindingError {
    #[error("{source}")]
    Operation {
        #[source]
        source: Error,
        progress: Option<usize>,
        redact: bool,
    },
    #[error("SMB rename succeeded but its temporary handle could not be closed")]
    RenameCleanup(#[source] Error),
    #[error("invalid SMB argument")]
    InvalidArgument(#[source] Error),
    #[error("failed to initialize the SMB runtime")]
    Runtime(#[source] &'static io::Error),
    #[error("SMB handle is closing or closed")]
    Closed { completed_bytes: Option<usize> },
}

impl From<Error> for BindingError {
    fn from(source: Error) -> Self {
        Self::Operation {
            source,
            progress: None,
            redact: false,
        }
    }
}

impl From<BindingError> for PyErr {
    fn from(error: BindingError) -> Self {
        match error {
            BindingError::Operation {
                source,
                progress,
                redact,
            } => smb_error(source, progress, redact),
            BindingError::RenameCleanup(source) => Python::attach(|py| {
                let cleanup = smb_error(source, None, false).into_value(py);
                NativeCleanupError::new_err((cleanup,))
            }),
            BindingError::InvalidArgument(source) => PyValueError::new_err(source.to_string()),
            BindingError::Runtime(source) => PyRuntimeError::new_err(source.to_string()),
            BindingError::Closed { completed_bytes } => NativeError::new_err((
                "other",
                error.to_string(),
                None::<u32>,
                false,
                completed_bytes,
            )),
        }
    }
}

pub(crate) fn teardown_error(report: &CloseReport) -> Option<PyErr> {
    report.first_teardown_cause().map(|cause| {
        NativeError::new_err(("other", cause.to_owned(), None::<u32>, false, None::<usize>))
    })
}

pub(crate) fn status(error: &Error) -> Option<u32> {
    match error {
        Error::UnexpectedMessageStatus(code) | Error::ReceivedErrorMessage(code, _) => Some(*code),
        Error::TransferFailed { source, .. } => status(source),
        _ => None,
    }
}

pub(crate) fn python_error(source: Error, progress: Option<usize>, redact: bool) -> PyErr {
    BindingError::Operation {
        source,
        progress,
        redact,
    }
    .into()
}

fn smb_error(error: Error, progress: Option<usize>, redact: bool) -> PyErr {
    let error = match &error {
        Error::IoError(source) => source
            .get_ref()
            .and_then(|source| source.downcast_ref::<Error>())
            .unwrap_or(&error),
        error => error,
    };
    let ntstatus = status(error);
    let kind = match ntstatus {
        Some(
            Status::U32_OBJECT_NAME_NOT_FOUND
            | Status::U32_OBJECT_PATH_NOT_FOUND
            | Status::U32_BAD_NETWORK_NAME,
        ) => "missing",
        Some(Status::U32_OBJECT_NAME_COLLISION) => "exists",
        Some(
            Status::U32_ACCESS_DENIED
            | Status::U32_WRONG_PASSWORD
            | Status::U32_LOGON_FAILURE
            | Status::U32_USER_ACCOUNT_LOCKED_OUT,
        ) => "permission",
        Some(Status::U32_FILE_IS_A_DIRECTORY) => "is_directory",
        Some(Status::U32_IO_TIMEOUT) => "timeout",
        _ => match error {
            Error::NotFound(_) => "missing",
            Error::MissingPermissions(_) => "permission",
            Error::IoError(source) if source.kind() == ErrorKind::PermissionDenied => "permission",
            _ if error.network_failure() == Some(NetworkFailure::TimedOut) => "timeout",
            _ => "other",
        },
    };
    let message = if redact {
        "SMB connection or authentication failed".to_owned()
    } else {
        error.to_string()
    };
    NativeError::new_err((kind, message, ntstatus, error.outcome_unknown(), progress))
}
