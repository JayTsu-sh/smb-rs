#![cfg(feature = "extension-module")]

mod admission;

use admission::{Admission, NativeOperation};
use std::{
    future::Future,
    io::ErrorKind,
    sync::{Arc, OnceLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use bytes::{Bytes, BytesMut};
use pyo3::{
    create_exception,
    exceptions::{PyException, PyRuntimeError, PyValueError},
    prelude::*,
    types::{PyBytes, PyModule},
};
use smb::{
    Client, CloseOutcome, Credentials, DirectoryOpenOptions, Error, File, FileOpenOptions,
    GuestPolicy, MetadataOpenOptions, Operation, Resource, Share, SharePath, ShareTarget,
    SigningPolicy,
    error::{NetworkFailure, TimedOutTask},
    protocol::Status,
};
use tokio::runtime::{Builder, Runtime};

create_exception!(_native, NativeError, PyException);
create_exception!(_native, NativeCleanupError, PyException);

fn run<T: Send>(py: Python<'_>, future: impl Future<Output = T> + Send) -> PyResult<T> {
    static RUNTIME: OnceLock<std::io::Result<Runtime>> = OnceLock::new();
    let runtime = RUNTIME
        .get_or_init(|| Builder::new_multi_thread().enable_all().build())
        .as_ref()
        .map_err(|error| PyRuntimeError::new_err(error.to_string()))?;
    Ok(py.detach(|| runtime.block_on(future)))
}

#[pyclass(frozen, module = "smb_rs._native")]
struct NativeDeadline {
    at: Instant,
    budget: Duration,
}

#[pymethods]
impl NativeDeadline {
    #[new]
    fn new(seconds: f64) -> PyResult<Self> {
        Duration::try_from_secs_f64(seconds)
            .ok()
            .filter(|budget| !budget.is_zero())
            .and_then(|budget| {
                Instant::now()
                    .checked_add(budget)
                    .map(|at| Self { at, budget })
            })
            .ok_or_else(|| PyValueError::new_err("timeout must be a positive, finite duration"))
    }

    fn remaining(&self) -> f64 {
        self.at
            .saturating_duration_since(Instant::now())
            .as_secs_f64()
    }
}

impl NativeDeadline {
    fn check(&self, progress: Option<usize>) -> PyResult<Instant> {
        if Instant::now() >= self.at {
            return Err(python_error(timeout_error(), progress, false));
        }
        Ok(self.at)
    }
}

fn status(error: &Error) -> Option<u32> {
    match error {
        Error::UnexpectedMessageStatus(code) | Error::ReceivedErrorMessage(code, _) => Some(*code),
        Error::TransferFailed { source, .. } => status(source),
        _ => None,
    }
}

fn python_error(error: Error, progress: Option<usize>, redact: bool) -> PyErr {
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

fn timeout_error() -> Error {
    Error::OperationTimeout(TimedOutTask::ReceiveNextMessage, Duration::ZERO)
}

async fn mutation<'a, T: 'a>(operation: Operation<'a, T>, limit: Instant) -> smb::Result<T> {
    if Instant::now() >= limit {
        return Err(timeout_error());
    }
    operation.mutation_deadline(limit).await
}

fn confirmed(outcome: CloseOutcome) -> smb::Result<()> {
    match outcome {
        CloseOutcome::Confirmed | CloseOutcome::AlreadyClosed => Ok(()),
        CloseOutcome::OutcomeUnknown => Err(Error::OutcomeUnknown),
    }
}

fn share_path(path: &str) -> PyResult<SharePath> {
    SharePath::new(if path.is_empty() { "." } else { path })
        .map_err(|error| PyValueError::new_err(error.to_string()))
}

fn micros(time: SystemTime) -> Option<i64> {
    // A zero SMB FILETIME becomes midnight UTC on 1601-01-01 in smb.
    const FILETIME_EPOCH_SECONDS: u64 = 11_644_473_600;
    let value = match time.duration_since(UNIX_EPOCH) {
        Ok(value) => i128::try_from(value.as_micros()).ok()?,
        Err(error) => {
            let value = error.duration();
            if value == Duration::from_secs(FILETIME_EPOCH_SECONDS) {
                return None;
            }
            let partial_microsecond = value.subsec_nanos() % 1_000 != 0;
            -i128::try_from(value.as_micros()).ok()? - i128::from(partial_microsecond)
        }
    };
    i64::try_from(value).ok()
}

#[pyclass(frozen, module = "smb_rs._native")]
struct NativeClient {
    client: Client,
    share: Share,
    admission: Arc<Admission>,
}

#[pymethods]
impl NativeClient {
    #[staticmethod]
    fn connect(
        py: Python<'_>,
        server: String,
        share: String,
        username: String,
        password: String,
        deadline: &NativeDeadline,
    ) -> PyResult<Self> {
        let limit = deadline.check(None)?;
        let target = ShareTarget::new(server, share)
            .map_err(|error| PyValueError::new_err(error.to_string()))?;
        let credentials = Credentials::ntlm(username, password);
        let client = Client::with_policies(SigningPolicy::Required, GuestPolicy::Deny);
        let share = run(py, async {
            let result = client
                .connect_share(&target, credentials)
                .deadline(limit)
                .await;
            if result.is_err() {
                // The connection may already exist when authentication or the
                // share connect fails. Settle it away from the calling thread.
                let client = client.clone();
                tokio::spawn(async move {
                    let _ = client.close().await;
                });
            }
            result
        })?
        .map_err(|error| python_error(error, None, true))?;
        Ok(Self {
            client,
            share,
            admission: Arc::default(),
        })
    }

    fn open_file(
        &self,
        py: Python<'_>,
        path: &str,
        mode: &str,
        deadline: &NativeDeadline,
        mut operation: PyRefMut<'_, NativeOperation>,
    ) -> PyResult<NativeFile> {
        let limit = deadline.check(None)?;
        let path = share_path(path)?;
        let options = match mode {
            "r" => FileOpenOptions::open_existing(),
            "r+" => FileOpenOptions::open_existing().write(true),
            "x" => FileOpenOptions::create_new(),
            _ => return Err(PyValueError::new_err("mode must be 'r', 'r+' or 'x'")),
        };
        operation.admit(&self.admission, None, None)?;
        let file = run(py, async {
            let open = self.share.open_file(&path, options);
            if mode == "x" {
                mutation(open, limit).await
            } else {
                open.deadline(limit).await
            }
        })?
        .map_err(|error| python_error(error, None, false))?;
        Ok(NativeFile {
            file,
            client_admission: self.admission.clone(),
            admission: Admission::default(),
        })
    }

    fn listdir(
        &self,
        py: Python<'_>,
        path: &str,
        deadline: &NativeDeadline,
        mut operation: PyRefMut<'_, NativeOperation>,
    ) -> PyResult<Vec<String>> {
        let limit = deadline.check(None)?;
        let path = share_path(path)?;
        operation.admit(&self.admission, None, None)?;
        run(py, async {
            let dir = self
                .share
                .open_directory(&path, DirectoryOpenOptions::open_existing())
                .deadline(limit)
                .await?;
            let entries = dir.collect_entries("*").deadline(limit).await;
            let closed = dir.close().timeout(deadline.budget).await;
            let entries = entries?;
            confirmed(closed?)?;
            Ok(entries
                .into_iter()
                .filter_map(|entry| {
                    let name = entry.name();
                    (!matches!(name, "." | "..")).then(|| name.to_owned())
                })
                .collect())
        })?
        .map_err(|error| python_error(error, None, false))
    }

    fn stat(
        &self,
        py: Python<'_>,
        path: &str,
        deadline: &NativeDeadline,
        mut operation: PyRefMut<'_, NativeOperation>,
    ) -> PyResult<StatData> {
        let limit = deadline.check(None)?;
        let path = share_path(path)?;
        operation.admit(&self.admission, None, None)?;
        run(py, async {
            let resource = self
                .share
                .open_metadata(&path, MetadataOpenOptions::default())
                .deadline(limit)
                .await?;
            let metadata = resource.opened_metadata();
            let cleanup_timeout = deadline.budget;
            let (kind, closed) = match resource {
                Resource::File(file) => ("file", file.close().timeout(cleanup_timeout).await),
                Resource::Directory(dir) => {
                    ("directory", dir.close().timeout(cleanup_timeout).await)
                }
                Resource::Pipe(pipe) => ("pipe", pipe.close().timeout(cleanup_timeout).await),
            };
            let metadata = metadata?;
            confirmed(closed?)?;
            Ok((
                kind,
                metadata.len(),
                micros(metadata.created()),
                micros(metadata.accessed()),
                micros(metadata.written()),
            ))
        })?
        .map_err(|error| python_error(error, None, false))
    }

    fn rename(
        &self,
        py: Python<'_>,
        src: &str,
        dst: &str,
        replace: bool,
        deadline: &NativeDeadline,
        mut operation: PyRefMut<'_, NativeOperation>,
    ) -> PyResult<()> {
        let dst = share_path(dst)?;
        self.change_file(
            py,
            src,
            deadline,
            Change::Rename { dst, replace },
            &mut operation,
        )
    }

    fn unlink(
        &self,
        py: Python<'_>,
        path: &str,
        deadline: &NativeDeadline,
        mut operation: PyRefMut<'_, NativeOperation>,
    ) -> PyResult<()> {
        self.change_file(py, path, deadline, Change::Unlink, &mut operation)
    }

    fn stop_admission(&self) {
        self.admission.stop();
    }

    fn drain(&self, py: Python<'_>) -> PyResult<()> {
        run(py, self.admission.drain())
    }

    fn close(&self, py: Python<'_>) -> PyResult<()> {
        let report =
            run(py, self.client.close())?.map_err(|error| python_error(error, None, false))?;
        if let Some(cause) = report.first_teardown_cause() {
            return Err(NativeError::new_err((
                "other",
                cause.to_owned(),
                None::<u32>,
                false,
                None::<usize>,
            )));
        }
        Ok(())
    }
}

type StatData = (&'static str, u64, Option<i64>, Option<i64>, Option<i64>);

enum Change {
    Rename { dst: SharePath, replace: bool },
    Unlink,
}

enum ChangeError {
    Operation(Error),
    Cleanup(Error),
}

impl NativeClient {
    fn change_file(
        &self,
        py: Python<'_>,
        path: &str,
        deadline: &NativeDeadline,
        change: Change,
        operation: &mut NativeOperation,
    ) -> PyResult<()> {
        let limit = deadline.check(None)?;
        let path = share_path(path)?;
        operation.admit(&self.admission, None, None)?;
        run(py, async {
            let file = self
                .share
                .open_file(
                    &path,
                    FileOpenOptions::open_existing().read(false).delete(true),
                )
                .deadline(limit)
                .await
                .map_err(ChangeError::Operation)?;
            let result = match &change {
                Change::Rename { dst, replace: true } => {
                    mutation(file.rename_replace(dst), limit).await
                }
                Change::Rename {
                    dst,
                    replace: false,
                } => mutation(file.rename(dst), limit).await,
                Change::Unlink => mutation(file.delete(), limit).await,
            };
            // Always close the temporary handle, including after a rejected
            // mutation. Unlink takes effect when the server closes the file.
            let cleanup_limit = Instant::now().checked_add(deadline.budget).unwrap_or(limit);
            let closed = mutation(file.close(), cleanup_limit)
                .await
                .and_then(confirmed);
            result.map_err(ChangeError::Operation)?;
            match (change, closed) {
                (_, Ok(())) => Ok(()),
                (Change::Rename { .. }, Err(error)) => Err(ChangeError::Cleanup(error)),
                (Change::Unlink, Err(error)) => Err(ChangeError::Operation(
                    error
                        .network_failure()
                        .map_or(Error::OutcomeUnknown, Error::NetworkOutcomeUnknown),
                )),
            }
        })?
        .map_err(|error| match error {
            ChangeError::Operation(error) => python_error(error, None, false),
            ChangeError::Cleanup(error) => {
                NativeCleanupError::new_err((python_error(error, None, false).into_value(py),))
            }
        })
    }
}

#[pyclass(frozen, module = "smb_rs._native")]
struct NativeFile {
    file: File,
    client_admission: Arc<Admission>,
    admission: Admission,
}

fn validate_range(offset: u64, size: usize) -> PyResult<()> {
    offset
        .checked_add(size as u64)
        .map(|_| ())
        .ok_or_else(|| PyValueError::new_err("file range exceeds 64-bit offsets"))
}

#[pymethods]
impl NativeFile {
    fn read_at<'py>(
        &self,
        py: Python<'py>,
        offset: u64,
        size: usize,
        deadline: &NativeDeadline,
        mut operation: PyRefMut<'_, NativeOperation>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        validate_range(offset, size)?;
        let limit = deadline.check(None)?;
        operation.admit(&self.client_admission, Some(&self.admission), None)?;
        let bytes = run(py, read(&self.file, offset, size, limit))?
            .map_err(|error| python_error(error, None, false))?;
        Ok(PyBytes::new(py, &bytes))
    }

    fn write_at(
        &self,
        py: Python<'_>,
        offset: u64,
        data: &[u8],
        deadline: &NativeDeadline,
        mut operation: PyRefMut<'_, NativeOperation>,
    ) -> PyResult<usize> {
        validate_range(offset, data.len())?;
        let limit = deadline.check(Some(0))?;
        operation.admit(&self.client_admission, Some(&self.admission), Some(0))?;
        let data = Bytes::copy_from_slice(data);
        run(py, write(&self.file, offset, data, limit))?
            .map_err(|(error, written)| python_error(error, Some(written), false))
    }

    fn flush(
        &self,
        py: Python<'_>,
        deadline: &NativeDeadline,
        mut operation: PyRefMut<'_, NativeOperation>,
    ) -> PyResult<()> {
        let limit = deadline.check(None)?;
        operation.admit(&self.client_admission, Some(&self.admission), None)?;
        run(py, mutation(self.file.flush(), limit))?
            .map_err(|error| python_error(error, None, false))
    }

    fn stop_admission(&self) {
        self.admission.stop();
    }

    fn drain(&self, py: Python<'_>) -> PyResult<()> {
        run(py, self.admission.drain())
    }

    fn close(&self, py: Python<'_>, timeout: f64) -> PyResult<()> {
        let limit = NativeDeadline::new(timeout)?.at;
        run(py, mutation(self.file.close(), limit))?
            .and_then(confirmed)
            .map_err(|error| python_error(error, None, false))
    }
}

async fn read(file: &File, offset: u64, size: usize, limit: Instant) -> smb::Result<Bytes> {
    let chunk = file.io_capabilities().maximum_read_chunk() as usize;
    let mut data = BytesMut::new();
    while data.len() < size {
        let remaining = size - data.len();
        let part = match file
            .read_at(offset + data.len() as u64, remaining.min(chunk) as u32)
            .deadline(limit)
            .await
        {
            Err(ref error) if status(error) == Some(Status::U32_END_OF_FILE) => break,
            result => result?,
        };
        if part.is_empty() {
            break;
        }
        if part.len() > remaining.min(chunk) {
            return Err(Error::InvalidMessage(
                "read exceeded the requested range".into(),
            ));
        }
        if data.is_empty() && part.len() == size {
            return Ok(part);
        }
        data.extend_from_slice(&part);
    }
    Ok(data.freeze())
}

async fn write(
    file: &File,
    offset: u64,
    data: Bytes,
    limit: Instant,
) -> Result<usize, (Error, usize)> {
    let chunk = file.io_capabilities().maximum_write_chunk() as usize;
    let mut written = 0;
    while written < data.len() {
        let end = written + chunk.min(data.len() - written);
        let count = mutation(
            file.write_at(offset + written as u64, data.slice(written..end)),
            limit,
        )
        .await
        .map_err(|error| (error, written))?;
        if count == 0 {
            return Err((std::io::Error::from(ErrorKind::WriteZero).into(), written));
        }
        if count > end - written {
            return Err((Error::OutcomeUnknown, written));
        }
        written += count;
    }
    Ok(written)
}

#[pymodule]
fn _native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("NativeError", module.py().get_type::<NativeError>())?;
    module.add(
        "NativeCleanupError",
        module.py().get_type::<NativeCleanupError>(),
    )?;
    module.add_class::<NativeDeadline>()?;
    module.add_class::<NativeClient>()?;
    module.add_class::<NativeFile>()?;
    module.add_class::<NativeOperation>()?;
    Ok(())
}
