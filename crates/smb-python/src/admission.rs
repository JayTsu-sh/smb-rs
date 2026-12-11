use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use pyo3::{exceptions::PyRuntimeError, prelude::*};
use tokio::sync::{OwnedRwLockReadGuard, RwLock};

use crate::NativeError;

#[derive(Default)]
pub(crate) struct Admission {
    stopped: AtomicBool,
    operations: Arc<RwLock<()>>,
}

impl Admission {
    pub(crate) fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
    }

    fn enter(&self) -> Option<OwnedRwLockReadGuard<()>> {
        // Hold the read guard before checking the stop flag. After stop,
        // the writer can drain all operations that saw an open gate.
        let permit = self.operations.clone().try_read_owned().ok()?;
        if self.stopped.load(Ordering::Acquire) {
            return None;
        }
        Some(permit)
    }

    pub(crate) async fn drain(&self) {
        drop(self.operations.write().await);
    }
}

struct Permits {
    _client: OwnedRwLockReadGuard<()>,
    _file: Option<OwnedRwLockReadGuard<()>>,
}

/// Holds an admitted operation through Python's result bookkeeping.
#[pyclass(module = "smb_rs._native")]
#[derive(Default)]
pub(crate) struct NativeOperation {
    permits: Option<Permits>,
}

#[pymethods]
impl NativeOperation {
    #[new]
    fn new() -> Self {
        Self::default()
    }

    fn release(&mut self) {
        self.permits = None;
    }
}

impl NativeOperation {
    pub(crate) fn admit(
        &mut self,
        client: &Admission,
        file: Option<&Admission>,
        completed_bytes: Option<usize>,
    ) -> PyResult<()> {
        if self.permits.is_some() {
            return Err(PyRuntimeError::new_err("operation was already admitted"));
        }
        let closed = || {
            NativeError::new_err((
                "other",
                "SMB handle is closing or closed",
                None::<u32>,
                false,
                completed_bytes,
            ))
        };
        let client = client.enter().ok_or_else(closed)?;
        let file = match file {
            Some(file) => Some(file.enter().ok_or_else(closed)?),
            None => None,
        };
        self.permits = Some(Permits {
            _client: client,
            _file: file,
        });
        Ok(())
    }
}
