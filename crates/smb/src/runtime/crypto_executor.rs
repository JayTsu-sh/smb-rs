use std::sync::{
    Arc, LazyLock,
    atomic::{AtomicUsize, Ordering},
};

use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

const MINIMUM_OFFLOAD_BYTES: usize = 64 * 1024;

/// Process-wide bound for payload-sized crypto transforms. Every production
/// wire pipeline borrows this pool; per-pipeline pools would multiply blocking
/// work as connections are added.
static GLOBAL_CRYPTO_PERMITS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| {
    Arc::new(Semaphore::new(
        BoundedCryptoExecutor::recommended_parallelism(),
    ))
});

#[derive(Clone)]
pub(crate) struct BoundedCryptoExecutor {
    permits: Arc<Semaphore>,
    // The permit pool is process-wide. Join failures belong to this pipeline.
    failed_workers: Arc<AtomicUsize>,
    #[cfg(test)]
    on_start: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl Default for BoundedCryptoExecutor {
    fn default() -> Self {
        Self {
            permits: Arc::clone(&GLOBAL_CRYPTO_PERMITS),
            failed_workers: Arc::default(),
            #[cfg(test)]
            on_start: None,
        }
    }
}

impl BoundedCryptoExecutor {
    pub(crate) fn recommended_parallelism() -> usize {
        std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)
            .min(4)
    }

    #[cfg(test)]
    pub(crate) fn new(parallelism: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(parallelism.max(1))),
            failed_workers: Arc::default(),
            on_start: None,
        }
    }

    #[cfg(all(test, feature = "sign_cmac_rustcrypto"))]
    pub(crate) fn with_start_hook(mut self, hook: impl Fn() + Send + Sync + 'static) -> Self {
        self.on_start = Some(Arc::new(hook));
        self
    }

    pub(crate) fn failed_workers(&self) -> usize {
        self.failed_workers.load(Ordering::Relaxed)
    }

    pub(crate) fn should_offload(&self, work_bytes: usize) -> bool {
        work_bytes >= MINIMUM_OFFLOAD_BYTES
    }

    #[cfg(test)]
    pub(crate) async fn execute<F, T>(&self, work_bytes: usize, job: F) -> crate::Result<T>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        self.execute_with_cancellation(work_bytes, None, job).await
    }

    pub(crate) async fn execute_with_cancellation<F, T>(
        &self,
        work_bytes: usize,
        cancellation: Option<CancellationToken>,
        job: F,
    ) -> crate::Result<T>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        if cancellation
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
        {
            return Err(crate::Error::Cancelled("crypto preparation"));
        }
        if !self.should_offload(work_bytes) {
            if cancellation
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
            {
                return Err(crate::Error::Cancelled("crypto preparation"));
            }
            return Ok(job());
        }
        let acquire = self.permits.clone().acquire_owned();
        let permit = if let Some(cancellation) = cancellation.as_ref() {
            tokio::select! {
                _ = cancellation.cancelled() => return Err(crate::Error::Cancelled("crypto preparation")),
                permit = acquire => permit.map_err(|_| {
                    crate::Error::InvalidState("crypto executor permit pool closed".into())
                })?,
            }
        } else {
            acquire.await.map_err(|_| {
                crate::Error::InvalidState("crypto executor permit pool closed".into())
            })?
        };
        if cancellation
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
        {
            drop(permit);
            return Err(crate::Error::Cancelled("crypto preparation"));
        }
        #[cfg(test)]
        let on_start = self.on_start.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            if cancellation
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
            {
                Err(crate::Error::Cancelled("crypto preparation"))
            } else {
                #[cfg(test)]
                if let Some(on_start) = on_start {
                    on_start();
                }
                Ok(job())
            }
        })
        .await
        .inspect_err(|error| {
            self.failed_workers.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(?error, "SMB preparation worker failed to join");
        })?
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::Duration;

    use futures_util::future::join_all;
    use tokio::sync::mpsc;

    use super::*;

    #[test]
    fn default_executors_share_process_global_permits() {
        let first = BoundedCryptoExecutor::default();
        let second = BoundedCryptoExecutor::default();

        assert!(Arc::ptr_eq(&first.permits, &second.permits));
        assert!(!Arc::ptr_eq(&first.failed_workers, &second.failed_workers));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn executor_never_starts_more_jobs_than_its_parallelism() {
        let executor = BoundedCryptoExecutor::new(2);
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let (started, mut starts) = mpsc::unbounded_channel();
        let jobs = (0..4)
            .map(|job_id| {
                let executor = executor.clone();
                let gate = gate.clone();
                let started = started.clone();
                tokio::spawn(async move {
                    executor
                        .execute(usize::MAX, move || {
                            started.send(job_id).unwrap();
                            let (lock, ready) = &*gate;
                            let released = lock.lock().unwrap();
                            drop(ready.wait_while(released, |released| !*released).unwrap());
                            job_id
                        })
                        .await
                        .unwrap()
                })
            })
            .collect::<Vec<_>>();
        drop(started);

        starts.recv().await.unwrap();
        starts.recv().await.unwrap();
        let third_started = tokio::time::timeout(Duration::from_millis(100), starts.recv())
            .await
            .ok()
            .flatten();

        let (lock, ready) = &*gate;
        *lock.lock().unwrap() = true;
        ready.notify_all();
        let completed = join_all(jobs).await;

        assert_eq!(third_started, None);
        assert!(completed.into_iter().all(|result| result.is_ok()));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn small_jobs_stay_inline_when_large_job_permits_are_busy() {
        let executor = BoundedCryptoExecutor::new(1);
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let (started, mut starts) = mpsc::unbounded_channel();
        let large = tokio::spawn({
            let executor = executor.clone();
            let gate = gate.clone();
            async move {
                executor
                    .execute(usize::MAX, move || {
                        started.send(()).unwrap();
                        let (lock, ready) = &*gate;
                        let released = lock.lock().unwrap();
                        drop(ready.wait_while(released, |released| !*released).unwrap());
                    })
                    .await
                    .unwrap();
            }
        });
        starts.recv().await.unwrap();

        let small =
            tokio::time::timeout(Duration::from_millis(100), executor.execute(1, || 42)).await;

        let (lock, ready) = &*gate;
        *lock.lock().unwrap() = true;
        ready.notify_all();
        large.await.unwrap();
        assert_eq!(small.unwrap().unwrap(), 42);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_caller_does_not_release_a_running_jobs_permit() {
        let executor = BoundedCryptoExecutor::new(1);
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let (started, mut starts) = mpsc::unbounded_channel();

        let first = tokio::spawn({
            let executor = executor.clone();
            let gate = gate.clone();
            let started = started.clone();
            async move {
                executor
                    .execute(usize::MAX, move || {
                        started.send(1).unwrap();
                        let (lock, ready) = &*gate;
                        let released = lock.lock().unwrap();
                        drop(ready.wait_while(released, |released| !*released).unwrap());
                    })
                    .await
            }
        });
        assert_eq!(starts.recv().await, Some(1));
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());

        let second = tokio::spawn({
            let executor = executor.clone();
            let started = started.clone();
            async move {
                executor
                    .execute(usize::MAX, move || started.send(2).unwrap())
                    .await
            }
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(100), starts.recv())
                .await
                .is_err()
        );

        let (lock, ready) = &*gate;
        *lock.lock().unwrap() = true;
        ready.notify_all();
        assert_eq!(starts.recv().await, Some(2));
        second.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancellation_while_waiting_for_a_permit_never_starts_the_job() {
        let executor = BoundedCryptoExecutor::new(1);
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let (started, mut starts) = mpsc::unbounded_channel();
        let first = tokio::spawn({
            let executor = executor.clone();
            let gate = gate.clone();
            let started = started.clone();
            async move {
                executor
                    .execute(usize::MAX, move || {
                        started.send(1).unwrap();
                        let (lock, ready) = &*gate;
                        let released = lock.lock().unwrap();
                        drop(ready.wait_while(released, |released| !*released).unwrap());
                    })
                    .await
            }
        });
        assert_eq!(starts.recv().await, Some(1));
        let cancellation = CancellationToken::new();
        let second = tokio::spawn({
            let executor = executor.clone();
            let started = started.clone();
            let cancellation = cancellation.clone();
            async move {
                executor
                    .execute_with_cancellation(usize::MAX, Some(cancellation), move || {
                        started.send(2).unwrap()
                    })
                    .await
            }
        });
        tokio::task::yield_now().await;
        cancellation.cancel();
        assert!(matches!(
            second.await.unwrap(),
            Err(crate::Error::Cancelled("crypto preparation"))
        ));
        let (lock, ready) = &*gate;
        *lock.lock().unwrap() = true;
        ready.notify_all();
        first.await.unwrap().unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), starts.recv())
                .await
                .is_err()
        );
    }
}
