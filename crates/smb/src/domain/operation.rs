use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    time::{Duration, Instant},
};

use futures_core::future::BoxFuture;
use tokio_util::sync::CancellationToken;

use crate::{
    Error,
    error::{NetworkFailure, TimedOutTask},
    runtime::port::RequestDeadline,
};

pub type CancelToken = CancellationToken;
pub type Deadline = Instant;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ReplayPolicy {
    #[default]
    Never,
    IfUncommitted,
    Idempotent,
    DurableReconnectOnly,
}

#[derive(Clone)]
pub(crate) struct OperationContext {
    pub(crate) deadline: Option<Deadline>,
    pub(crate) request_deadline: Option<RequestDeadline>,
    handoff_deadline: bool,
    uncertain_deadline: bool,
    pub(crate) cancellation: CancelToken,
    pub(crate) replay: ReplayPolicy,
}

impl OperationContext {
    pub(crate) fn remaining(&self) -> crate::Result<Option<Duration>> {
        self.deadline
            .map(|deadline| {
                deadline
                    .checked_duration_since(Instant::now())
                    .ok_or_else(|| {
                        Error::OperationTimeout(TimedOutTask::ReceiveNextMessage, Duration::ZERO)
                    })
            })
            .transpose()
    }

    pub(crate) const fn runtime_replay(&self) -> crate::runtime::ReplayPolicy {
        match self.replay {
            ReplayPolicy::Never => crate::runtime::ReplayPolicy::NeverReplay,
            ReplayPolicy::IfUncommitted => crate::runtime::ReplayPolicy::ReplayIfUncommitted,
            ReplayPolicy::Idempotent => crate::runtime::ReplayPolicy::IdempotentReplay,
            ReplayPolicy::DurableReconnectOnly => {
                crate::runtime::ReplayPolicy::DurableReconnectOnly
            }
        }
    }
}

type Start<'a, T> =
    Box<dyn FnOnce(OperationContext) -> BoxFuture<'a, crate::Result<T>> + Send + 'a>;

#[derive(Clone, Copy, Eq, PartialEq)]
enum DeadlinePolicy {
    Outer,
    InitialRequest,
    Engine,
}

/// A lazy domain operation. Constructing or dropping it before first poll has
/// no protocol side effect.
#[must_use = "operations do nothing until polled or awaited"]
pub struct Operation<'a, T> {
    start: Option<Start<'a, T>>,
    future: Option<BoxFuture<'a, crate::Result<T>>>,
    deadline: Option<Deadline>,
    external_cancellation: Option<CancelToken>,
    cancellation: CancelToken,
    replay: ReplayPolicy,
    deadline_policy: DeadlinePolicy,
    uncertain_deadline: bool,
    started: bool,
    completed: bool,
}

impl<'a, T> Operation<'a, T> {
    pub(crate) fn new(
        start: impl FnOnce(OperationContext) -> BoxFuture<'a, crate::Result<T>> + Send + 'a,
    ) -> Self {
        Self {
            start: Some(Box::new(start)),
            future: None,
            deadline: None,
            external_cancellation: None,
            cancellation: CancelToken::new(),
            replay: ReplayPolicy::Never,
            deadline_policy: DeadlinePolicy::Outer,
            uncertain_deadline: false,
            started: false,
            completed: false,
        }
    }

    pub fn deadline(mut self, deadline: Deadline) -> Self {
        self.deadline = Some(deadline);
        self
    }

    /// Sets a deadline for a mutation. If the outer timer must end an
    /// in-flight mutation without a terminal request result, its effect is
    /// reported as unknown. A definite request result is returned unchanged.
    pub fn mutation_deadline(mut self, deadline: Deadline) -> Self {
        self.uncertain_deadline = true;
        self.deadline(deadline)
    }

    /// Hold an outer deadline until this single request is admitted, then
    /// let the request engine report the terminal result.
    pub(crate) fn with_engine_deadline(mut self) -> Self {
        self.deadline_policy = DeadlinePolicy::Engine;
        self
    }

    /// Give the initial request the operation deadline while keeping the
    /// outer timer active for subsequent work.
    pub(crate) fn with_initial_request_deadline(mut self) -> Self {
        self.deadline_policy = DeadlinePolicy::InitialRequest;
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.deadline = Some(Instant::now() + timeout);
        self
    }

    pub fn cancellation(mut self, cancellation: CancelToken) -> Self {
        self.external_cancellation = Some(cancellation);
        self
    }

    pub fn replay(mut self, replay: ReplayPolicy) -> Self {
        self.replay = replay;
        self
    }

    pub fn request_cancel(&self) {
        self.cancellation.cancel();
    }
}

impl<'a, T: 'a> Future for Operation<'a, T> {
    type Output = crate::Result<T>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.completed {
            return Poll::Ready(Err(Error::InvalidState(
                "operation was polled after terminal completion".into(),
            )));
        }
        if self.future.is_none() {
            if self.cancellation.is_cancelled()
                || self
                    .external_cancellation
                    .as_ref()
                    .is_some_and(CancelToken::is_cancelled)
            {
                self.completed = true;
                return Poll::Ready(Err(Error::Cancelled("domain operation")));
            }
            if self
                .deadline
                .is_some_and(|deadline| deadline <= Instant::now())
            {
                self.completed = true;
                return Poll::Ready(Err(Error::OperationTimeout(
                    TimedOutTask::ReceiveNextMessage,
                    Duration::ZERO,
                )));
            }
            self.started = true;
            let Some(start) = self.start.take() else {
                self.completed = true;
                return Poll::Ready(Err(Error::InvalidState(
                    "operation was polled after terminal completion".into(),
                )));
            };
            let context = OperationContext {
                deadline: self.deadline,
                request_deadline: self
                    .deadline
                    .filter(|_| self.deadline_policy != DeadlinePolicy::Outer)
                    .map(RequestDeadline::new),
                handoff_deadline: self.deadline_policy == DeadlinePolicy::Engine,
                uncertain_deadline: self.uncertain_deadline,
                cancellation: self.cancellation.clone(),
                replay: self.replay,
            };
            let future = start(context.clone());
            self.future = Some(Box::pin(run_bounded(
                future,
                context,
                self.external_cancellation.clone(),
            )));
        }
        let Some(future) = self.future.as_mut() else {
            self.completed = true;
            return Poll::Ready(Err(Error::InvalidState(
                "operation start did not install a future".into(),
            )));
        };
        let result = future.as_mut().poll(cx);
        if result.is_ready() {
            self.completed = true;
        }
        result
    }
}

impl<T> Drop for Operation<'_, T> {
    fn drop(&mut self) {
        if self.started && !self.completed {
            self.cancellation.cancel();
        }
    }
}

async fn run_bounded<T>(
    future: BoxFuture<'_, crate::Result<T>>,
    context: OperationContext,
    external: Option<CancelToken>,
) -> crate::Result<T> {
    let deadline = context.deadline;
    let started = Instant::now();
    let request_deadline = context.request_deadline.clone();
    let handoff_deadline = context.handoff_deadline;
    let deadline_wait = async move {
        match deadline {
            Some(deadline) => {
                tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await
            }
            None => std::future::pending().await,
        }
        if handoff_deadline && request_deadline.is_some_and(|deadline| !deadline.claim()) {
            // The engine now owns timeout classification. Keep polling its
            // result past the deadline without interrupting its settlement.
            std::future::pending::<()>().await;
        }
    };
    let external_wait = async move {
        match external {
            Some(token) => token.cancelled().await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        biased;
        _ = context.cancellation.cancelled() => Err(Error::Cancelled("domain operation")),
        _ = external_wait => {
            context.cancellation.cancel();
            Err(Error::Cancelled("domain operation"))
        }
        _ = deadline_wait => {
            context.cancellation.cancel();
            if context.uncertain_deadline && context.request_deadline.is_none() {
                Err(Error::NetworkOutcomeUnknown(NetworkFailure::TimedOut))
            } else {
                Err(Error::OperationTimeout(TimedOutTask::ReceiveNextMessage, started.elapsed()))
            }
        }
        result = future => result,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use futures_util::future::poll_fn;

    use super::*;

    #[tokio::test]
    async fn unpolled_operation_has_no_side_effect() {
        let starts = Arc::new(AtomicUsize::new(0));
        let observed = starts.clone();
        let operation = Operation::<()>::new(move |_| {
            observed.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        });
        drop(operation);
        assert_eq!(starts.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn deadline_and_external_cancel_are_typed_and_terminal() {
        let deadline = Operation::new(move |_| {
            Box::pin(std::future::pending()) as BoxFuture<'_, crate::Result<()>>
        })
        .timeout(Duration::from_secs(5));
        tokio::pin!(deadline);
        tokio::time::advance(Duration::from_secs(5)).await;
        assert!(matches!(deadline.await, Err(Error::OperationTimeout(..))));

        let starts = Arc::new(AtomicUsize::new(0));
        let observed = starts.clone();
        let token = CancelToken::new();
        let cancelled = Operation::new(move |_| {
            observed.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::pending()) as BoxFuture<'_, crate::Result<()>>
        })
        .cancellation(token.clone());
        token.cancel();
        assert!(matches!(
            cancelled.await,
            Err(Error::Cancelled("domain operation"))
        ));
        assert_eq!(starts.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn admitted_mutation_preserves_the_engines_definite_timeout() {
        let deadline = tokio::time::Instant::now().into_std() + Duration::from_secs(5);
        let operation = Operation::new(move |context| {
            Box::pin(async move {
                let deadline = context.request_deadline.unwrap();
                assert!(deadline.claim());
                tokio::time::sleep(Duration::from_secs(10)).await;
                Err::<(), _>(Error::OperationTimeout(
                    TimedOutTask::ReceiveNextMessage,
                    Duration::from_secs(5),
                ))
            })
        })
        .with_engine_deadline()
        .mutation_deadline(deadline);
        let error = operation.await.unwrap_err();
        assert!(matches!(error, Error::OperationTimeout(..)));
        assert!(!error.outcome_unknown());
    }

    #[test]
    fn public_replay_categories_map_exactly_to_runtime_policy() {
        let token = CancelToken::new();
        for (public, runtime) in [
            (
                ReplayPolicy::Never,
                crate::runtime::ReplayPolicy::NeverReplay,
            ),
            (
                ReplayPolicy::IfUncommitted,
                crate::runtime::ReplayPolicy::ReplayIfUncommitted,
            ),
            (
                ReplayPolicy::Idempotent,
                crate::runtime::ReplayPolicy::IdempotentReplay,
            ),
            (
                ReplayPolicy::DurableReconnectOnly,
                crate::runtime::ReplayPolicy::DurableReconnectOnly,
            ),
        ] {
            let context = OperationContext {
                deadline: None,
                request_deadline: None,
                handoff_deadline: false,
                uncertain_deadline: false,
                cancellation: token.clone(),
                replay: public,
            };
            assert_eq!(context.runtime_replay(), runtime);
        }
    }

    #[tokio::test]
    async fn drop_after_first_poll_cancels_the_admitted_context() {
        let captured = Arc::new(std::sync::Mutex::new(None));
        let observed = captured.clone();
        let mut operation = Box::pin(Operation::<()>::new(move |context| {
            *observed.lock().unwrap() = Some(context.cancellation.clone());
            Box::pin(async move {
                context.cancellation.cancelled().await;
                Ok(())
            })
        }));
        poll_fn(|cx| {
            assert!(operation.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        drop(operation);
        assert!(captured.lock().unwrap().as_ref().unwrap().is_cancelled());
    }

    #[tokio::test]
    async fn explicit_cancel_before_first_poll_never_admits_work() {
        let starts = Arc::new(AtomicUsize::new(0));
        let observed = starts.clone();
        let operation = Operation::<()>::new(move |_| {
            observed.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        });
        operation.request_cancel();

        assert!(matches!(
            operation.await,
            Err(Error::Cancelled("domain operation"))
        ));
        assert_eq!(starts.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_wins_a_simultaneous_deadline_race() {
        let token = CancelToken::new();
        let operation = Operation::new(move |_| {
            Box::pin(std::future::pending()) as BoxFuture<'_, crate::Result<()>>
        })
        .timeout(Duration::from_secs(5))
        .cancellation(token.clone());
        tokio::pin!(operation);

        poll_fn(|cx| {
            assert!(operation.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        token.cancel();
        tokio::time::advance(Duration::from_secs(5)).await;

        assert!(matches!(
            operation.await,
            Err(Error::Cancelled("domain operation"))
        ));
    }
}
