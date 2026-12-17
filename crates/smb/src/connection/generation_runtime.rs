use crate::clock::{Clock, TokioClock};
use crate::command::CreateObjectSlot;
use crate::command::{CommandRequest, CommandResponse, CommandSubmission, ResponseOptions};
use crate::connection::connection_info::ConnectionInfo;
use crate::connection::preauth_hash::PreauthHashValue;
use crate::error::{NetworkFailure, TimedOutTask};
use crate::runtime::{
    GenerationExit, GenerationId, ObjectKind, ObjectToken, OperationResult, ResponsePolicy,
    RuntimeConfig, RuntimeError, RuntimeHandle, TerminalOutcome, TypedOperation, start_generation,
};
use crate::session::SessionAndChannel;
use crate::{Error, Result};
use smb_transport::SmbTransport;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

/// Per-generation capability used by protocol mechanics behind `runtime::port`.
///
/// It owns no transport, pending registry, credit ledger, MessageId counter,
/// or background task. All authoritative work is delegated to `RuntimeHandle`.
pub(crate) struct GenerationRuntime {
    runtime: RuntimeHandle,
    clock: Arc<TokioClock>,
    generation: GenerationId,
    timeout: Duration,
}

impl GenerationRuntime {
    pub(crate) const fn connection_object(&self) -> ObjectToken {
        self.runtime.connection_object()
    }

    pub(crate) async fn create_object(
        &self,
        parent: ObjectToken,
        kind: ObjectKind,
        slot: Option<CreateObjectSlot>,
    ) -> Result<ObjectToken> {
        self.runtime
            .create_object(parent, kind, slot)
            .await
            .map_err(|error| self.map_runtime_error(error))
    }

    pub(crate) async fn begin_object_recovery(&self, object: ObjectToken) -> Result<()> {
        self.runtime
            .begin_object_recovery(object)
            .await
            .map_err(|error| self.map_runtime_error(error))
    }

    pub(crate) async fn publish_object_replacement(
        &self,
        object: ObjectToken,
    ) -> Result<ObjectToken> {
        self.runtime
            .publish_object_replacement(object)
            .await
            .map_err(|error| self.map_runtime_error(error))
    }

    pub(crate) async fn fail_object_recovery(&self, object: ObjectToken) -> Result<()> {
        self.runtime
            .fail_object_recovery(object)
            .await
            .map_err(|error| self.map_runtime_error(error))
    }

    pub(crate) async fn start_generation_at(
        transport: Box<dyn SmbTransport>,
        timeout: Duration,
        initial_message_id: u64,
        target_credits: u32,
        generation: GenerationId,
    ) -> Result<Arc<Self>> {
        let clock = Arc::new(TokioClock::new());
        let config =
            RuntimeConfig::production(generation, initial_message_id, 1, target_credits, timeout);
        let (runtime, _events) = start_generation(transport, clock.clone(), config);
        Ok(Arc::new(Self {
            runtime,
            clock,
            generation,
            timeout,
        }))
    }

    pub(crate) fn runtime_handle(&self) -> RuntimeHandle {
        self.runtime.clone()
    }

    pub(crate) async fn exited(&self) -> GenerationExit {
        self.runtime.exited().await
    }

    #[cfg(feature = "test-support")]
    pub(crate) const fn generation(&self) -> GenerationId {
        self.generation
    }

    pub(crate) async fn stop(&self) -> Result<()> {
        let report = match self
            .runtime
            .close(self.clock.now().saturating_add(self.timeout))
            .await
        {
            Ok(report) => report,
            Err(RuntimeError::Closed | RuntimeError::OwnerTerminated) => {
                self.runtime.exited().await.report
            }
            Err(error) => return Err(self.map_runtime_error(error)),
        };
        if report.failed_preparations > 0 {
            return Err(Error::ClosePreparationFailed {
                count: report.failed_preparations,
            });
        }
        Ok(())
    }

    pub(crate) async fn send_for(
        &self,
        message: CommandRequest,
        dependency: ObjectToken,
    ) -> Result<CommandSubmission> {
        let deadline = self.clock.now().saturating_add(self.timeout);
        let submission = self
            .runtime
            .submit_operation_detached(
                TypedOperation::any_status(message).with_dependency(dependency),
                Some(deadline),
            )
            .await
            .map_err(|error| self.map_runtime_error(error))?;
        Ok(CommandSubmission::new(
            submission.key,
            submission.request_raw,
        ))
    }

    pub(crate) async fn execute_for(
        &self,
        message: CommandRequest,
        options: &ResponseOptions<'_>,
        dependency: ObjectToken,
    ) -> Result<(CommandSubmission, CommandResponse)> {
        self.execute_for_with_replay(
            message,
            options,
            dependency,
            crate::runtime::ReplayPolicy::NeverReplay,
        )
        .await
    }

    pub(crate) async fn execute_for_with_replay(
        &self,
        message: CommandRequest,
        options: &ResponseOptions<'_>,
        dependency: ObjectToken,
        replay: crate::runtime::ReplayPolicy,
    ) -> Result<(CommandSubmission, CommandResponse)> {
        let command = options
            .cmd
            .unwrap_or_else(|| message.message.content.associated_cmd());
        let policy = ResponsePolicy::one_of(command, options.status.iter().copied())
            .map_err(|error| Error::InvalidArgument(error.to_string()))?;
        let operation = TypedOperation::new(message, policy)
            .map_err(|error| Error::InvalidArgument(error.to_string()))?
            .with_dependency(dependency)
            .with_replay_policy(replay)
            .with_request_deadline(options.request_deadline.clone());
        let timeout = options.timeout.unwrap_or(self.timeout);
        let deadline = options.request_deadline.as_ref().map_or_else(
            || self.clock.now().saturating_add(timeout),
            |deadline| self.clock.project(deadline.at),
        );
        let ticket = self
            .runtime
            .submit_operation(operation, Some(deadline))
            .await
            .map_err(|error| self.map_runtime_error(error))?;
        let key = ticket.key;
        let completion = ticket.completion();
        tokio::pin!(completion);
        let result = if let Some(cancellation) = &options.async_cancel {
            tokio::select! {
                biased;
                _ = cancellation.cancelled() => {
                    self.runtime
                        .cancel(key, self.clock.now())
                        .map_err(|error| self.map_runtime_error(error))?;
                    return Err(Error::Cancelled("runtime operation"));
                }
                result = &mut completion => result,
            }
        } else {
            completion.await
        }
        .map_err(|error| self.map_runtime_error(error))?;
        let submission = CommandSubmission::new(result.key, result.request_raw);
        let response = result.response;
        if !options
            .status
            .iter()
            .any(|accepted| response.message.header.status == *accepted as u32)
        {
            let status = response.message.header.status;
            return match response.message.content {
                smb_msg::ResponseContent::Error(error) => {
                    Err(Error::ReceivedErrorMessage(status, error))
                }
                _ => Err(Error::UnexpectedMessageStatus(status)),
            };
        }
        Ok((submission, response))
    }

    pub(crate) async fn receive(&self, options: &ResponseOptions<'_>) -> Result<CommandResponse> {
        let key = options.request_key.ok_or_else(|| {
            Error::InvalidArgument("a submitted request is required for receive()".to_string())
        })?;
        let wait = self.runtime.await_operation(key);
        tokio::pin!(wait);
        let result = if let Some(cancellation) = &options.async_cancel {
            tokio::select! {
                biased;
                _ = cancellation.cancelled() => {
                    self.runtime
                        .cancel(key, self.clock.now())
                        .map_err(|error| self.map_runtime_error(error))?;
                    return Err(Error::Cancelled("receive"));
                }
                result = &mut wait => result,
            }
        } else {
            wait.await
        };
        result
            .map(OperationResult::into_incoming)
            .map_err(|error| self.map_runtime_error(error))
    }

    pub(crate) async fn negotaite_complete(&self, info: &Arc<ConnectionInfo>) -> Result<()> {
        self.runtime
            .negotiated(info.clone())
            .await
            .map_err(|error| self.map_runtime_error(error))
    }

    pub(crate) async fn session_started(&self, info: &Arc<SessionAndChannel>) -> Result<()> {
        self.runtime
            .session_started(info.clone())
            .await
            .map_err(|error| self.map_runtime_error(error))
    }

    pub(crate) async fn session_ended(&self, info: &Arc<SessionAndChannel>) -> Result<()> {
        self.runtime
            .session_ended(info.clone())
            .await
            .map_err(|error| self.map_runtime_error(error))
    }

    pub(crate) async fn preauth_snapshot(&self) -> Result<Option<PreauthHashValue>> {
        self.runtime
            .preauth_snapshot()
            .await
            .map_err(|error| self.map_runtime_error(error))
    }

    pub(crate) async fn reset_preauth_to_negotiate(&self) -> Result<()> {
        self.runtime
            .reset_preauth_to_negotiate()
            .await
            .map_err(|error| self.map_runtime_error(error))
    }

    pub(crate) fn start_notify_channel(
        self: &Arc<Self>,
        sender: tokio::sync::mpsc::Sender<CommandResponse>,
    ) -> Result<()> {
        self.runtime
            .install_notifications(sender)
            .map_err(|error| self.map_runtime_error(error))
    }

    fn map_runtime_error(&self, error: RuntimeError) -> Error {
        let error = if matches!(error, RuntimeError::Closed | RuntimeError::OwnerTerminated) {
            self.runtime.shutdown_reason().unwrap_or(error)
        } else {
            error
        };
        map_runtime_error_value(error, self.timeout)
    }
}

fn map_runtime_error_value(error: RuntimeError, timeout: std::time::Duration) -> Error {
    match error {
        RuntimeError::Terminal(TerminalOutcome::Cancelled) => Error::Cancelled("runtime operation"),
        RuntimeError::Terminal(TerminalOutcome::TimedOut) => {
            Error::OperationTimeout(TimedOutTask::ReceiveNextMessage, timeout)
        }
        RuntimeError::Terminal(TerminalOutcome::OutcomeUnknown) => Error::OutcomeUnknown,
        RuntimeError::Terminal(TerminalOutcome::NetworkOutcomeUnknown(failure)) => {
            Error::NetworkOutcomeUnknown(failure)
        }
        RuntimeError::Network(NetworkFailure::TimedOut) => {
            Error::OperationTimeout(TimedOutTask::ReceiveNextMessage, timeout)
        }
        RuntimeError::Network(NetworkFailure::ConnectionLost) => Error::ConnectionStopped,
        RuntimeError::Network(NetworkFailure::SessionInvalidated) => Error::SessionInvalidated,
        RuntimeError::Transport("pump-panicked" | "generation-unhealthy") => {
            Error::RuntimeTerminated
        }
        RuntimeError::Transport(code) => Error::InvalidState(format!("transport failed: {code}")),
        RuntimeError::Terminal(TerminalOutcome::SessionInvalidated) => Error::SessionInvalidated,
        RuntimeError::AdmissionBackpressure => Error::Backpressure("admission"),
        RuntimeError::ControlBackpressure => Error::Backpressure("control"),
        RuntimeError::EventBackpressure => Error::Backpressure("event"),
        RuntimeError::Terminal(TerminalOutcome::GenerationLost) => Error::ConnectionStopped,
        error @ RuntimeError::ReadLengthExceeded { .. } => Error::InvalidMessage(error.to_string()),
        RuntimeError::Object(_) => Error::StaleObject,
        // A closed generation alone establishes no network failure. The instance mapper
        // resolves its published cause; a missing owner remains an internal fault.
        RuntimeError::Closed | RuntimeError::Terminal(TerminalOutcome::GenerationClosed) => {
            Error::ConnectionClosed
        }
        RuntimeError::OwnerTerminated | RuntimeError::PreparationWorkerFailed => {
            Error::RuntimeTerminated
        }
        other => Error::InvalidState(other.to_string()),
    }
}

impl fmt::Debug for GenerationRuntime {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GenerationRuntime")
            .field("generation", &self.generation)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod public_error_mapping_tests {
    use super::*;

    #[cfg(feature = "test-support")]
    #[tokio::test]
    async fn late_admission_keeps_the_actual_generation_shutdown_cause() {
        use smb_transport::test_support::ScriptedTransport;
        use std::io::ErrorKind;
        for (kind, expected) in [
            (ErrorKind::TimedOut, Some(NetworkFailure::TimedOut)),
            (
                ErrorKind::ConnectionReset,
                Some(NetworkFailure::ConnectionLost),
            ),
            (ErrorKind::PermissionDenied, None),
        ] {
            let (transport, control) = ScriptedTransport::new();
            control.fail_read_on(1, kind);
            let runtime = GenerationRuntime::start_generation_at(
                transport,
                Duration::from_secs(1),
                0,
                1,
                GenerationId::new(1),
            )
            .await
            .unwrap();
            runtime.exited().await;
            let error = runtime.preauth_snapshot().await.unwrap_err();
            assert_eq!(error.network_failure(), expected, "{kind:?}: {error:?}");
            assert!(!error.outcome_unknown());
        }
        let (transport, _) = ScriptedTransport::new();
        let runtime = GenerationRuntime::start_generation_at(
            transport,
            Duration::from_secs(1),
            0,
            1,
            GenerationId::new(1),
        )
        .await
        .unwrap();
        runtime.stop().await.unwrap();
        let error = runtime.preauth_snapshot().await.unwrap_err();
        assert!(matches!(error, Error::ConnectionClosed));
        assert_eq!(error.network_failure(), None);
    }

    #[test]
    fn runtime_terminal_categories_remain_typed_at_the_public_boundary() {
        let timeout = std::time::Duration::from_secs(1);
        assert!(matches!(
            map_runtime_error_value(
                RuntimeError::Terminal(TerminalOutcome::OutcomeUnknown),
                timeout,
            ),
            Error::OutcomeUnknown
        ));
        assert!(matches!(
            map_runtime_error_value(RuntimeError::AdmissionBackpressure, timeout),
            Error::Backpressure("admission")
        ));
        assert!(matches!(
            map_runtime_error_value(
                RuntimeError::Terminal(TerminalOutcome::GenerationLost),
                timeout,
            ),
            Error::ConnectionStopped
        ));
        let closed = map_runtime_error_value(RuntimeError::Closed, timeout);
        assert_eq!(closed.network_failure(), None);
        assert!(
            !closed.outcome_unknown(),
            "a rejected admission sent no request"
        );
        assert!(matches!(
            map_runtime_error_value(RuntimeError::OwnerTerminated, timeout),
            Error::RuntimeTerminated
        ));
    }
}
