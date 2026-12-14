//! Typed domain-to-runtime operations for one connection generation.
//!
//! These types deliberately describe protocol intent rather than the old
//! send/receive pairing. Message identity, credit accounting, wire sealing,
//! response correlation, and terminal publication remain runtime concerns.

use crate::{
    clock::RequestDeadline,
    command::{CommandRequest, CommandResponse},
};
use bytes::Bytes;
use smb_msg::{Command, RequestContent, Status};
use std::cmp::max;

const CREDIT_BYTES: u32 = 65_536;

use super::ObjectToken;
use super::reducer::RequestKey;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum ReplayPolicy {
    #[default]
    NeverReplay,
    ReplayIfUncommitted,
    IdempotentReplay,
    DurableReconnectOnly,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RecoveryDecision {
    FailWithoutReplay,
    Replay,
    DurableReconnect,
    OutcomeUnknown,
}

impl ReplayPolicy {
    pub(crate) const fn decide(
        self,
        wire_committed: bool,
        durable_resource: bool,
    ) -> RecoveryDecision {
        match self {
            Self::NeverReplay if wire_committed => RecoveryDecision::OutcomeUnknown,
            Self::NeverReplay => RecoveryDecision::FailWithoutReplay,
            Self::ReplayIfUncommitted if wire_committed => RecoveryDecision::OutcomeUnknown,
            Self::ReplayIfUncommitted => RecoveryDecision::Replay,
            Self::IdempotentReplay => RecoveryDecision::Replay,
            Self::DurableReconnectOnly if durable_resource => RecoveryDecision::DurableReconnect,
            Self::DurableReconnectOnly if wire_committed => RecoveryDecision::OutcomeUnknown,
            Self::DurableReconnectOnly => RecoveryDecision::FailWithoutReplay,
        }
    }
}

/// Response contract sealed at operation construction. `AnyStatus` exists for
/// the temporary send/receive facade: the owner still validates command,
/// direction, framing, transforms, and correlation, while the facade applies
/// its caller-supplied status set when it awaits the result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ResponsePolicy {
    command: Command,
    statuses: AcceptedStatuses,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum AcceptedStatuses {
    Any,
    OneOf(Box<[Status]>),
}

impl ResponsePolicy {
    pub(crate) fn one_of(
        command: Command,
        statuses: impl IntoIterator<Item = Status>,
    ) -> Result<Self, OperationContractError> {
        let statuses = statuses.into_iter().collect::<Box<[_]>>();
        if statuses.is_empty() {
            return Err(OperationContractError::EmptyStatusPolicy { command });
        }
        Ok(Self {
            command,
            statuses: AcceptedStatuses::OneOf(statuses),
        })
    }

    pub(crate) const fn any(command: Command) -> Self {
        Self {
            command,
            statuses: AcceptedStatuses::Any,
        }
    }

    pub(crate) const fn wire_command(&self) -> Command {
        self.command
    }

    pub(crate) fn accepts_status(&self, status: Status) -> bool {
        self.accepts_wire_status(Some(status))
    }

    /// Whether a response carrying `status` satisfies this policy, where `None` is a code the
    /// `Status` enum does not model yet.
    ///
    /// `Any` accepts `None`, because "any" has to include the codes the enum has not caught up
    /// with. Rejecting them does not surface a better error: an inadmissible status ends the
    /// whole connection generation, so a server refusing one request with an unmodelled
    /// NTSTATUS would take every other operation down with it. A `OneOf` policy cannot match
    /// what it cannot name, so it still rejects.
    pub(crate) fn accepts_wire_status(&self, status: Option<Status>) -> bool {
        match (&self.statuses, status) {
            (AcceptedStatuses::Any, _) => true,
            (AcceptedStatuses::OneOf(statuses), Some(status)) => statuses.contains(&status),
            (AcceptedStatuses::OneOf(_), None) => false,
        }
    }
}

/// An owned operation submitted by the domain layer. The runtime stamps its
/// owner-allocated MessageId before the wire pipeline seals the request.
#[derive(Debug)]
pub(crate) struct TypedOperation {
    response: ResponsePolicy,
    outgoing: CommandRequest,
    dependency: Option<ObjectToken>,
    replay: ReplayPolicy,
    request_deadline: Option<RequestDeadline>,
}

impl TypedOperation {
    pub(crate) fn new(
        outgoing: CommandRequest,
        response: ResponsePolicy,
    ) -> Result<Self, OperationContractError> {
        let actual = outgoing.message.content.associated_cmd();
        let expected = response.wire_command();
        if actual != expected {
            return Err(OperationContractError::CommandMismatch { expected, actual });
        }
        Ok(Self {
            response,
            outgoing,
            dependency: None,
            replay: ReplayPolicy::NeverReplay,
            request_deadline: None,
        })
    }

    pub(crate) fn any_status(outgoing: CommandRequest) -> Self {
        let command = outgoing.message.content.associated_cmd();
        Self {
            response: ResponsePolicy::any(command),
            outgoing,
            dependency: None,
            replay: ReplayPolicy::NeverReplay,
            request_deadline: None,
        }
    }

    pub(crate) fn with_dependency(mut self, dependency: ObjectToken) -> Self {
        self.dependency = Some(dependency);
        self
    }

    pub(crate) const fn dependency(&self) -> Option<ObjectToken> {
        self.dependency
    }

    pub(crate) fn with_replay_policy(mut self, replay: ReplayPolicy) -> Self {
        self.replay = replay;
        self
    }

    pub(crate) const fn replay_policy(&self) -> ReplayPolicy {
        self.replay
    }

    pub(crate) fn with_request_deadline(mut self, deadline: Option<RequestDeadline>) -> Self {
        self.request_deadline = deadline;
        self
    }

    pub(crate) fn request_deadline(&self) -> Option<&RequestDeadline> {
        self.request_deadline.as_ref()
    }

    pub(crate) fn response_policy(&self) -> &ResponsePolicy {
        &self.response
    }

    pub(crate) fn payload_bytes(&self) -> u64 {
        self.outgoing
            .additional_data
            .as_ref()
            .map_or(0, |payload| payload.len() as u64)
    }

    /// Compute the SMB2 credit charge from protocol intent. The caller does
    /// not supply accounting data; the generation owner applies negotiated
    /// Large MTU policy before admission.
    pub(crate) fn credit_charge(&self, large_mtu: bool) -> Result<u16, OperationContractError> {
        if !large_mtu {
            return Ok(1);
        }
        let command = self.response.wire_command();
        let charged = matches!(
            command,
            Command::Read | Command::Write | Command::Ioctl | Command::QueryDirectory
        );
        if !charged {
            return Ok(1);
        }
        let request = self.outgoing.message.content.req_payload_size();
        let response = self.outgoing.message.content.expected_resp_size();
        let units = 1 + (max(request, response).saturating_sub(1) / CREDIT_BYTES);
        units
            .try_into()
            .map_err(|_| OperationContractError::CreditChargeOverflow { command })
    }

    /// Only the deadline-aware positioned API permits returning a shorter
    /// chunk on purpose. Its caller can resume at the confirmed byte count.
    pub(crate) fn cap_positioned_io(&mut self, credits: u16) -> bool {
        if self.request_deadline.is_none() || credits == 0 {
            return false;
        }
        let max_len = u32::from(credits) * CREDIT_BYTES;
        match (
            &mut self.outgoing.message.content,
            &mut self.outgoing.additional_data,
        ) {
            (RequestContent::Read(request), _) if request.minimum_count <= max_len => {
                request.length = request.length.min(max_len);
            }
            (RequestContent::Write(request), Some(bytes)) => {
                request.length = request.length.min(max_len);
                bytes.truncate(request.length as usize);
            }
            _ => return false,
        }
        true
    }

    pub(crate) fn io_length(&self) -> Option<u32> {
        match &self.outgoing.message.content {
            RequestContent::Read(request) => Some(request.length),
            RequestContent::Write(request) => Some(request.length),
            _ => None,
        }
    }

    pub(crate) fn into_outgoing(self) -> CommandRequest {
        self.outgoing
    }

    pub(crate) fn validate_response(
        &self,
        command: Command,
        status: Status,
    ) -> Result<(), OperationContractError> {
        let expected = self.response.wire_command();
        if command != expected {
            return Err(OperationContractError::CommandMismatch {
                expected,
                actual: command,
            });
        }
        if !self.response.accepts_status(status) {
            return Err(OperationContractError::UnexpectedStatus { command, status });
        }
        Ok(())
    }
}

/// Successful typed exchange. Raw request bytes are retained only when the
/// operation asks for them (currently negotiation/preauth evidence).
#[derive(Debug)]
pub(crate) struct OperationResult {
    pub(crate) key: RequestKey,
    pub(crate) response: CommandResponse,
    pub(crate) request_raw: Option<Bytes>,
}

impl OperationResult {
    pub(crate) fn into_incoming(self) -> CommandResponse {
        self.response
    }
}

#[derive(Clone, Debug)]
pub(crate) struct OperationSubmission {
    pub(crate) key: RequestKey,
    pub(crate) request_raw: Option<Bytes>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub(crate) enum OperationContractError {
    #[error("typed operation expected {expected:?}, got {actual:?}")]
    CommandMismatch { expected: Command, actual: Command },
    #[error("typed operation {command:?} rejected response status {status:?}")]
    UnexpectedStatus { command: Command, status: Status },
    #[error("typed operation {command:?} requires at least one accepted status")]
    EmptyStatusPolicy { command: Command },
    #[error("typed operation {command:?} credit charge overflows SMB2 header")]
    CreditChargeOverflow { command: Command },
}

#[cfg(test)]
mod tests {
    use super::*;
    use smb_msg::{CancelRequest, RequestContent};

    #[test]
    fn constructor_rejects_a_command_mismatch() {
        let outgoing = CommandRequest::new(RequestContent::Cancel(CancelRequest::default()));
        let error = TypedOperation::new(
            outgoing,
            ResponsePolicy::one_of(Command::Negotiate, [Status::Success]).unwrap(),
        )
        .expect_err("mismatched command must be rejected before admission");
        assert_eq!(
            error,
            OperationContractError::CommandMismatch {
                expected: Command::Negotiate,
                actual: Command::Cancel,
            }
        );
    }

    #[test]
    fn negotiate_accepts_only_success() {
        let policy = ResponsePolicy::one_of(Command::Negotiate, [Status::Success]).unwrap();
        assert_eq!(policy.wire_command(), Command::Negotiate);
        assert!(policy.accepts_status(Status::Success));
        assert!(!policy.accepts_status(Status::MoreProcessingRequired));
    }

    #[test]
    fn session_setup_accepts_intermediate_and_final_status() {
        let policy = ResponsePolicy::one_of(
            Command::SessionSetup,
            [Status::MoreProcessingRequired, Status::Success],
        )
        .unwrap();
        assert_eq!(policy.wire_command(), Command::SessionSetup);
        assert!(policy.accepts_status(Status::MoreProcessingRequired));
        assert!(policy.accepts_status(Status::Success));
        assert!(!policy.accepts_status(Status::AccessDenied));
    }

    /// A server may answer with an NTSTATUS this crate has not modelled yet. Under an `Any`
    /// policy that must still be a valid answer: an inadmissible status ends the connection
    /// generation, so refusing one request would take every other operation down with it.
    /// Reproduced against ONTAP, which refuses a guest `SESSION_SETUP` with `0xC0000466`,
    /// a code the enum does not name; the whole connection died instead of the logon failing.
    #[test]
    fn an_any_policy_admits_a_status_the_enum_does_not_model() {
        let policy = ResponsePolicy::any(Command::SessionSetup);
        assert!(
            policy.accepts_wire_status(None),
            "\"any\" has to include the codes the Status enum has not caught up with"
        );
        assert!(policy.accepts_wire_status(Some(Status::Success)));
    }

    /// The other half of the rule: a policy that names its statuses cannot match one it is
    /// unable to name, so an unmodelled code stays inadmissible there.
    #[test]
    fn a_one_of_policy_rejects_a_status_it_cannot_name() {
        let policy = ResponsePolicy::one_of(Command::Negotiate, [Status::Success]).unwrap();
        assert!(!policy.accepts_wire_status(None));
        assert!(policy.accepts_wire_status(Some(Status::Success)));
    }

    #[test]
    fn any_status_policy_supports_every_request_command_without_a_second_seam() {
        let operation = TypedOperation::any_status(CommandRequest::new(RequestContent::Cancel(
            CancelRequest::default(),
        )));
        assert_eq!(operation.response_policy().wire_command(), Command::Cancel);
        assert!(operation.response_policy().accepts_status(Status::Success));
        assert!(
            operation
                .response_policy()
                .accepts_status(Status::AccessDenied)
        );
    }

    #[test]
    fn replay_policy_distinguishes_commitment_and_durable_proof() {
        assert_eq!(
            ReplayPolicy::NeverReplay.decide(false, false),
            RecoveryDecision::FailWithoutReplay
        );
        assert_eq!(
            ReplayPolicy::NeverReplay.decide(true, false),
            RecoveryDecision::OutcomeUnknown
        );
        assert_eq!(
            ReplayPolicy::ReplayIfUncommitted.decide(false, false),
            RecoveryDecision::Replay
        );
        assert_eq!(
            ReplayPolicy::ReplayIfUncommitted.decide(true, false),
            RecoveryDecision::OutcomeUnknown
        );
        assert_eq!(
            ReplayPolicy::IdempotentReplay.decide(true, false),
            RecoveryDecision::Replay
        );
        assert_eq!(
            ReplayPolicy::DurableReconnectOnly.decide(false, true),
            RecoveryDecision::DurableReconnect
        );
        assert_eq!(
            ReplayPolicy::DurableReconnectOnly.decide(true, false),
            RecoveryDecision::OutcomeUnknown
        );
    }

    #[test]
    fn typed_operation_defaults_to_never_replay() {
        let operation = TypedOperation::any_status(CommandRequest::new(RequestContent::Cancel(
            CancelRequest::default(),
        )));
        assert_eq!(operation.replay_policy(), ReplayPolicy::NeverReplay);
        let operation = operation.with_replay_policy(ReplayPolicy::IdempotentReplay);
        assert_eq!(operation.replay_policy(), ReplayPolicy::IdempotentReplay);
    }

    #[test]
    fn owner_derives_multi_credit_charge_from_operation_shape() {
        use smb_msg::{ReadRequest, RequestContent};

        let request = ReadRequest {
            flags: Default::default(),
            length: 1024 * 1024,
            offset: 0,
            file_id: Default::default(),
            minimum_count: 1,
        };
        let operation =
            TypedOperation::any_status(CommandRequest::new(RequestContent::Read(request)));
        assert_eq!(operation.credit_charge(false).unwrap(), 1);
        assert_eq!(operation.credit_charge(true).unwrap(), 16);
    }
}

#[cfg(test)]
mod positioned_io_chunk_tests {
    use super::*;
    use smb_msg::{FileId, WriteFlags, WriteRequest};
    use std::time::{Duration, Instant};

    #[test]
    fn fragment_cap_shortens_write_header_and_payload_together() {
        let bytes = Bytes::from(vec![7; 8 * CREDIT_BYTES as usize]);
        let request = WriteRequest::new(42, FileId::EMPTY, WriteFlags::new(), bytes.len() as u32);
        let outgoing =
            CommandRequest::new(RequestContent::Write(request)).with_additional_data(bytes.clone());
        let mut operation = TypedOperation::any_status(outgoing);
        assert!(!operation.cap_positioned_io(6));
        let mut operation = operation.with_request_deadline(Some(RequestDeadline::new(
            Instant::now() + Duration::from_secs(5),
        )));
        assert!(operation.cap_positioned_io(6));
        assert_eq!(operation.credit_charge(true).unwrap(), 6);
        let outgoing = operation.into_outgoing();
        let RequestContent::Write(write) = outgoing.message.content else {
            panic!("expected a WRITE");
        };
        assert_eq!(write.offset, 42);
        assert_eq!(write.length, 6 * CREDIT_BYTES);
        let shortened = outgoing.additional_data.unwrap();
        assert_eq!(shortened.len(), write.length as usize);
        assert_eq!(shortened.as_ptr(), bytes.as_ptr());
    }
}
