use crate::rule_state::sending::send_failure;
use crate::rules_bindings::SendFailureKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageAfterSendFailure {
    Queued,
    Failed,
}

pub fn after_send_failure(failure: SendFailureKind) -> MessageAfterSendFailure {
    match send_failure::after(failure.into()) {
        send_failure::AfterSend::Queued => MessageAfterSendFailure::Queued,
        send_failure::AfterSend::Failed => MessageAfterSendFailure::Failed,
    }
}
