use crate::rule_state::send_failure;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendFailureKind {
    NoAnswer,
    Status { code: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageAfterSendFailure {
    Queued,
    Failed,
}

impl From<SendFailureKind> for send_failure::SendError {
    fn from(failure: SendFailureKind) -> Self {
        match failure {
            SendFailureKind::NoAnswer => Self::NoAnswer,
            SendFailureKind::Status { code } => Self::Status(code),
        }
    }
}

pub fn after_send_failure(failure: SendFailureKind) -> MessageAfterSendFailure {
    match send_failure::after(failure.into()) {
        send_failure::AfterSend::Queued => MessageAfterSendFailure::Queued,
        send_failure::AfterSend::Failed => MessageAfterSendFailure::Failed,
    }
}
