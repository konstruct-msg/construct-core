use crate::rule_state::network::grpc::CallError;

/// A failed call, of a message or anything else: the UDL name is older than its other users.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendFailureKind {
    NoAnswer,
    Status { code: u32 },
}

impl From<SendFailureKind> for CallError {
    fn from(failure: SendFailureKind) -> Self {
        match failure {
            SendFailureKind::NoAnswer => Self::NoAnswer,
            SendFailureKind::Status { code } => Self::Status(code),
        }
    }
}
