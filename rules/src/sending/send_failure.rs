//! What an outgoing message is after its send failed.
//!
//! A send that got no answer — our own deadline, the connection broke, the client was stopped
//! under the call, the VEIL tunnel still coming up — failed on the path, not on the message: it is
//! queued, and the same ciphertext goes out again once there is a path. So are the gRPC statuses
//! that say the same (`DEADLINE_EXCEEDED`, `UNAVAILABLE`, `CANCELLED`).
//!
//! `RESOURCE_EXHAUSTED` waits too: on a send it is the limit on the address, thirty sealed sends a
//! minute shared by every device behind it, and says nothing about the message. Until 0.117.1 it
//! failed the message (todo 446). A refused send is not counted against the limit, so the queue's
//! own waits are enough.
//!
//! Any other answer is the server's about this message: it failed. iOS decided so (`SendFailure`, todo 165); Android marked
//! every failure failed, so a message lost to a dropped connection showed red where iOS showed it
//! waiting. A platform maps its own errors to `CallError`; the decision is here.

use crate::network::grpc::{
    CANCELLED, CallError, DEADLINE_EXCEEDED, RESOURCE_EXHAUSTED, UNAVAILABLE,
};

/// What the message is after the failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AfterSend {
    /// Waits for a path, or for the limit to pass; the same ciphertext is sent again.
    Queued,
    /// The send was refused; the person sees it did not go.
    Failed,
}

/// The message after `error`.
pub fn after(error: CallError) -> AfterSend {
    match error {
        CallError::NoAnswer => AfterSend::Queued,
        CallError::Status(CANCELLED | DEADLINE_EXCEEDED | RESOURCE_EXHAUSTED | UNAVAILABLE) => {
            AfterSend::Queued
        }
        CallError::Status(_) => AfterSend::Failed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mutations that redden it: fail on no answer; drop any of the three codes.
    #[test]
    fn no_answer_waits_for_a_path() {
        assert_eq!(after(CallError::NoAnswer), AfterSend::Queued);
        for code in [1, 4, 14] {
            assert_eq!(
                after(CallError::Status(code)),
                AfterSend::Queued,
                "code {code}"
            );
        }
    }

    /// The log of todo 446: a Mac's receipts spent the address's minute, and four messages typed
    /// after it, on the Mac and on the phone beside it, were failed for good.
    /// Mutation that reddens it: fail on code 8.
    #[test]
    fn a_rate_limit_is_waited_out() {
        assert_eq!(after(CallError::Status(8)), AfterSend::Queued);
    }

    /// Mutation that reddens it: queue every status — a refused message would wait forever.
    #[test]
    fn an_answer_about_the_message_fails_it() {
        for code in [2, 3, 5, 7, 9, 13, 16] {
            assert_eq!(
                after(CallError::Status(code)),
                AfterSend::Failed,
                "code {code}"
            );
        }
    }
}
