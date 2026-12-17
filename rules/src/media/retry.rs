//! The existing mobile retry schedule and gRPC outcomes for media. Socket work, clocks,
//! transport-local failures and tunnel waiting are still the platform's.

use crate::network::grpc::{CANCELLED, DEADLINE_EXCEEDED, UNAVAILABLE, UNKNOWN};

/// How the ciphertext travels relative to this client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaTransferDirection {
    Upload,
    Download,
}

/// Waits before retries, in milliseconds. There is no wait before the first attempt.
/// A download has a longer schedule: it can take around 40 seconds to report a broken path.
pub fn delays_ms(direction: MediaTransferDirection) -> &'static [u64] {
    match direction {
        MediaTransferDirection::Upload => &[3_000, 6_000],
        MediaTransferDirection::Download => &[3_000, 8_000, 15_000],
    }
}

/// Whether an RPC failure is eligible for another attempt within the schedule.
/// UNKNOWN is retried on media because grpc-swift uses it when the transport restarts
/// mid-stream; it is not a retryable status for sending a chat message.
pub fn retryable_status(code: u32) -> bool {
    matches!(code, CANCELLED | UNKNOWN | DEADLINE_EXCEEDED | UNAVAILABLE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upload_and_download_keep_their_existing_retry_budgets() {
        assert_eq!(delays_ms(MediaTransferDirection::Upload), &[3_000, 6_000]);
        assert_eq!(
            delays_ms(MediaTransferDirection::Download),
            &[3_000, 8_000, 15_000]
        );
    }

    #[test]
    fn only_the_four_transient_grpc_statuses_retry_media() {
        let eligible: Vec<_> = (0..=16).filter(|&code| retryable_status(code)).collect();
        assert_eq!(eligible, [1, 2, 4, 14]);
        assert!(!retryable_status(u32::MAX));
    }
}
