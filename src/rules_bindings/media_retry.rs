use crate::rule_state::media_retry;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaTransferDirection {
    Upload,
    Download,
}

pub fn media_retry_delays_ms(direction: MediaTransferDirection) -> Vec<u64> {
    let direction = match direction {
        MediaTransferDirection::Upload => media_retry::MediaTransferDirection::Upload,
        MediaTransferDirection::Download => media_retry::MediaTransferDirection::Download,
    };
    media_retry::delays_ms(direction).to_vec()
}

pub fn media_retryable_status(code: u32) -> bool {
    media_retry::retryable_status(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_exported_schedule_is_the_rules_own() {
        assert_eq!(
            media_retry_delays_ms(MediaTransferDirection::Upload),
            vec![3_000, 6_000]
        );
        assert_eq!(
            media_retry_delays_ms(MediaTransferDirection::Download),
            vec![3_000, 8_000, 15_000]
        );
    }

    #[test]
    fn the_exported_status_check_tells_retryable_from_final() {
        // gRPC UNAVAILABLE (14) is a dropped transfer; PERMISSION_DENIED (7) is final.
        assert!(media_retryable_status(14));
        assert!(!media_retryable_status(7));
    }
}
