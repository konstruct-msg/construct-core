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
