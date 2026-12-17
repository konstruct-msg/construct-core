use crate::rule_state::chat::message_order;

pub fn transcript_server_key(
    timestamp_ms: i64,
    sequence: u64,
    legacy_cursor: Option<String>,
) -> Option<String> {
    message_order::server(timestamp_ms, sequence, legacy_cursor.as_deref())
}

pub fn transcript_pending_key(composed_at_ms: i64, message_id: String) -> String {
    message_order::pending(composed_at_ms, &message_id)
}

pub fn transcript_pending_prefix() -> String {
    message_order::pending_prefix().to_owned()
}

pub fn transcript_local_key(timestamp_ms: i64, message_id: String) -> String {
    message_order::local(timestamp_ms, &message_id)
}

pub fn transcript_server_time_ms(key: String) -> Option<u64> {
    message_order::server_time_ms(&key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exported_keys_are_the_store_format() {
        assert_eq!(
            transcript_server_key(10, 9, None).as_deref(),
            Some("00000000000000000010-00000000000000000009")
        );
        assert_eq!(
            transcript_server_key(0, 3, Some("2000-9".into())).as_deref(),
            Some("00000000000000002000-00000000000000000009")
        );
        assert_eq!(
            transcript_pending_key(1_200, "AbC".into()),
            "99999999999999999999-99999999999999999999-00000000000000001200-abc"
        );
        assert_eq!(
            transcript_pending_prefix(),
            "99999999999999999999-99999999999999999999-"
        );
        assert_eq!(
            transcript_local_key(5, "AbC".into()),
            "00000000000000000005-00000000000000000000-abc"
        );
    }

    #[test]
    fn exported_server_time_reads_a_server_key_back() {
        let key = transcript_server_key(1_234, 7, None).unwrap();
        assert_eq!(transcript_server_time_ms(key), Some(1_234));
    }
}
