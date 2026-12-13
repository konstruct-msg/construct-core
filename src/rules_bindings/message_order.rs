use crate::rule_state::message_order;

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
