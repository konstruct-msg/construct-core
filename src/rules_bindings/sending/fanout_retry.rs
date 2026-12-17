use std::sync::Mutex;

use crate::rule_state::{self, sending::fanout_retry};
use crate::uniffi_bindings::CryptoError;

use crate::rules_bindings::rule_bytes;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwedCopy {
    pub key: String,
    pub base_message_id: String,
    pub recipient_user_id: String,
    pub sender_user_id: String,
    pub owed_device_ids: Vec<String>,
    pub attempts: u32,
    pub next_attempt_at_ms: i64,
    pub created_at_ms: i64,
}

impl From<fanout_retry::Entry> for OwedCopy {
    fn from(e: fanout_retry::Entry) -> Self {
        Self {
            key: e.key(),
            base_message_id: e.base_message_id,
            recipient_user_id: e.recipient_user_id,
            sender_user_id: e.sender_user_id,
            owed_device_ids: e.owed_device_ids,
            attempts: e.attempts,
            next_attempt_at_ms: e.next_attempt_at_ms,
            created_at_ms: e.created_at_ms,
        }
    }
}

pub fn fanout_retry_max_attempts() -> u32 {
    fanout_retry::MAX_ATTEMPTS
}

pub fn fanout_retry_base_backoff_ms() -> i64 {
    fanout_retry::BASE_BACKOFF_MS
}

/// The owed copies (`construct_rules::sending::fanout_retry`).
pub struct FanoutRetryState {
    queue: Mutex<fanout_retry::Queue>,
}

impl Default for FanoutRetryState {
    fn default() -> Self {
        Self::new()
    }
}

impl FanoutRetryState {
    pub fn new() -> Self {
        Self {
            queue: Mutex::new(fanout_retry::Queue::default()),
        }
    }

    pub fn from_bytes(kept: Vec<u8>) -> Self {
        Self {
            queue: Mutex::new(rule_state::decode_fanout_retry(&kept)),
        }
    }

    /// `key` is derived, not read: an entry is named by its message and recipient.
    pub fn restore(entries: Vec<OwedCopy>) -> Self {
        let entries = entries
            .into_iter()
            .map(|c| fanout_retry::Entry {
                base_message_id: c.base_message_id,
                recipient_user_id: c.recipient_user_id,
                sender_user_id: c.sender_user_id,
                owed_device_ids: c.owed_device_ids,
                attempts: c.attempts,
                next_attempt_at_ms: c.next_attempt_at_ms,
                created_at_ms: c.created_at_ms,
            })
            .collect();
        Self {
            queue: Mutex::new(fanout_retry::Queue { entries }),
        }
    }

    fn queue(&self) -> std::sync::MutexGuard<'_, fanout_retry::Queue> {
        self.queue.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn enqueue(
        &self,
        base_message_id: String,
        recipient_user_id: String,
        sender_user_id: String,
        owed: Vec<String>,
        now_ms: i64,
    ) {
        self.queue().enqueue(
            &base_message_id,
            &recipient_user_id,
            &sender_user_id,
            owed,
            now_ms,
        );
    }

    pub fn record_attempt(&self, key: String, now_ms: i64) -> Option<OwedCopy> {
        self.queue().record_attempt(&key, now_ms).map(Into::into)
    }

    pub fn replace_owed(&self, key: String, owed: Vec<String>) {
        self.queue().replace_owed(&key, owed);
    }

    pub fn remove(&self, key: String) {
        self.queue().remove(&key);
    }

    pub fn remove_all(&self) {
        self.queue().remove_all();
    }

    pub fn due(&self, now_ms: i64) -> Vec<OwedCopy> {
        self.queue()
            .due(now_ms)
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn next_due(&self, now_ms: i64) -> Option<i64> {
        self.queue().next_due(now_ms)
    }

    pub fn all(&self) -> Vec<OwedCopy> {
        self.queue()
            .entries
            .clone()
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        rule_bytes(
            "fan-out retry queue",
            rule_state::encode_fanout_retry(&self.queue()),
        )
    }
}
