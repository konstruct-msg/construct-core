use std::sync::Mutex;

use crate::rule_state::{self, receiving::owed_receipts};
use crate::rules_bindings::rule_bytes;
use crate::uniffi_bindings::CryptoError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwedReceipt {
    pub id: u64,
    pub peer_id: String,
    pub message_ids: Vec<String>,
    pub only_devices: Vec<String>,
}

impl From<owed_receipts::Receipt> for OwedReceipt {
    fn from(r: owed_receipts::Receipt) -> Self {
        Self {
            id: r.id,
            peer_id: r.peer_id,
            message_ids: r.message_ids,
            only_devices: r.only_devices,
        }
    }
}

/// The delivery receipts this device owes (`construct_rules::receiving::owed_receipts`).
pub struct OwedReceiptsState {
    owed: Mutex<owed_receipts::OwedReceipts>,
}

impl Default for OwedReceiptsState {
    fn default() -> Self {
        Self::new()
    }
}

impl OwedReceiptsState {
    pub fn new() -> Self {
        Self {
            owed: Mutex::new(owed_receipts::OwedReceipts::default()),
        }
    }

    pub fn from_bytes(kept: Vec<u8>) -> Self {
        Self {
            owed: Mutex::new(rule_state::decode_owed_receipts(&kept)),
        }
    }

    fn owed(&self) -> std::sync::MutexGuard<'_, owed_receipts::OwedReceipts> {
        self.owed.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn owe(&self, peer_id: String, message_id: String, now_ms: i64) -> bool {
        self.owed().owe(&peer_id, &message_id, now_ms)
    }

    pub fn take_due(&self, now_ms: i64, grid_phase_ms: Option<i64>) -> Vec<OwedReceipt> {
        let due = self.owed().take_due(now_ms, grid_phase_ms);
        due.into_iter().map(Into::into).collect()
    }

    pub fn take_for(&self, peer_id: String, now_ms: i64) -> Vec<OwedReceipt> {
        let beside = self.owed().take_for(&peer_id, now_ms);
        beside.into_iter().map(Into::into).collect()
    }

    pub fn settled(&self, id: u64, missed_devices: Vec<String>) {
        self.owed().settled(id, missed_devices);
    }

    pub fn next_due(&self, now_ms: i64, grid_phase_ms: Option<i64>) -> Option<i64> {
        self.owed().next_due(now_ms, grid_phase_ms)
    }

    pub fn is_empty(&self) -> bool {
        self.owed().is_empty()
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        rule_bytes(
            "owed receipts",
            rule_state::encode_owed_receipts(&self.owed()),
        )
    }
}
