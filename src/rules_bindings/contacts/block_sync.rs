use std::sync::Mutex;

use crate::rule_state::{self, contacts::block_sync};
use crate::uniffi_bindings::CryptoError;

use crate::rules_bindings::SendFailureKind;
use crate::rules_bindings::rule_bytes;

/// A wish waiting for the server (`construct_rules::contacts::block_sync`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockWish {
    pub account_id: String,
    pub blocked: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockSyncDisposition {
    Retry,
    Drop,
}

/// What becomes of a wish whose send failed with `failure`.
pub fn block_sync_disposition(failure: SendFailureKind) -> BlockSyncDisposition {
    match block_sync::disposition(failure.into()) {
        block_sync::Disposition::Retry => BlockSyncDisposition::Retry,
        block_sync::Disposition::Drop => BlockSyncDisposition::Drop,
    }
}

/// The wait after failed attempt `attempt` of a pass, or `None`: the pass ends.
pub fn block_sync_backoff_ms(attempt: u32) -> Option<i64> {
    block_sync::backoff_ms(attempt)
}

/// The block wishes waiting for the server, kept as CFE (`construct_rules::contacts::block_sync`).
pub struct BlockWishes {
    wishes: Mutex<block_sync::Wishes>,
}

impl Default for BlockWishes {
    fn default() -> Self {
        Self::new()
    }
}

impl BlockWishes {
    pub fn new() -> Self {
        Self {
            wishes: Mutex::new(block_sync::Wishes::default()),
        }
    }

    pub fn from_bytes(kept: Vec<u8>) -> Self {
        Self {
            wishes: Mutex::new(rule_state::decode_block_wishes(&kept)),
        }
    }

    fn wishes(&self) -> std::sync::MutexGuard<'_, block_sync::Wishes> {
        self.wishes.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn record(&self, account_id: String, blocked: bool, reason: Option<String>) {
        self.wishes()
            .record(&account_id, blocked, reason.as_deref());
    }

    /// The server answered for `sent`, or refused it for good.
    pub fn settled(&self, sent: BlockWish) {
        self.wishes().settled(
            &sent.account_id,
            &block_sync::Intent {
                blocked: sent.blocked,
                reason: sent.reason,
            },
        );
    }

    pub fn pending(&self) -> Vec<BlockWish> {
        self.wishes()
            .pending()
            .map(|(account, i)| BlockWish {
                account_id: account.to_owned(),
                blocked: i.blocked,
                reason: i.reason.clone(),
            })
            .collect()
    }

    pub fn is_empty(&self) -> bool {
        self.wishes().is_empty()
    }

    /// Of `server_blocked`, the accounts to show as blocked here; `blocked_here` are those
    /// already shown.
    pub fn to_adopt(&self, server_blocked: Vec<String>, blocked_here: Vec<String>) -> Vec<String> {
        let here: std::collections::HashSet<String> = blocked_here.into_iter().collect();
        self.wishes()
            .to_adopt(&server_blocked, |id| here.contains(id))
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        rule_bytes(
            "block wishes",
            rule_state::encode_block_wishes(&self.wishes()),
        )
    }
}
