use std::sync::Mutex;

use crate::rule_state::{self, account::suspension};
use crate::rules_bindings::rule_bytes;
use crate::uniffi_bindings::CryptoError;

/// What a send is for (`construct_rules::account::suspension::Outgoing`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutgoingKind {
    Words,
    Call,
    TakeBack,
    Upkeep,
    OwnDevices,
}

impl From<OutgoingKind> for suspension::Outgoing {
    fn from(k: OutgoingKind) -> Self {
        match k {
            OutgoingKind::Words => Self::Words,
            OutgoingKind::Call => Self::Call,
            OutgoingKind::TakeBack => Self::TakeBack,
            OutgoingKind::Upkeep => Self::Upkeep,
            OutgoingKind::OwnDevices => Self::OwnDevices,
        }
    }
}

/// Whether the account is suspended (`construct_rules::account::suspension`).
#[derive(Default)]
pub struct AccountSuspension {
    state: Mutex<suspension::Suspension>,
}

impl AccountSuspension {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_bytes(kept: Vec<u8>) -> Self {
        Self {
            state: Mutex::new(rule_state::decode_suspension(&kept)),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, suspension::Suspension> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn refused(&self, status_code: u32, trailer: Option<String>) -> bool {
        self.state().refused(status_code, trailer.as_deref())
    }

    pub fn trust_level(&self, level: i32) -> bool {
        self.state().trust_level(level)
    }

    pub fn allows(&self, outgoing: OutgoingKind) -> bool {
        self.state().allows(outgoing.into())
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        rule_bytes(
            "account suspension",
            rule_state::encode_suspension(&self.state()),
        )
    }
}
