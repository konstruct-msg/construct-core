use std::sync::Mutex;

use crate::rule_state::{self, chat::read_sync};
use crate::uniffi_bindings::CryptoError;

use crate::rules_bindings::rule_bytes;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadBoundary {
    pub sent_at_ms: u64,
    pub message_id: String,
}

impl From<ReadBoundary> for read_sync::Boundary {
    fn from(b: ReadBoundary) -> Self {
        read_sync::Boundary::new(b.sent_at_ms, &b.message_id)
    }
}

impl From<read_sync::Boundary> for ReadBoundary {
    fn from(b: read_sync::Boundary) -> Self {
        Self {
            sent_at_ms: b.sent_at_ms,
            message_id: b.message_id,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadIncoming {
    pub message_id: String,
    pub at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartnerBoundary {
    pub partner: String,
    pub boundary: ReadBoundary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadMarkerOutcome {
    Apply,
    Ignore,
    Drop,
}

impl From<read_sync::Outcome> for ReadMarkerOutcome {
    fn from(o: read_sync::Outcome) -> Self {
        match o {
            read_sync::Outcome::Apply => Self::Apply,
            read_sync::Outcome::Ignore => Self::Ignore,
            read_sync::Outcome::Drop => Self::Drop,
        }
    }
}

pub fn read_boundary_is_later(a: ReadBoundary, b: ReadBoundary) -> bool {
    read_sync::is_later(&a.into(), &b.into())
}

pub fn read_boundary_covers(boundary: ReadBoundary, message: ReadBoundary) -> bool {
    read_sync::covers(&boundary.into(), &message.into())
}

pub fn read_unread_left(unread: u32, incoming: Vec<ReadIncoming>, boundary: ReadBoundary) -> u32 {
    let incoming: Vec<read_sync::Incoming> = incoming
        .into_iter()
        .map(|m| read_sync::Incoming {
            message_id: m.message_id,
            at_ms: m.at_ms,
        })
        .collect();
    read_sync::unread_left(unread, &incoming, &boundary.into())
}

/// Read sync's kept state (`construct_rules::chat::read_sync::State`).
pub struct ReadMarkerState {
    state: Mutex<read_sync::State>,
}

impl Default for ReadMarkerState {
    fn default() -> Self {
        Self::new()
    }
}

impl ReadMarkerState {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(read_sync::State::default()),
        }
    }

    pub fn from_bytes(kept: Vec<u8>) -> Self {
        Self {
            state: Mutex::new(rule_state::decode_read_sync(&kept)),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, read_sync::State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn boundary(&self, partner: String) -> Option<ReadBoundary> {
        self.state().boundary(&partner).cloned().map(Into::into)
    }

    pub fn advance(&self, partner: String, to: ReadBoundary) -> bool {
        self.state().advance(&partner, to.into())
    }

    pub fn covers(&self, partner: String, message: ReadBoundary) -> bool {
        self.state().covers(&partner, &message.into())
    }

    pub fn note_incoming(&self, partner: String, message: ReadBoundary) {
        self.state().note_incoming(&partner, message.into());
    }

    pub fn newest_incoming(&self, partner: String) -> Option<ReadBoundary> {
        self.state()
            .newest_incoming(&partner)
            .cloned()
            .map(Into::into)
    }

    pub fn note_read(&self, partner: String, boundary: ReadBoundary) -> bool {
        self.state().note_read(&partner, boundary.into())
    }

    pub fn apply_marker(
        &self,
        partner: String,
        marker: ReadBoundary,
        from_own_account: bool,
        own_account: String,
    ) -> ReadMarkerOutcome {
        self.state()
            .apply_marker(&partner, marker.into(), from_own_account, &own_account)
            .into()
    }

    pub fn take_pending(&self) -> Vec<PartnerBoundary> {
        self.state()
            .take_pending()
            .into_iter()
            .map(|(partner, b)| PartnerBoundary {
                partner,
                boundary: b.into(),
            })
            .collect()
    }

    pub fn return_pending(&self, unsent: Vec<PartnerBoundary>) {
        self.state().return_pending(
            unsent
                .into_iter()
                .map(|p| (p.partner.to_lowercase(), p.boundary.into()))
                .collect(),
        );
    }

    pub fn has_pending(&self) -> bool {
        self.state().has_pending()
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        rule_bytes("read sync", rule_state::encode_read_sync(&self.state()))
    }
}
