use crate::rule_state::{self, sending::intake};
use crate::uniffi_bindings::CryptoError;

use crate::rules_bindings::rule_bytes;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntakePublished {
    pub account_id: String,
    pub epoch: u64,
    pub key_id: String,
}

impl From<IntakePublished> for intake::Published {
    fn from(p: IntakePublished) -> Self {
        Self {
            account_id: p.account_id,
            epoch: p.epoch,
            key_id: p.key_id,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntakeOwnKeyNext {
    Use,
    Promote,
    Mint { above: u32 },
    Wait,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntakeCard {
    pub contact: String,
    pub delay_ms: u64,
}

pub fn intake_window(current: u64) -> Vec<u64> {
    intake::window(current)
}

pub fn intake_recheck_ms() -> u64 {
    intake::RECHECK_MS
}

pub fn intake_key_id(key: Vec<u8>) -> String {
    intake::key_id(&key)
}

pub fn intake_should_publish(last: Option<IntakePublished>, due: IntakePublished) -> bool {
    intake::should_publish(last.map(Into::into).as_ref(), &due.into())
}

pub fn intake_server_holds(
    last: Option<IntakePublished>,
    account_id: String,
    key_id: String,
    current: u64,
) -> bool {
    intake::server_holds(last.map(Into::into).as_ref(), &account_id, &key_id, current)
}

pub fn intake_published_to_bytes(published: IntakePublished) -> Result<Vec<u8>, CryptoError> {
    rule_bytes(
        "intake publish marker",
        rule_state::encode_intake_published(&published.into()),
    )
}

pub fn intake_published_from_bytes(kept: Vec<u8>) -> Option<IntakePublished> {
    rule_state::decode_intake_published(&kept).map(|p| IntakePublished {
        account_id: p.account_id,
        epoch: p.epoch,
        key_id: p.key_id,
    })
}

pub fn intake_refused_as_stale(current: u32, ours: u32) -> bool {
    intake::refused_as_stale(current, ours)
}

pub fn intake_own_key(
    held_generation: Option<u32>,
    server_generation: u32,
    server_has_live_tags: bool,
) -> IntakeOwnKeyNext {
    match intake::own_key(held_generation, server_generation, server_has_live_tags) {
        intake::OwnKey::Use => IntakeOwnKeyNext::Use,
        intake::OwnKey::Promote => IntakeOwnKeyNext::Promote,
        intake::OwnKey::Mint { above } => IntakeOwnKeyNext::Mint { above },
        intake::OwnKey::Wait => IntakeOwnKeyNext::Wait,
    }
}

pub fn intake_mint_above(held: Option<u32>, server: Option<u32>) -> u32 {
    intake::mint_above(held, server)
}

pub fn intake_re_mint_above(minted: u32, current: u32, already_re_minted: bool) -> Option<u32> {
    intake::re_mint_above(minted, current, already_re_minted)
}

pub fn intake_card_schedule(
    contacts: Vec<String>,
    dropped: String,
    blocked: Vec<String>,
    own_account: String,
    seed: Vec<u8>,
) -> Vec<IntakeCard> {
    intake::card_schedule(&contacts, &dropped, &blocked, &own_account, &seed)
        .into_iter()
        .map(|(contact, delay_ms)| IntakeCard { contact, delay_ms })
        .collect()
}

pub fn intake_verdict_suspends_key(verdict: i32) -> bool {
    intake::verdict_suspends_key(verdict)
}

pub fn intake_key_record_encode(state: crate::intake::IntakeKeyState) -> Vec<u8> {
    intake::encode_key_record(state.generation, &state.key)
}

pub fn intake_key_record_decode(kept: Vec<u8>) -> Option<crate::intake::IntakeKeyState> {
    intake::decode_key_record(&kept)
        .map(|(generation, key)| crate::intake::IntakeKeyState { generation, key })
}
