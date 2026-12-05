//! Invites, contact cards, shared profiles and account addresses over UniFFI (0.88). The formats
//! and rules are `invite`, `contact_card`, `profile_share` and `construct_rules::account_address`;
//! this file only converts.

use crate::rule_state::account_address;

pub use crate::contact_card::ContactCard;
pub use crate::invite::{Invite, InviteError};
pub use crate::profile_share::{AvatarAction, AvatarRef, ProfileAvatar, SharedProfile};

// ── Invites ──────────────────────────────────────────────────────────────────────────────────────

pub fn invite_decode(data: Vec<u8>) -> Result<Invite, InviteError> {
    crate::invite::decode(&data)
}

pub fn invite_parse(text: String) -> Result<Invite, InviteError> {
    crate::invite::parse(&text)
}

pub fn invite_draft(
    user_id: String,
    device_id: String,
    server: String,
    username: Option<String>,
    ttl: u32,
    addr: Vec<u8>,
    now_s: i64,
) -> Result<Invite, InviteError> {
    crate::invite::draft(
        &user_id,
        &device_id,
        &server,
        username.as_deref(),
        ttl,
        &addr,
        now_s,
    )
}

pub fn invite_canonical(invite: Invite) -> Result<String, InviteError> {
    invite.canonical()
}

pub fn invite_signed(
    draft: Invite,
    signature: Vec<u8>,
    verifying_key: Vec<u8>,
) -> Result<Invite, InviteError> {
    draft.signed(&signature, &verifying_key)
}

pub fn invite_encode(invite: Invite) -> Result<Vec<u8>, InviteError> {
    invite.encode()
}

pub fn invite_text(invite: Invite) -> Result<String, InviteError> {
    invite.text()
}

pub fn invite_link(invite: Invite) -> Result<String, InviteError> {
    invite.link()
}

pub fn invite_expires_at(invite: Invite) -> i64 {
    invite.expires_at()
}

pub fn invite_check_time(invite: Invite, now_s: i64) -> Result<(), InviteError> {
    invite.check_time(now_s)
}

pub fn invite_verify(
    invite: Invite,
    verifying_key: Vec<u8>,
    identity_public: Vec<u8>,
    now_s: i64,
) -> Result<(), InviteError> {
    invite.verify(&verifying_key, &identity_public, now_s)
}

pub fn invite_qr_ttl_seconds() -> u32 {
    crate::invite::QR_TTL_SECONDS
}

pub fn invite_link_ttl_seconds() -> u32 {
    crate::invite::LINK_TTL_SECONDS
}

/// How long an invite stated to live `ttl` seconds is worth: the server clamps it. For a record
/// that keeps the stated ttl and not the invite (iOS `InviteJournal`).
pub fn invite_effective_ttl(ttl: u32) -> u32 {
    crate::invite::effective_ttl(ttl)
}

// ── Contact card ─────────────────────────────────────────────────────────────────────────────────

pub fn contact_card_read(payload: Vec<u8>) -> Option<ContactCard> {
    ContactCard::read(&payload)
}

pub fn contact_card_encode(card: ContactCard) -> Vec<u8> {
    card.encode()
}

// ── Shared profile ───────────────────────────────────────────────────────────────────────────────

pub fn shared_profile_read(payload: Vec<u8>) -> Option<SharedProfile> {
    SharedProfile::read(&payload)
}

pub fn shared_profile_encode(profile: SharedProfile) -> Vec<u8> {
    profile.encode()
}

pub fn shared_profile_decision(
    profile: SharedProfile,
    held_edited_at_ms: i64,
) -> Option<AvatarAction> {
    profile.decision(held_edited_at_ms)
}

pub fn shared_profile_chosen_name(profile: SharedProfile, sender_id: String) -> Option<String> {
    profile.chosen_name(&sender_id)
}

pub fn avatar_ref_read(stored: Vec<u8>) -> Option<AvatarRef> {
    AvatarRef::read(&stored)
}

pub fn avatar_ref_encode(avatar: AvatarRef) -> Vec<u8> {
    avatar.encode()
}

// ── Account address ──────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnAddressVerdict {
    Absent,
    Confirmed,
    Foreign,
    Unconfirmed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressSource {
    Invite,
    Card,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressPin {
    Pinned,
    Unchanged,
    ConflictKept,
    ConflictReplaced,
}

pub fn account_address_wire(key: Vec<u8>) -> Option<String> {
    account_address::wire(&key)
}

pub fn account_address_recipient(account_id: String, address: Option<Vec<u8>>) -> String {
    account_address::recipient(&account_id, address.as_deref())
}

pub fn account_address_own_verdict(
    stored: Option<Vec<u8>>,
    server_fingerprint: Option<String>,
) -> OwnAddressVerdict {
    match account_address::own_verdict(stored.as_deref(), server_fingerprint.as_deref()) {
        account_address::OwnVerdict::Absent => OwnAddressVerdict::Absent,
        account_address::OwnVerdict::Confirmed => OwnAddressVerdict::Confirmed,
        account_address::OwnVerdict::Foreign => OwnAddressVerdict::Foreign,
        account_address::OwnVerdict::Unconfirmed => OwnAddressVerdict::Unconfirmed,
    }
}

pub fn account_address_pin(
    held: Option<Vec<u8>>,
    incoming: Vec<u8>,
    source: AddressSource,
) -> AddressPin {
    let source = match source {
        AddressSource::Invite => account_address::Source::Invite,
        AddressSource::Card => account_address::Source::Card,
    };
    match account_address::pin(held.as_deref(), &incoming, source) {
        account_address::Pin::Pinned => AddressPin::Pinned,
        account_address::Pin::Unchanged => AddressPin::Unchanged,
        account_address::Pin::ConflictKept => AddressPin::ConflictKept,
        account_address::Pin::ConflictReplaced => AddressPin::ConflictReplaced,
    }
}

pub fn address_pin_is_security_event(pin: AddressPin) -> bool {
    match pin {
        AddressPin::Pinned => account_address::Pin::Pinned,
        AddressPin::Unchanged => account_address::Pin::Unchanged,
        AddressPin::ConflictKept => account_address::Pin::ConflictKept,
        AddressPin::ConflictReplaced => account_address::Pin::ConflictReplaced,
    }
    .is_security_event()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The conversions are field for field; one wrong arm would swap two answers.
    #[test]
    fn every_verdict_and_pin_crosses_as_itself() {
        let key = vec![0x3d; 32];
        let fp = "3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d".to_string();
        assert_eq!(
            account_address_own_verdict(None, None),
            OwnAddressVerdict::Absent
        );
        assert_eq!(
            account_address_own_verdict(Some(key.clone()), Some(fp)),
            OwnAddressVerdict::Confirmed
        );
        assert_eq!(
            account_address_own_verdict(Some(key.clone()), Some("ff".repeat(16))),
            OwnAddressVerdict::Foreign
        );
        assert_eq!(
            account_address_own_verdict(Some(key.clone()), None),
            OwnAddressVerdict::Unconfirmed
        );
        let other = vec![1; 32];
        assert_eq!(
            account_address_pin(None, key.clone(), AddressSource::Card),
            AddressPin::Pinned
        );
        assert_eq!(
            account_address_pin(Some(key.clone()), key.clone(), AddressSource::Card),
            AddressPin::Unchanged
        );
        assert_eq!(
            account_address_pin(Some(key.clone()), other.clone(), AddressSource::Card),
            AddressPin::ConflictKept
        );
        assert_eq!(
            account_address_pin(Some(key), other, AddressSource::Invite),
            AddressPin::ConflictReplaced
        );
        assert!(address_pin_is_security_event(AddressPin::ConflictKept));
        assert!(address_pin_is_security_event(AddressPin::ConflictReplaced));
        assert!(!address_pin_is_security_event(AddressPin::Unchanged));
        assert!(!address_pin_is_security_event(AddressPin::Pinned));
    }

    #[test]
    fn the_ttls_are_the_servers() {
        assert_eq!(invite_qr_ttl_seconds(), 300);
        assert_eq!(invite_link_ttl_seconds(), 43_200);
        assert_eq!(invite_effective_ttl(60), 60);
        assert_eq!(invite_effective_ttl(100_000), 43_200);
    }
}
