//! Invites, contact cards and shared profiles over UniFFI (0.88). The formats are `invite`,
//! `contact_card` and `profile_share`; this file only converts.

pub use crate::contact_card::ContactCard;
pub use crate::invite::{Invite, InviteError, InviteUse};
pub use crate::profile_share::{AvatarAction, AvatarRef, ProfileAvatar, SharedProfile};

// ── Invites ──────────────────────────────────────────────────────────────────────────────────────

pub fn invite_decode(data: Vec<u8>) -> Result<Invite, InviteError> {
    crate::invite::decode(&data)
}

pub fn invite_parse(text: String) -> Result<Invite, InviteError> {
    crate::invite::parse(&text)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ttls_are_the_servers() {
        assert_eq!(invite_qr_ttl_seconds(), 300);
        assert_eq!(invite_link_ttl_seconds(), 43_200);
        assert_eq!(invite_effective_ttl(60), 60);
        assert_eq!(invite_effective_ttl(100_000), 43_200);
    }
}
