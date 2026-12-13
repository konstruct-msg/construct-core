use super::error::CryptoError;

// What a sealed envelope carries instead of a Privacy Pass token when the recipient has
// vouched for the sender. See `crate::intake` and
// construct-docs/decisions/contact-traffic-is-vouched-not-purchased.md.

/// A fresh 32-byte `intake_key` for this account.
///
/// One per account. Every device of the account must end up holding *this* key rather than
/// generating its own, or half the account's contacts would present a credential the server does
/// not recognise.
pub fn generate_intake_key() -> Vec<u8> {
    crate::intake::generate_intake_key()
}

/// The intake epoch containing `unix_seconds` (one UTC day per epoch).
///
/// Exported rather than left as `t / 86400` on each platform because the epoch is half of what the
/// tag is bound to: a client computing yesterday's epoch attaches a tag the server will not match,
/// and the only symptom is a token charged where none was owed.
pub fn intake_epoch(unix_seconds: u64) -> u64 {
    crate::intake::intake_epoch(unix_seconds)
}

/// The intake tag for one recipient account and one epoch.
///
/// The recipient calls this with its own account id to publish the tag; a sender calls it with the
/// recipient's account id to attach one. Same function both ways — that symmetry is what makes the
/// credential per-recipient rather than per-pair.
///
/// Throws `InvalidKeyData` when `intake_key` is not 32 bytes or the account id is empty. Both are
/// conditions HMAC itself would accept silently, producing a tag that simply never matches.
pub fn intake_tag(
    intake_key: Vec<u8>,
    recipient_account_id: String,
    epoch: u64,
) -> Result<Vec<u8>, CryptoError> {
    crate::intake::intake_tag(&intake_key, &recipient_account_id, epoch)
        .map_err(|_| CryptoError::InvalidKeyData)
}

pub use crate::intake::{IntakeKeyState, IntakeOffer};

/// A new intake key one generation above `above_generation`.
///
/// Throws `InvalidKeyData` only at `u32::MAX`, which no account reaches.
pub fn intake_mint(above_generation: u32) -> Result<IntakeKeyState, CryptoError> {
    crate::intake::intake_mint(above_generation).map_err(|_| CryptoError::InvalidKeyData)
}

/// Whether an offered key replaces the held one: only a higher generation does.
///
/// Throws `InvalidKeyData` when the offered key is not 32 bytes — a malformed card.
pub fn intake_offer(
    held: Option<IntakeKeyState>,
    offered: IntakeKeyState,
) -> Result<IntakeOffer, CryptoError> {
    crate::intake::intake_offer(held.as_ref(), &offered).map_err(|_| CryptoError::InvalidKeyData)
}
