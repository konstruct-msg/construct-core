//! An account's address: its Ed25519 recovery public key. The server resolves it to the account
//! (`route_id = SHA-256(0x0001 ‖ key)`), so a message names its recipient by a key the recipient
//! chose instead of an id the server assigned (construct-docs
//! `decisions/invite-carries-the-account-address.md`).
//!
//! Our own address is derived from the recovery phrase on the device, never taken from the server:
//! a key the server handed us could name another account, and every contact we invite would write
//! to it and lose the message silently. A peer's comes from their signed invite, or from their
//! contact card over our session. Until 0.88 iOS and Android each carried these rules.

/// An Ed25519 public key.
pub const LEN: usize = 32;

/// How an address is written where a recipient is named (`SealedInner.recipient_user_id`); the
/// server's `UserId::parse` reads this form. `None` for a key that is not 32 bytes.
pub fn wire(key: &[u8]) -> Option<String> {
    (key.len() == LEN).then(|| format!("ed25519:{}", hex(key)))
}

/// What names `account_id` as a recipient: its address when known, the account id otherwise.
pub fn recipient(account_id: &str, address: Option<&[u8]>) -> String {
    address
        .and_then(wire)
        .unwrap_or_else(|| account_id.to_string())
}

/// Whether `key` is the one the server holds for this account, judged by the fingerprint
/// `GetRecoveryStatus` reports: the key's leading hex in spaced groups. Spacing and case are
/// ignored, and at least 16 bytes must match, so a cut-down fingerprint cannot stand for the key.
/// The server can make this answer "no", never "yes" for a key the phrase did not produce.
pub fn matches_fingerprint(key: &[u8], fingerprint: &str) -> bool {
    let digits: String = fingerprint
        .chars()
        .filter(|c| !c.is_whitespace())
        .flat_map(char::to_lowercase)
        .collect();
    digits.len() >= 32 && hex(key).starts_with(&digits)
}

/// What the server's fingerprint says about the address this device holds as its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnVerdict {
    /// Nothing stored.
    Absent,
    /// Stored, and the server's key for the account begins with it: put it on cards and invites.
    Confirmed,
    /// Stored, and the server names another key: it came from another account's phrase (a device
    /// that was once its own account). Delete it.
    Foreign,
    /// Stored, and the server reports no key to compare with: keep it, do not hand it out.
    Unconfirmed,
}

pub fn own_verdict(stored: Option<&[u8]>, server_fingerprint: Option<&str>) -> OwnVerdict {
    match (stored.filter(|k| k.len() == LEN), server_fingerprint) {
        (None, _) => OwnVerdict::Absent,
        (Some(_), None) => OwnVerdict::Unconfirmed,
        (Some(key), Some(f)) if matches_fingerprint(key, f) => OwnVerdict::Confirmed,
        (Some(_), Some(_)) => OwnVerdict::Foreign,
    }
}

/// Where a contact's address came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// Their signed invite, which the server checked against the account's recovery key.
    Invite,
    /// Their contact card: their device's word over our session.
    Card,
}

/// What happens to the address held for a contact when one arrives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pin {
    /// None was held: keep this one.
    Pinned,
    Unchanged,
    /// A different one from a card: the held one stays. A security event.
    ConflictKept,
    /// A different one from an invite, which outranks what was held. A security event.
    ConflictReplaced,
}

impl Pin {
    pub fn is_security_event(self) -> bool {
        matches!(self, Pin::ConflictKept | Pin::ConflictReplaced)
    }
}

/// An account's address never changes, so a different one is never an update.
pub fn pin(held: Option<&[u8]>, incoming: &[u8], source: Source) -> Pin {
    match held {
        None => Pin::Pinned,
        Some(held) if held == incoming => Pin::Unchanged,
        Some(_) if source == Source::Invite => Pin::ConflictReplaced,
        Some(_) => Pin::ConflictKept,
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; LEN] = [
        0x3d, 0x40, 0x17, 0xc3, 0xe8, 0x43, 0x89, 0x5a, 0x92, 0xb7, 0x0a, 0xa7, 0x4d, 0x1b, 0x7e,
        0xbc, 0x9c, 0x98, 0x2c, 0xcf, 0x2e, 0xc4, 0x96, 0x8c, 0xc0, 0xcd, 0x55, 0xf1, 0x2a, 0xf4,
        0x66, 0x0c,
    ];

    #[test]
    fn an_address_is_written_as_the_server_reads_it() {
        assert_eq!(
            wire(&KEY).as_deref(),
            Some("ed25519:3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
        );
        assert_eq!(wire(&KEY[..31]), None);
    }

    #[test]
    fn the_recipient_is_the_address_when_known() {
        let id = "14f28d31-5b2a-4c1e-9a3d-6f0e2b7c8d90";
        assert_eq!(recipient(id, Some(&KEY)), wire(&KEY).unwrap());
        assert_eq!(recipient(id, None), id);
        assert_eq!(
            recipient(id, Some(&KEY[..16])),
            id,
            "a short key is no address"
        );
    }

    #[test]
    fn a_fingerprint_must_cover_sixteen_bytes() {
        let full = "3d40 17c3 e843 895a 92b7 0aa7 4d1b 7ebc";
        assert!(matches_fingerprint(&KEY, full));
        assert!(matches_fingerprint(&KEY, &full.to_uppercase()));
        assert!(!matches_fingerprint(
            &KEY,
            "3d40 17c3 e843 895a 92b7 0aa7 4d1b 7eb"
        ));
        assert!(!matches_fingerprint(
            &KEY,
            "3d40 17c3 e843 895a 92b7 0aa7 4d1b 7ebd"
        ));
        assert!(!matches_fingerprint(&KEY, ""));
    }

    #[test]
    fn the_own_address_is_judged_by_the_server_fingerprint() {
        let good = "3d4017c3e843895a92b70aa74d1b7ebc";
        assert_eq!(own_verdict(None, Some(good)), OwnVerdict::Absent);
        assert_eq!(
            own_verdict(Some(&KEY[..31]), Some(good)),
            OwnVerdict::Absent
        );
        assert_eq!(own_verdict(Some(&KEY), None), OwnVerdict::Unconfirmed);
        assert_eq!(own_verdict(Some(&KEY), Some(good)), OwnVerdict::Confirmed);
        assert_eq!(
            own_verdict(Some(&KEY), Some("ffff17c3e843895a92b70aa74d1b7ebc")),
            OwnVerdict::Foreign
        );
    }

    #[test]
    fn a_different_address_is_never_an_update() {
        let other = [1u8; LEN];
        assert_eq!(pin(None, &KEY, Source::Card), Pin::Pinned);
        assert_eq!(pin(Some(&KEY), &KEY, Source::Card), Pin::Unchanged);
        assert_eq!(pin(Some(&KEY), &other, Source::Card), Pin::ConflictKept);
        assert_eq!(
            pin(Some(&KEY), &other, Source::Invite),
            Pin::ConflictReplaced
        );
        assert!(Pin::ConflictKept.is_security_event());
        assert!(Pin::ConflictReplaced.is_security_event());
        assert!(!Pin::Pinned.is_security_event());
        assert!(!Pin::Unchanged.is_security_event());
    }
}
