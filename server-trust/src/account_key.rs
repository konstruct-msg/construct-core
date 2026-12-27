//! The bytes that tie an account's key, its devices and its recovery phrase together: one format
//! for the clients that sign and check, and the server that stores what they signed.
//!
//! ```text
//! device     = "konstruct/v1/account-device" ‖ lp(account_id) ‖ BE32(generation)
//!              ‖ identity X25519 (32) ‖ verifying Ed25519 (32) ‖ hybrid public (1984)
//!              signed by the account key: this device is mine
//! membership = "konstruct/v1/device-account" ‖ lp(account_id) ‖ BE32(generation)
//!              ‖ fingerprint(account key) (32) ‖ device_id (16)
//!              signed by the device's hybrid key: this is my account
//! root       = "konstruct/v1/account-root" ‖ lp(account_id) ‖ BE32(generation)
//!              ‖ account key (1984)
//!              signed by the recovery key: this key belongs to this address
//!
//! fingerprint(account key) = SHA-256("konstruct/v1/account-key" ‖ account key)
//! ```
//!
//! `device` alone proves nothing: a device's public keys are the server's to read, so a key the
//! server made could sign a real phone and a device of its own beside it. `membership` is what it
//! cannot make.
//!
//! None of the three has a date: they hold until the generation moves on.
//!
//! Decision: `construct-docs/decisions/the-account-key-is-made-passed-and-replaced.md`.

use sha2::{Digest, Sha256};

use crate::{HYBRID_PUBLIC_KEY_LEN, Malformed, put_lp};

const DEVICE_LABEL: &[u8] = b"konstruct/v1/account-device";
const MEMBERSHIP_LABEL: &[u8] = b"konstruct/v1/device-account";
const ROOT_LABEL: &[u8] = b"konstruct/v1/account-root";
const FINGERPRINT_LABEL: &[u8] = b"konstruct/v1/account-key";

/// The generation of an account's first key. There is no generation 0.
pub const FIRST_GENERATION: u32 = 1;

/// What a contact keeps of an account key.
pub type Fingerprint = [u8; 32];

pub fn fingerprint(account_key: &[u8]) -> Fingerprint {
    Sha256::new()
        .chain_update(FINGERPRINT_LABEL)
        .chain_update(account_key)
        .finalize()
        .into()
}

/// What the account key signs for a device of the account.
pub fn device_signable(
    account_id: &str,
    generation: u32,
    identity_public: &[u8; 32],
    verifying_key: &[u8; 32],
    hybrid_public: &[u8],
) -> Result<Vec<u8>, Malformed> {
    let mut m = opening(DEVICE_LABEL, account_id, generation)?;
    m.extend_from_slice(identity_public);
    m.extend_from_slice(verifying_key);
    put_hybrid(&mut m, hybrid_public)?;
    Ok(m)
}

/// What a device signs for the account key it holds.
pub fn membership_signable(
    account_id: &str,
    generation: u32,
    account_key: &Fingerprint,
    device_id: &[u8; 16],
) -> Result<Vec<u8>, Malformed> {
    let mut m = opening(MEMBERSHIP_LABEL, account_id, generation)?;
    m.extend_from_slice(account_key);
    m.extend_from_slice(device_id);
    Ok(m)
}

/// What the recovery key signs for the account key.
pub fn root_signable(
    account_id: &str,
    generation: u32,
    account_key: &[u8],
) -> Result<Vec<u8>, Malformed> {
    let mut m = opening(ROOT_LABEL, account_id, generation)?;
    put_hybrid(&mut m, account_key)?;
    Ok(m)
}

fn opening(label: &[u8], account_id: &str, generation: u32) -> Result<Vec<u8>, Malformed> {
    if account_id.is_empty() || generation < FIRST_GENERATION {
        return Err(Malformed);
    }
    let mut m =
        Vec::with_capacity(label.len() + 2 + account_id.len() + 4 + 64 + HYBRID_PUBLIC_KEY_LEN);
    m.extend_from_slice(label);
    put_lp(&mut m, account_id.as_bytes())?;
    m.extend_from_slice(&generation.to_be_bytes());
    Ok(m)
}

fn put_hybrid(m: &mut Vec<u8>, key: &[u8]) -> Result<(), Malformed> {
    if key.len() != HYBRID_PUBLIC_KEY_LEN {
        return Err(Malformed);
    }
    m.extend_from_slice(key);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: &str = "14f28d31-0000-4000-8000-000000000001";

    fn key(first: u8) -> Vec<u8> {
        (0..HYBRID_PUBLIC_KEY_LEN)
            .map(|i| first.wrapping_add(i as u8))
            .collect()
    }

    /// Conformance anchor, rebuilt from the prose above outside this crate (Python, `hashlib`): a
    /// server and a client of different revisions must sign the same bytes.
    #[test]
    fn the_signed_bytes_are_pinned() {
        let hash = |bytes: &[u8]| hex::encode(Sha256::digest(bytes));
        let device = device_signable(ACCOUNT, 1, &[1; 32], &[2; 32], &key(3)).unwrap();
        let named = fingerprint(&key(4));
        let membership = membership_signable(ACCOUNT, 1, &named, &[5; 16]).unwrap();
        let root = root_signable(ACCOUNT, 2, &key(4)).unwrap();
        assert_eq!(
            [
                hash(&device),
                hash(&membership),
                hash(&root),
                hex::encode(named)
            ],
            [
                "049d9989bac64bf6a538344b7888b3416abfbaaa86d175b4f9ea1dd60266f318",
                "ba576e1e358188c3c5b0e5498b719d04f984f48199e5dae3bbf50031baef9600",
                "c1540700821d4f6a560552dbbffe6d940167c849a38f3e3b0c1117c02b0018e4",
                "27a7c49c7baf50b3606c05c266b24427791dd805f69585ecdcd066abc3896313",
            ]
        );
    }

    /// No two of the messages can be taken for each other, or for one of another account or
    /// generation. Mutation: any label, or the generation, left out.
    #[test]
    fn each_message_says_what_it_is_and_whose() {
        let all = [
            device_signable("a", 1, &[1; 32], &[2; 32], &key(3)).unwrap(),
            device_signable("b", 1, &[1; 32], &[2; 32], &key(3)).unwrap(),
            device_signable("a", 2, &[1; 32], &[2; 32], &key(3)).unwrap(),
            membership_signable("a", 1, &[1; 32], &[2; 16]).unwrap(),
            root_signable("a", 1, &key(3)).unwrap(),
        ];
        let labels = [DEVICE_LABEL, MEMBERSHIP_LABEL, ROOT_LABEL];
        for (i, m) in all.iter().enumerate() {
            assert_eq!(all.iter().filter(|other| *other == m).count(), 1);
            let of = [0, 0, 0, 1, 2][i];
            for (l, label) in labels.iter().enumerate() {
                assert_eq!(m.starts_with(label), l == of);
            }
        }
    }

    #[test]
    fn a_key_of_another_length_no_account_and_generation_zero_are_refused() {
        let short = &key(0)[1..];
        assert_eq!(
            device_signable("a", 1, &[0; 32], &[0; 32], short),
            Err(Malformed)
        );
        assert_eq!(root_signable("a", 1, short), Err(Malformed));
        assert_eq!(root_signable("a", 0, &key(0)), Err(Malformed));
        assert_eq!(root_signable("", 1, &key(0)), Err(Malformed));
        assert_eq!(
            membership_signable("a", 0, &[0; 32], &[0; 16]),
            Err(Malformed)
        );
    }
}
