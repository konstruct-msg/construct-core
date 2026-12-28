//! The code of an account's key, for two people to compare: one reads it off their own screen, the
//! other looks at what their app shows for that account.
//!
//! ```text
//! input = "konstruct/v1/account-code" ‖ lp(account_id) ‖ BE32(generation) ‖ fingerprint (32)
//! hash  = SHA-512(input), then 5199 times SHA-512(hash ‖ input)
//! code  = the first 30 bytes, five at a time, each big-endian mod 100000: six groups of five digits
//! ```
//!
//! Signal's numeric fingerprint, over the account's key instead of an identity key. The halves are
//! not joined into one number: each says whose key it is of, and an account without a key yet still
//! can check another's.
//!
//! The generation is in it. The server could otherwise name the last one possible for the real key,
//! and no later key would be taken.
//!
//! The device numbers (`recovery::compute_safety_number`) say nothing about the account's key: they
//! match with any.

use sha2::{Digest, Sha512};

use super::trust::OfferedKey;
use super::{FIRST_GENERATION, fingerprint};
use crate::crypto::hybrid_signature;

const LABEL: &[u8] = b"konstruct/v1/account-code";
/// Signal's count: what a try at a key with the same digits costs.
const ROUNDS: usize = 5200;
const GROUPS: usize = 6;

/// `None` for what is no key of an account: an unreadable one has no code, and never one that
/// another unreadable one shares.
pub fn account_code(account_id: &str, key: &OfferedKey<'_>) -> Option<String> {
    let id_len = u16::try_from(account_id.len())
        .ok()
        .filter(|len| *len > 0)?;
    if key.generation < FIRST_GENERATION || key.public.len() != hybrid_signature::PUBLIC_KEY_LEN {
        return None;
    }
    let input = [
        LABEL,
        &id_len.to_be_bytes(),
        account_id.as_bytes(),
        &key.generation.to_be_bytes(),
        &fingerprint(key.public),
    ]
    .concat();
    let mut hash = Sha512::digest(&input);
    for _ in 1..ROUNDS {
        hash = Sha512::new()
            .chain_update(hash)
            .chain_update(&input)
            .finalize();
    }
    let groups: Vec<String> = hash.as_chunks::<5>().0[..GROUPS]
        .iter()
        .map(|five| {
            let number = five.iter().fold(0u64, |n, byte| n << 8 | u64::from(*byte));
            format!("{:05}", number % 100_000)
        })
        .collect();
    Some(groups.join(" "))
}
