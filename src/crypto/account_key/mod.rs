//! The account's one key: held by every device of the account, it says which devices are the
//! account's.
//!
//! Until it, devices vouched for each other in a chain, down only, from the one that linked to the
//! one it linked ([`super::device_certificate`]); a contact who knew the second refused the first.
//! Three signatures replace the chain (bytes: `construct_server_trust::account_key`):
//!
//! | | signed by | says |
//! |---|---|---|
//! | device | the account key | this device is mine |
//! | membership | the device's hybrid key | this is my account |
//! | root | the recovery phrase | this key belongs to this address |
//!
//! Whom to believe is decided in [`trust`]. The key changes only with the twelve words, and then
//! its **generation** goes up by one; a lower one is never taken back.
//!
//! Decision: `construct-docs/decisions/the-account-key-is-made-passed-and-replaced.md`.

pub mod trust;

use construct_server_trust::account_key as format;
pub use construct_server_trust::account_key::{FIRST_GENERATION, Fingerprint, fingerprint};
use rand::RngCore;
use rand::rngs::OsRng;

use super::device_certificate::{DeviceKeys, check_keys};
use crate::cfe::{self, CfeAccountKeyV1, CfeError, CfeMessageType};
use crate::crypto::{Error, Result, SecretBytes, hybrid_signature, recovery};

/// Ed25519 seed (32) ‖ ML-DSA-65 seed (32): the whole secret, and all that is stored or passed on.
pub const SEEDS_LEN: usize = 64;

/// The account key, as a device of the account holds it.
#[derive(Clone)]
pub struct AccountKey {
    generation: u32,
    seeds: SecretBytes,
    public: Vec<u8>,
}

impl std::fmt::Debug for AccountKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AccountKey(generation {})", self.generation)
    }
}

impl AccountKey {
    /// A new random key. Never derived from the phrase: the phrase says whose the key is and is not
    /// on the device to sign with.
    pub fn generate(generation: u32) -> Result<Self> {
        let mut seeds = vec![0u8; SEEDS_LEN];
        OsRng.fill_bytes(&mut seeds);
        Self::from_seeds(generation, SecretBytes::new(seeds))
    }

    pub fn from_seeds(generation: u32, seeds: SecretBytes) -> Result<Self> {
        if generation < FIRST_GENERATION {
            return Err(Error::InvalidInput("account key of no generation".into()));
        }
        let (_, public) = keypair(&seeds)?;
        Ok(Self {
            generation,
            seeds,
            public,
        })
    }

    pub fn generation(&self) -> u32 {
        self.generation
    }

    pub fn public(&self) -> &[u8] {
        &self.public
    }

    pub fn fingerprint(&self) -> Fingerprint {
        fingerprint(&self.public)
    }

    /// "This device is mine." The caller has made sure it is ([`trust::judge_own`]); here only that
    /// the device's keys hold together.
    pub fn sign_device(&self, account_id: &str, device: &DeviceKeys<'_>) -> Result<Vec<u8>> {
        check_keys(device).map_err(|_| Error::InvalidInput("device keys do not hold".into()))?;
        let message = device_message(account_id, self.generation, device)?;
        hybrid_signature::sign(&keypair(&self.seeds)?.0, &message)
    }

    pub fn export_cfe(&self) -> std::result::Result<Vec<u8>, CfeError> {
        cfe::encode(
            CfeMessageType::AccountKey,
            &CfeAccountKeyV1 {
                generation: self.generation,
                seeds: self.seeds.clone(),
            },
        )
    }

    pub fn import_cfe(data: &[u8]) -> Result<Self> {
        let record = cfe::decode_as::<CfeAccountKeyV1>(data, CfeMessageType::AccountKey)
            .map_err(|e| Error::Serialization(e.to_string()))?;
        Self::from_seeds(record.generation, record.seeds)
    }
}

fn keypair(seeds: &SecretBytes) -> Result<(SecretBytes, Vec<u8>)> {
    let (halves, rest) = seeds.expose().as_chunks::<32>();
    match (halves, rest) {
        ([ed25519, mldsa], []) => Ok(hybrid_signature::keypair_from_seeds(ed25519, mldsa)),
        _ => Err(Error::InvalidInput(format!(
            "an account key is {SEEDS_LEN} bytes of seeds, got {}",
            seeds.len()
        ))),
    }
}

/// What a device signs to say that the key is its account's; the signature is by its hybrid key.
pub fn membership_message(
    account_id: &str,
    generation: u32,
    account_key: &[u8],
    device_id: &[u8; 16],
) -> Result<Vec<u8>> {
    format::membership_signable(account_id, generation, &fingerprint(account_key), device_id)
        .map_err(|_| Error::InvalidInput("membership does not fit".into()))
}

/// The recovery phrase saying that the key belongs to the address the phrase names.
pub fn sign_root(
    mnemonic: &str,
    account_id: &str,
    generation: u32,
    account_key: &[u8],
) -> Result<recovery::RecoverySigned> {
    recovery::sign_with_phrase(
        mnemonic,
        &root_message(account_id, generation, account_key)?,
    )
}

fn root_message(account_id: &str, generation: u32, account_key: &[u8]) -> Result<Vec<u8>> {
    format::root_signable(account_id, generation, account_key)
        .map_err(|_| Error::InvalidInput("account key root does not fit".into()))
}

fn device_message(account_id: &str, generation: u32, device: &DeviceKeys<'_>) -> Result<Vec<u8>> {
    let malformed = || Error::InvalidInput("device keys do not fit".into());
    format::device_signable(
        account_id,
        generation,
        device.identity_public.try_into().map_err(|_| malformed())?,
        device.verifying_key.try_into().map_err(|_| malformed())?,
        device.hybrid_public,
    )
    .map_err(|_| malformed())
}

#[cfg(test)]
mod tests;
