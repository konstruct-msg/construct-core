use super::error::CryptoError;

use crate::crypto::recovery;

/// Generate a BIP39 mnemonic with the given word count (12 or 24).
pub fn generate_mnemonic(word_count: u8) -> Result<String, CryptoError> {
    recovery::generate_mnemonic(word_count).map_err(|_| CryptoError::InitializationFailed)
}

/// Validate BIP39 checksum and word membership.
pub fn validate_mnemonic(mnemonic: String) -> bool {
    recovery::validate_mnemonic(&mnemonic)
}

/// Convert a BIP39 mnemonic to a 64-byte seed via PBKDF2-HMAC-SHA512 (no passphrase).
pub fn mnemonic_to_seed(mnemonic: String) -> Result<Vec<u8>, CryptoError> {
    let seed = recovery::mnemonic_to_seed(&mnemonic).map_err(|_| CryptoError::InvalidKeyData)?;
    Ok(seed.to_vec())
}

/// A hybrid recovery key's public half and its signature over one recovery message.
pub struct RecoverySigned {
    /// Ed25519 (32) ‖ ML-DSA-65 (1952).
    pub public_key: Vec<u8>,
    /// Ed25519 (64) ‖ ML-DSA-65 (3309).
    pub signature: Vec<u8>,
}

impl From<recovery::RecoverySigned> for RecoverySigned {
    fn from(s: recovery::RecoverySigned) -> Self {
        Self {
            public_key: s.public_key,
            signature: s.signature,
        }
    }
}

/// The hybrid recovery public key the mnemonic determines (Ed25519 ‖ ML-DSA-65, 1984 bytes).
pub fn recovery_public_key(mnemonic: String) -> Result<Vec<u8>, CryptoError> {
    recovery::recovery_public_key(&mnemonic).map_err(|_| CryptoError::InvalidKeyData)
}

/// The mnemonic's recovery key signing its setup on `account_id`, or the upgrade of the Ed25519
/// key already set there.
pub fn sign_recovery_setup(
    mnemonic: String,
    account_id: String,
    timestamp: i64,
) -> Result<RecoverySigned, CryptoError> {
    recovery::sign_recovery_setup(&mnemonic, &account_id, timestamp)
        .map(Into::into)
        .map_err(|_| CryptoError::InvalidKeyData)
}

/// The mnemonic's recovery key handing its account to the device these keys name.
pub fn sign_recovery_claim(
    mnemonic: String,
    timestamp: i64,
    device_id: String,
    verifying_key: Vec<u8>,
    identity_public: Vec<u8>,
) -> Result<RecoverySigned, CryptoError> {
    recovery::sign_recovery_claim(
        &mnemonic,
        timestamp,
        &device_id,
        &verifying_key,
        &identity_public,
    )
    .map(Into::into)
    .map_err(|_| CryptoError::InvalidKeyData)
}

pub fn sr_generate_vault_key() -> Result<Vec<u8>, CryptoError> {
    Ok(crate::crypto::social_recovery::generate_vault_key().to_vec())
}

pub fn sr_create_recovery_shares(
    vault_key: Vec<u8>,
    threshold: u8,
    share_count: u8,
) -> Result<Vec<String>, CryptoError> {
    let key: [u8; 32] = vault_key
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyData)?;
    crate::crypto::social_recovery::create_recovery_shares(&key, threshold, share_count).map_err(
        |e| CryptoError::SessionInitializationFailed {
            detail: e.to_string(),
        },
    )
}

pub fn sr_reconstruct_vault_key(mnemonics: Vec<String>) -> Result<Vec<u8>, CryptoError> {
    crate::crypto::social_recovery::reconstruct_vault_key(mnemonics)
        .map(|k| k.to_vec())
        .map_err(|e| CryptoError::DecryptionFailed {
            detail: e.to_string(),
        })
}
