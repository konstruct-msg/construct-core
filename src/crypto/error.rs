//! Why a cryptographic, key or recovery operation failed.
//!
//! The one error type of this layer. What crosses to the apps is `uniffi_bindings::CryptoError`,
//! and the conversion between the two is written once, beside it.
//!
//! The text of an error reaches the apps' logs: it names lengths, positions and keys by their
//! role, never key material or a word of a recovery phrase.

#[derive(thiserror::Error, Debug)]
pub enum Error {
    #[error("Invalid input: {0}")]
    InvalidInput(String),
    /// This device does not hold the key the operation needs.
    #[error("{0} not held")]
    KeyNotHeld(String),
    #[error("Signing failed: {0}")]
    Signing(String),
    #[error("Signature verification failed: {0}")]
    SignatureVerification(String),
    #[error("AEAD encryption failed: {0}")]
    Encryption(String),
    #[error("AEAD decryption failed: {0}")]
    Decryption(String),
    #[error("Key derivation failed: {0}")]
    KeyDerivation(String),
    #[error("ML-KEM: {0}")]
    Kem(String),
    #[error("Serialization error: {0}")]
    Serialization(String),
}

pub type Result<T> = std::result::Result<T, Error>;
