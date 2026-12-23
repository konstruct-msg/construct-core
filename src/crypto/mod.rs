//! Cryptography, from the bottom up:
//!
//! - [`provider`], [`suites`]: the primitives behind `CryptoProvider`;
//! - [`handshake`]: X3DH and PQXDH v2, the root key;
//! - [`messaging`]: the Double Ratchet and the sparse ML-KEM ratchet beside it;
//! - `session_api`: a handshake and the ratchet's first step as one operation;
//! - [`keys`]: this device's long-term keys;
//! - [`client_api`]: those keys and one current session per peer device.

// ============================================================================
// Core Traits
// ============================================================================

/// CryptoProvider trait для crypto-agility
pub mod provider;

/// The one error of this layer.
pub(crate) mod error;

/// Key Agreement protocols (X3DH, PQ-X3DH)
pub mod handshake;

/// Secure Messaging protocols (Double Ratchet)
pub mod messaging;

// ============================================================================
// Implementations
// ============================================================================

/// Криптографические наборы (Classic, Hybrid)
pub mod suites;

// ============================================================================
// High-Level APIs
// ============================================================================

/// Opening a session: the handshake and the ratchet together
pub(crate) mod session_api;

/// Client API - управляет ключами + множественными сессиями
pub mod client_api;

// ============================================================================
// Utilities
// ============================================================================

pub mod keys;

/// ChaCha20-Poly1305 and the `nonce ‖ ciphertext` box
pub(crate) mod aead_box;

/// Bytes sealed anonymously to an X25519 key
pub mod x25519_box;

/// Log-safe fingerprints of secrets: equal-or-not, never the bytes
pub(crate) mod log_fingerprint;

/// Secret bytes: zeroed on drop, redacted in `Debug`, serde-identical to `ByteBuf`
pub use crate::utils::secret_bytes::SecretBytes;

/// Account recovery via BIP39 mnemonic + SLIP-0010 Ed25519 HD derivation
pub mod recovery;

/// Key Transparency — RFC 6962-style append-only Merkle log for identity key auditing
pub mod key_transparency;

/// ConstructPrivacyPass — OPRF blind token primitives (Ristretto255)
pub mod privacy_pass;

/// ConstructSEALED — sealed sender box + sender-certificate verification
pub mod sealed_sender;

/// Per-message tag naming which device a copy is for, readable only by the two devices
pub mod device_copy_tag;

pub(crate) mod decryption_error;

/// Devices of one account vouch for each other: certificate, link evidence, verdicts
pub mod device_certificate;
pub(crate) mod device_fingerprint;

/// Server keys rooted offline: delegations from a pinned hybrid root, labelled server signatures
pub mod server_trust;

/// Kyber prekey signature check and the PQ-authentication label of a session
pub mod kyber_prekey_auth;

/// The core's ML-KEM-1024 prekeys: signed prekey with rotation history, one-time pool
pub mod kyber_prekeys;

/// SLIP-39 social recovery — vault key Shamir Secret Sharing + bundle encryption
pub mod social_recovery;

// ============================================================================
// Post-Quantum
// ============================================================================

pub mod pq_x3dh;

/// Ed25519 + ML-DSA-65 over one message
pub mod hybrid_signature;

// ============================================================================
// Re-exports для удобства
// ============================================================================

pub use error::{Error, Result};
pub use provider::CryptoProvider;

/// Suite ID with validation, shared with the wire format
pub use crate::suite_id::{InvalidSuiteId, SuiteID};

/// A 32-byte key out of a slice, or an `InvalidInputError` naming `what` and the length it got.
pub(crate) fn as_key32(bytes: &[u8], what: &str) -> Result<[u8; 32]> {
    bytes
        .try_into()
        .map_err(|_| Error::InvalidInput(format!("{what} must be 32 bytes, got {}", bytes.len())))
}

/// Equal length and equal bytes, without returning at the first difference.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
