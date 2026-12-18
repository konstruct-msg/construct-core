use crate::orchestration::pq_prekey_plan::PqxdhRefusal;

// Error type that matches the UDL definition (`[Error] interface`: fields reach the platforms)
// Note: We use UDL definition, not derive macro
#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("Initialization failed")]
    InitializationFailed,

    #[error("Session not found")]
    SessionNotFound,

    #[error("Session initialization failed: {detail}")]
    SessionInitializationFailed { detail: String },

    #[error("Encryption failed: {detail}")]
    EncryptionFailed { detail: String },

    #[error("Decryption failed: {detail}")]
    DecryptionFailed { detail: String },

    #[error("Invalid key data")]
    InvalidKeyData,

    #[error("Invalid ciphertext")]
    InvalidCiphertext,

    #[error("Serialization failed: {detail}")]
    SerializationFailed { detail: String },

    #[error("MessagePack deserialization failed - check format")]
    MessagePackDeserializationFailed,

    /// Peer's Signed Pre-Key is older than the staleness limit (10 days).
    /// The peer must open their app to trigger SPK rotation before a session can be established.
    #[error("Peer SPK is stale: age_secs={age_secs}")]
    PeerSpkStale { age_secs: u64 },

    /// The server asked for more leading zero bits than `pow::MAX_POW_DIFFICULTY`: no search
    /// is started. Registration cannot proceed against that server.
    #[error("PoW difficulty {difficulty} is past the limit {max}")]
    PowDifficultyTooHigh { difficulty: u32, max: u32 },

    /// The bundle's SPK rotation epoch is below the one this device already admitted from the
    /// same peer device: an old bundle served again. Nothing was opened. Per device, kept across
    /// a session reset, cleared by `forget_contact_state` (TODO 176).
    #[error("Peer SPK rotation epoch {received} is below the {known} already admitted")]
    PeerSpkEpochRegressed { received: u32, known: u32 },

    /// The bundle yields no Kyber prekey this device can trust (PQXDH v2 is mandatory): nothing
    /// was created, and a held session is still there.
    #[error("PQ_REQUIRED: {reason:?}")]
    PqRequired { reason: PqxdhRefusal },

    /// The store opened messages are kept in does not answer or does not take a write
    /// (`keep_opened_in`). Nothing was given out: the message stays with the server.
    #[error("The store of opened messages is unavailable: {detail}")]
    StoreUnavailable { detail: String },
}

impl From<crate::pow::PowError> for CryptoError {
    fn from(err: crate::pow::PowError) -> Self {
        match err {
            crate::pow::PowError::DifficultyTooHigh { difficulty, max } => {
                CryptoError::PowDifficultyTooHigh { difficulty, max }
            }
            crate::pow::PowError::Hash(_) => CryptoError::InitializationFailed,
        }
    }
}

impl From<crate::error::CryptoError> for CryptoError {
    fn from(err: crate::error::CryptoError) -> Self {
        match err {
            crate::error::CryptoError::InvalidKeyData => CryptoError::InvalidKeyData,
            crate::error::CryptoError::InvalidCiphertext => CryptoError::InvalidCiphertext,
            e => CryptoError::SessionInitializationFailed {
                detail: e.to_string(),
            },
        }
    }
}

/// Build a `SerializationFailed` that carries the underlying error's detail so an
/// otherwise-opaque CFE/serde failure becomes diagnosable in client logs — e.g. the
/// exact `CfeError` variant (`ChecksumMismatch` vs `DeserializeFailed`
/// vs `TypeMismatch`). Before this, every distinct cause collapsed into a bare
/// "Serialization failed", which is why the recurring OTPK-import corruption could not
/// be root-caused from logs. `{:?}` (Debug) works for every error type at the call
/// sites (`CfeError`, `String`).
pub(super) fn serialization_failed(context: &str, err: impl std::fmt::Debug) -> CryptoError {
    CryptoError::SerializationFailed {
        detail: format!("{context}: {err:?}"),
    }
}
