use rand::RngCore;

use super::error::CryptoError;

// Re-export PoW types from pow module (for UniFFI UDL)
// Note: We use UDL definition, not derive macro
pub use crate::pow::{PowChallenge, PowProgressCallback, PowSolution};

/// UDL `KtInclusionProof`, `KtSignedTreeHead`, `KtVerdict`.
pub use crate::crypto::key_transparency::{KtInclusionProof, KtSignedTreeHead, KtVerdict};

/// The verdicts on a bundle's proofs. UDL `dictionary KtVerdicts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KtVerdicts {
    pub identity: KtVerdict,
    pub hybrid: Option<KtVerdict>,
}

// Invite crypto types (exported via UDL)
// Note: These are UniFFI-compatible wrappers, actual crypto logic is in crypto::invite_crypto
#[derive(Clone)]
pub struct EphemeralKeyPair {
    pub secret_key: Vec<u8>, // 32 bytes
    pub public_key: Vec<u8>, // 32 bytes
}

use crate::crypto::invite_crypto;

/// Generate ephemeral X25519 keypair for a single invite
/// Returns a fresh keypair. Secret key should be discarded after invite creation.
pub fn generate_ephemeral_keypair() -> Result<EphemeralKeyPair, CryptoError> {
    let keypair = invite_crypto::generate_ephemeral_keypair()?;
    Ok(EphemeralKeyPair {
        secret_key: keypair.secret_key.into_vec(),
        public_key: keypair.public_key,
    })
}

/// Verify invite signature with Ed25519 verifying key
/// Returns true if signature is valid, false otherwise.
pub fn verify_invite_signature(
    data: String,
    signature: Vec<u8>,
    verifying_key: Vec<u8>,
) -> Result<bool, CryptoError> {
    Ok(invite_crypto::verify_invite_signature(
        &data,
        &signature,
        &verifying_key,
    )?)
}

// Device certificates — construct-docs/decisions/devices-of-an-account-sign-each-other.md
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DeviceCertError {
    #[error("keys_malformed")]
    KeysMalformed,
    #[error("binding_invalid")]
    BindingInvalid,
    #[error("evidence_mismatch")]
    EvidenceMismatch,
    #[error("signer_is_subject")]
    SignerIsSubject,
    #[error("signing_failed")]
    SigningFailed,
}

impl From<crate::crypto::device_certificate::CertError> for DeviceCertError {
    fn from(e: crate::crypto::device_certificate::CertError) -> Self {
        use crate::crypto::device_certificate::CertError as E;
        match e {
            E::KeysMalformed => Self::KeysMalformed,
            E::BindingInvalid => Self::BindingInvalid,
            E::EvidenceMismatch => Self::EvidenceMismatch,
            E::SignerIsSubject => Self::SignerIsSubject,
            E::SigningFailed => Self::SigningFailed,
        }
    }
}

/// A device's public keys as its bundle presents them.
pub struct DeviceCertKeys {
    pub identity_public: Vec<u8>,
    pub verifying_key: Vec<u8>,
    pub hybrid_public: Vec<u8>,
    pub hybrid_binding: Vec<u8>,
}

impl DeviceCertKeys {
    pub(super) fn view(&self) -> crate::crypto::device_certificate::DeviceKeys<'_> {
        crate::crypto::device_certificate::DeviceKeys {
            identity_public: &self.identity_public,
            verifying_key: &self.verifying_key,
            hybrid_public: &self.hybrid_public,
            hybrid_binding: &self.hybrid_binding,
        }
    }
}

pub enum DeviceLinkEvidence {
    QrFingerprint { fingerprint: Vec<u8> },
    QrSecret { secret: Vec<u8>, proof: Vec<u8> },
}

pub struct OfferedPeerDevice {
    pub device_id: String,
    pub keys: DeviceCertKeys,
    pub certificate: Option<Vec<u8>>,
}

pub enum PeerDeviceVerdict {
    Pinned,
    FirstOfAccount,
    Vouched { by: String },
    Unvouched,
    KeyChanged,
    Invalid,
}

impl From<crate::crypto::device_certificate::DeviceVerdict> for PeerDeviceVerdict {
    fn from(v: crate::crypto::device_certificate::DeviceVerdict) -> Self {
        use crate::crypto::device_certificate::DeviceVerdict as V;
        match v {
            V::Pinned => Self::Pinned,
            V::FirstOfAccount => Self::FirstOfAccount,
            V::Vouched { by } => Self::Vouched { by },
            V::Unvouched => Self::Unvouched,
            V::KeyChanged => Self::KeyChanged,
            V::Invalid => Self::Invalid,
        }
    }
}

/// Flow A: the secret the old device puts in its link QR. Never sent to the server.
pub fn new_device_link_secret() -> Vec<u8> {
    let mut secret = vec![0u8; crate::crypto::device_certificate::LINK_SECRET_LEN];
    rand::rngs::OsRng.fill_bytes(&mut secret);
    secret
}

/// Compute Argon2id-based Proof of Work
/// UniFFI wrapper - accepts owned String instead of &str
pub fn compute_pow(challenge: String, difficulty: u32) -> Result<PowSolution, CryptoError> {
    Ok(crate::pow::compute_pow(&challenge, difficulty)?)
}

/// Compute PoW with progress callback
/// UniFFI wrapper - accepts owned String instead of &str
pub fn compute_pow_with_progress(
    challenge: String,
    difficulty: u32,
    progress_callback: Option<Box<dyn PowProgressCallback>>,
) -> Result<PowSolution, CryptoError> {
    Ok(crate::pow::compute_pow_with_progress(
        &challenge,
        difficulty,
        progress_callback,
    )?)
}

/// Verify a proof-of-work solution.
/// UniFFI wrapper - accepts owned String and PowSolution
pub fn verify_pow(challenge: String, solution: PowSolution, required_difficulty: u32) -> bool {
    crate::pow::verify_pow(&challenge, &solution, required_difficulty)
}

/// Derive the device ID from its identity public key.
pub fn derive_device_id(identity_public_key: Vec<u8>) -> String {
    crate::device_id::derive_device_id(&identity_public_key)
}

/// Format federated identifier
/// UniFFI wrapper - accepts owned Strings
pub fn format_federated_id(device_id: String, server_hostname: String) -> String {
    crate::device_id::format_federated_id(&device_id, &server_hostname)
}

/// Compute a Safety Number for two Construct devices.
///
/// Returns a 60-digit string (12 groups of 5, space-separated) that both parties
/// can compare verbally or via QR to verify no MITM has occurred.
pub fn compute_safety_number(my_device_id: String, their_device_id: String) -> Option<String> {
    crate::crypto::recovery::compute_safety_number(&my_device_id, &their_device_id)
}
