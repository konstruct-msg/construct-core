use serde::{Deserialize, Serialize};

use crate::crypto::client_api::ClassicClient;

use super::error::{CryptoError, serialization_failed};

// Registration bundle fields exposed across the UniFFI boundary as raw bytes.
// Mirrors the UDL `RegistrationBundleFields` dictionary — no base64, no JSON.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistrationBundleFields {
    pub identity_public: Vec<u8>,
    pub signed_prekey_public: Vec<u8>,
    pub signature: Vec<u8>,
    pub verifying_key: Vec<u8>,
    pub suite_id: u16,
}

pub use crate::crypto::keys::SignedPrekeyUpload;

/// Both signed prekeys of one rotation — mirrors the UDL `SpkRotation`.
#[derive(Debug, Clone)]
pub struct SpkRotation {
    pub classic: SignedPrekeyUpload,
    pub kyber: KyberPrekeyUpload,
}

impl From<crate::crypto::keys::SpkRotation> for SpkRotation {
    fn from(r: crate::crypto::keys::SpkRotation) -> Self {
        Self {
            classic: r.classic,
            kyber: r.kyber.into(),
        }
    }
}

/// One ML-KEM-1024 Kyber prekey to upload — mirrors the UDL `KyberPrekeyUpload`.
#[derive(Debug, Clone)]
pub struct KyberPrekeyUpload {
    pub key_id: u32,
    pub public_key: Vec<u8>,
    pub created_at: u64,
    pub signature: Vec<u8>,
    pub hybrid_signature: Vec<u8>,
}

impl From<crate::crypto::kyber_prekeys::KyberPrekeyUpload> for KyberPrekeyUpload {
    fn from(r: crate::crypto::kyber_prekeys::KyberPrekeyUpload) -> Self {
        Self {
            key_id: r.key_id,
            public_key: r.public_key,
            created_at: r.created_at,
            signature: r.signature,
            hybrid_signature: r.hybrid_signature,
        }
    }
}

/// One-time prekey pair for upload to server
#[derive(Debug, Clone)]
pub struct OtpkPair {
    pub key_id: u32,
    pub public_key: Vec<u8>,
}

// Before a client knows its user id it needs its keys — to make them, register them, sign with
// them — and nothing else. Until 0.119 iOS and Android kept a whole second core
// (`ClassicCryptoCore`) alive for that phase, and Android fell back to it for session operations
// whenever the orchestrator was missing: two cores, two ratchet stores, whichever answered first.
// With these, the pre-login phase holds only the key record (`CfePrivateKeysV1` bytes, what
// `create_orchestrator_core_from_keys` takes), and after login there is one core.
//
// Each call restores a client from the record, answers, and drops it; secrets live in
// `SecretBytes` meanwhile. Nothing here keeps state.

impl From<crate::crypto::handshake::x3dh::X3DHPublicKeyBundle> for RegistrationBundleFields {
    fn from(bundle: crate::crypto::handshake::x3dh::X3DHPublicKeyBundle) -> Self {
        Self {
            identity_public: bundle.identity_public,
            signed_prekey_public: bundle.signed_prekey_public,
            signature: bundle.signature,
            verifying_key: bundle.verifying_key,
            suite_id: bundle.suite_id.as_u16(),
        }
    }
}

/// The one way a key record becomes a client — `create_orchestrator_core_from_keys` and every function below.
pub(super) fn client_from_key_record(
    keys: &[u8],
    context: &str,
) -> Result<ClassicClient, CryptoError> {
    let decoded = crate::cfe::decode_as::<crate::cfe::CfePrivateKeysV1>(
        keys,
        crate::cfe::CfeMessageType::PrivateKeys,
    )
    .map_err(|e| serialization_failed(context, e))?;
    ClassicClient::from_private_keys_cfe(decoded, crate::utils::time::now())
        .map_err(|_| CryptoError::InitializationFailed)
}

/// Fresh device keys — identity, signing, a signed prekey — as a key record.
pub fn generate_private_keys() -> Result<Vec<u8>, CryptoError> {
    let client = ClassicClient::new(crate::utils::time::now())
        .map_err(|_| CryptoError::InitializationFailed)?;
    let record = client
        .to_private_keys_cfe()
        .map_err(|_| CryptoError::InvalidKeyData)?;
    crate::cfe::encode(crate::cfe::CfeMessageType::PrivateKeys, &record)
        .map_err(|e| serialization_failed("generate_private_keys/encode", e))
}

/// The public registration bundle of a key record — what `get_registration_bundle_fields`
/// returns on a core built from it.
pub fn registration_bundle_fields_from_keys(
    keys: Vec<u8>,
) -> Result<RegistrationBundleFields, CryptoError> {
    let client = client_from_key_record(&keys, "registration_bundle_fields_from_keys/decode")?;
    client
        .export_x3dh_registration_bundle()
        .map(RegistrationBundleFields::from)
        .map_err(|_| CryptoError::InitializationFailed)
}

/// Ed25519 signature over `bundle_data_json` with the key record's signing key —
/// `sign_bundle_data` on a core built from it.
pub fn sign_bundle_data_with_keys(
    keys: Vec<u8>,
    bundle_data_json: Vec<u8>,
) -> Result<Vec<u8>, CryptoError> {
    let client = client_from_key_record(&keys, "sign_bundle_data_with_keys/decode")?;
    client
        .sign_with_device_key(&bundle_data_json)
        .map_err(|_| CryptoError::InitializationFailed)
}
