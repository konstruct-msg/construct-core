use std::sync::{Arc, Mutex};

use crate::crypto::client_api::ClassicClient;
use crate::crypto::provider::CryptoProvider;
use crate::crypto::suites::classic::ClassicSuiteProvider;

use super::error::{CryptoError, serialization_failed};
use super::keys::{OtpkPair, RegistrationBundleFields, RotatedSpkBundle, client_from_key_record};
use super::protocol::{BinaryKeyBundle, SessionHealthReport, binary_bundle_to_x3dh};

// Wrapper for Client to make it work with UniFFI
// Note: We use UDL definition, not derive macro
// UniFFI wraps this in Arc automatically, so we only need Mutex here
pub struct ClassicCryptoCore {
    inner: Mutex<ClassicClient<ClassicSuiteProvider>>,
}

// UniFFI interface implementation (exported via UDL, not proc-macros)
impl ClassicCryptoCore {
    /// Typed registration bundle fields — raw bytes across the FFI boundary.
    pub fn get_registration_bundle_fields(&self) -> Result<RegistrationBundleFields, CryptoError> {
        let client = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        client
            .export_x3dh_registration_bundle()
            .map(RegistrationBundleFields::from)
            .map_err(|_| CryptoError::InitializationFailed)
    }

    /// Sign BundleData JSON string with Ed25519 signing key
    /// This is used for creating the signature in UploadableKeyBundle
    pub fn sign_bundle_data(&self, bundle_data_json: Vec<u8>) -> Result<Vec<u8>, CryptoError> {
        let client = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        client
            .sign_with_device_key(&bundle_data_json)
            .map_err(|_| CryptoError::InitializationFailed)
    }

    /// Export private keys in CFE binary format (MessagePack + header).
    pub fn export_private_keys(&self) -> Result<Vec<u8>, CryptoError> {
        let client = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let payload = client
            .to_private_keys_cfe()
            .map_err(|_| CryptoError::InvalidKeyData)?;
        crate::cfe::encode(crate::cfe::CfeMessageType::PrivateKeys, &payload)
            .map_err(|e| serialization_failed("classic export_private_keys/encode", e))
    }

    /// Import private keys from CFE bytes.
    pub fn import_private_keys(&self, data: Vec<u8>) -> Result<(), CryptoError> {
        let keys = crate::cfe::decode_as::<crate::cfe::CfePrivateKeysV1>(
            &data,
            crate::cfe::CfeMessageType::PrivateKeys,
        )
        .map_err(|e| serialization_failed("classic import_private_keys/decode", e))?;

        let mut client = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        client
            .replace_from_private_keys_cfe(keys)
            .map_err(|_| CryptoError::InitializationFailed)
    }

    /// Export session in CFE binary format (MessagePack + header).
    pub fn export_session(&self, contact_id: String) -> Result<Vec<u8>, CryptoError> {
        let client = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let session = client
            .get_session(&contact_id)
            .ok_or(CryptoError::SessionNotFound)?;
        let serializable = session.messaging_session().to_serializable();
        let payload = serializable
            .into_cfe_v1()
            .map_err(|e| serialization_failed("classic export_session/to_cfe_v1", e))?;

        crate::cfe::encode(crate::cfe::CfeMessageType::SessionState, &payload)
            .map_err(|e| serialization_failed("classic export_session/encode", e))
    }

    /// Import session from CFE bytes (with legacy JSON fallback).
    pub fn import_session(&self, contact_id: String, data: Vec<u8>) -> Result<String, CryptoError> {
        use crate::crypto::messaging::double_ratchet::{DoubleRatchetSession, SerializableSession};

        let serializable = match crate::cfe::decode_as::<crate::cfe::CfeSessionStateV1>(
            &data,
            crate::cfe::CfeMessageType::SessionState,
        ) {
            Ok(cfe_state) => SerializableSession::from_cfe_v1(cfe_state)
                .map_err(|e| serialization_failed("classic import_session/from_cfe_v1", e))?,
            Err(crate::cfe::CfeError::LegacyJson) => {
                let s = std::str::from_utf8(&data).map_err(|_| CryptoError::InvalidKeyData)?;
                serde_json::from_str(s)
                    .map_err(|e| serialization_failed("classic import_session/legacy_json", e))?
            }
            Err(e) => return Err(serialization_failed("classic import_session/decode", e)),
        };

        let mut client = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        client
            .verify_session_record_identity(&contact_id, &serializable)
            .map_err(|e| serialization_failed("classic import_session/identity", e))?;

        let ratchet = DoubleRatchetSession::<ClassicSuiteProvider>::from_serializable(serializable)
            .map_err(|e| serialization_failed("classic import_session/from_serializable", e))?;

        let session_id = client.import_session(&contact_id, ratchet);
        Ok(session_id)
    }

    /// Get list of all contact IDs with active sessions
    ///
    /// Used for session restore pagination - can load only recent sessions on app startup.
    ///
    /// # Returns
    /// Vector of contact IDs that have active sessions
    pub fn get_all_session_contact_ids(&self) -> Vec<String> {
        let client = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        client.active_contacts()
    }

    /// Return a read-only health report for the session with `contact_id`.
    ///
    /// Returns `None` if no session exists for that contact.
    /// Does **not** mutate any session state.
    pub fn get_session_health(&self, contact_id: String) -> Option<SessionHealthReport> {
        let client = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        client
            .get_session_health(&contact_id)
            .map(|snap| SessionHealthReport {
                messages_sent: snap.messages_sent,
                messages_received: snap.messages_received,
                skipped_keys_count: snap.skipped_keys_count as u32,
                is_pq_strengthened: snap.is_pq_strengthened,
                last_ratchet_at: snap.last_ratchet_at,
                session_id: snap.session_id,
                pq_authentication: snap.pq_authentication,
                pq_handshake: snap.pq_handshake,
            })
    }

    pub fn init_session(
        &self,
        contact_id: String,
        recipient_bundle: BinaryKeyBundle,
    ) -> Result<String, CryptoError> {
        let public_bundle = binary_bundle_to_x3dh(&recipient_bundle)?;
        let remote_identity = ClassicSuiteProvider::kem_public_key_from_bytes(
            recipient_bundle.identity_public.clone(),
        );
        let one_time_prekey_id = recipient_bundle.one_time_prekey_id.unwrap_or(0);

        tracing::debug!(
            target: "crypto::uniffi",
            contact_id = %contact_id,
            remote_identity_len = recipient_bundle.identity_public.len(),
            "Initializing session (sender side)"
        );

        let mut client = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let local_bundle = client
            .export_x3dh_registration_bundle()
            .map_err(|_| CryptoError::InitializationFailed)?;

        tracing::debug!(
            target: "crypto::uniffi",
            contact_id = %contact_id,
            local_identity_len = local_bundle.identity_public.len(),
            remote_identity_len = recipient_bundle.identity_public.len(),
            remote_signed_prekey_len = recipient_bundle.signed_prekey_public.len(),
            verifying_key_len = recipient_bundle.verifying_key.len(),
            signature_len = recipient_bundle.signature.len(),
            suite_id = recipient_bundle.suite_id,
            "Initializing session (sender side)"
        );

        client
            .init_session(
                &contact_id,
                &public_bundle,
                &remote_identity,
                one_time_prekey_id,
            )
            .map_err(|e| {
                tracing::error!(
                    target: "crypto::uniffi",
                    contact_id = %contact_id,
                    error = %e,
                    "init_session failed"
                );
                CryptoError::SessionInitializationFailed {
                    detail: e.to_string(),
                }
            })?;

        Ok(contact_id)
    }

    /// Deletes a session for a contact, allowing a new one to be created.
    pub fn remove_session(&self, contact_id: String) -> bool {
        let mut client = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        client.remove_session(&contact_id)
    }

    /// Returns the total number of available prekeys (current + archived).
    ///
    /// The Swift layer should call `uploadPreKeys` when this drops below a
    /// threshold (e.g. < 5) to ensure incoming sessions can always be
    /// established.
    pub fn prekeys_available_count(&self) -> u32 {
        let client = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        client.signed_prekey_count() as u32
    }

    /// Generate `count` fresh one-time prekeys and return (key_id, public_key_bytes) pairs.
    /// Caller MUST upload these to the server via KeyService.uploadPreKeys.
    pub fn generate_one_time_prekeys(&self, count: u32) -> Result<Vec<OtpkPair>, CryptoError> {
        let mut client = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let pairs = client.generate_one_time_prekeys(count).map_err(|e| {
            tracing::error!(target: "crypto::uniffi", error = %e, "generate_one_time_prekeys failed");
            CryptoError::InitializationFailed
        })?;
        Ok(pairs
            .into_iter()
            .map(|(key_id, public_key)| OtpkPair { key_id, public_key })
            .collect())
    }

    /// How many one-time prekeys are stored locally (not yet consumed).
    pub fn one_time_prekey_count(&self) -> u32 {
        let client = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        client.one_time_prekey_count() as u32
    }

    /// Export all locally stored OTPKs in CFE binary format.
    pub fn export_one_time_prekeys(&self) -> Result<Vec<u8>, CryptoError> {
        let client = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        client
            .export_one_time_prekeys_cfe()
            .map_err(|e| serialization_failed("classic export_one_time_prekeys/encode", e))
    }

    /// Import OTPKs from CFE bytes.
    pub fn import_one_time_prekeys(&self, data: Vec<u8>) -> Result<(), CryptoError> {
        let snapshot = crate::crypto::keys::OtpkImport::decode(&data)
            .map_err(|e| serialization_failed("classic import_one_time_prekeys/decode", e))?;

        let mut client = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        client.restore_one_time_prekeys(snapshot);
        Ok(())
    }

    /// Prune stored OTPK private keys with `key_id < min_keep_id`; returns the number removed.
    /// Call after a successful replace-all upload — the server set is then exactly the new
    /// batch, so older keys can never be referenced by a future bundle fetch.
    pub fn prune_one_time_prekeys_below(&self, min_keep_id: u32) -> u32 {
        let mut client = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        client.prune_one_time_prekeys_below(min_keep_id) as u32
    }

    /// Set the local user ID — must be called after login/registration so AAD binds
    /// the correct sender identity to every encrypted message.
    pub fn set_local_user_id(&self, user_id: String) {
        let mut client = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        client.set_local_user_id(user_id);
    }

    /// Rotate the signed pre-key atomically.
    ///
    /// Generates a new X25519 keypair, signs it with the device Ed25519 signing key,
    /// updates internal KeyManager state (old SPK kept for grace period decryption),
    /// and returns the new public key + signature ready for upload to the key server.
    ///
    pub fn rotate_signed_prekey(&self) -> Result<RotatedSpkBundle, CryptoError> {
        let mut client = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let (key_id, public_key, signature) = client
            .rotate_signed_prekey_for_upload()
            .map_err(|_| CryptoError::InitializationFailed)?;
        Ok(RotatedSpkBundle {
            key_id,
            public_key,
            signature,
        })
    }
}

/// Create a new CryptoCore instance (exported via UDL)
/// UniFFI uses a shared `Arc<ClassicCryptoCore>` handle.
pub fn create_crypto_core() -> Result<Arc<ClassicCryptoCore>, CryptoError> {
    // Инициализировать конфигурацию при первом вызове
    let _ = crate::config::Config::init();

    let client = ClassicClient::<ClassicSuiteProvider>::new()
        .map_err(|_| CryptoError::InitializationFailed)?;

    Ok(Arc::new(ClassicCryptoCore {
        inner: Mutex::new(client),
    }))
}

/// Create a CryptoCore instance from existing private keys in CFE binary format.
pub fn create_crypto_core_from_keys(keys: Vec<u8>) -> Result<Arc<ClassicCryptoCore>, CryptoError> {
    let client = client_from_key_record(&keys, "create_crypto_core_from_keys/decode")?;

    Ok(Arc::new(ClassicCryptoCore {
        inner: Mutex::new(client),
    }))
}
