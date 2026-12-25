//! What a device does with its own long-term keys besides opening sessions.
//!
//! Each of these is the whole operation: the secret is borrowed here and does not leave.

use super::KeyManager;
use crate::crypto::decryption_error::DecryptionError;
use crate::crypto::device_certificate::{self, CertError, DeviceKeys, LinkEvidence};
use crate::crypto::social_recovery::{self, RecoveryBundle};
use crate::crypto::{CryptoProvider, Result, device_copy_tag, x25519_box};
use crate::device_id::derive_device_id;
use zeroize::Zeroize;

/// HKDF salt of the history-file channel key.
const HISTORY_FILE_SALT: &[u8] = b"construct_history_file_v1";

impl<P: CryptoProvider> KeyManager<P> {
    /// This device's id: what its identity key derives to.
    pub(crate) fn device_id(&self) -> String {
        derive_device_id(self.identity_public_key().as_ref())
    }

    /// The Ed25519 pair, private half first, for an `MlsStore`: the one operation that has to be
    /// given the key.
    pub(crate) fn mls_signer(&self) -> (Vec<u8>, Vec<u8>) {
        (
            self.signing_key.0.as_ref().to_vec(),
            self.signing_key.1.as_ref().to_vec(),
        )
    }

    /// Open a box sealed to our identity key.
    pub(crate) fn open_sealed_to_device(&self, sealed_box: &[u8]) -> Result<Vec<u8>> {
        x25519_box::open_with_x25519_secret(sealed_box, self.identity_secret_key().as_ref())
    }

    /// Open a DECRYPTION_ERROR that came in a box to our identity key, not in an envelope.
    pub(crate) fn open_decryption_error(
        &self,
        payload: &[u8],
    ) -> std::result::Result<DecryptionError, String> {
        DecryptionError::open(payload, self.identity_secret_key().as_ref())
    }

    /// The tag our copy for `target_device_id` travels under.
    pub(crate) fn device_copy_tag(
        &self,
        base_message_id: &str,
        target_device_id: &str,
        peer_identity_public: &[u8],
    ) -> Result<String> {
        device_copy_tag::device_copy_tag(
            base_message_id,
            target_device_id,
            self.identity_secret_key().as_ref(),
            peer_identity_public,
        )
    }

    /// Whether `tag` was written for this device by the one behind `peer_identity_public`.
    pub(crate) fn device_copy_tag_matches(
        &self,
        tag: &str,
        base_message_id: &str,
        peer_identity_public: &[u8],
    ) -> bool {
        device_copy_tag::device_copy_tag_matches(
            tag,
            base_message_id,
            &self.device_id(),
            self.identity_secret_key().as_ref(),
            peer_identity_public,
        )
    }

    /// Vouch for a device being linked to this account.
    pub(crate) fn issue_device_certificate(
        &self,
        subject: &DeviceKeys<'_>,
        evidence: &LinkEvidence<'_>,
        now: u64,
    ) -> std::result::Result<Vec<u8>, CertError> {
        let hybrid = self
            .hybrid_signature_public_key()
            .ok_or(CertError::SigningFailed)?;
        device_certificate::issue(
            self.identity_public_key().as_ref(),
            &hybrid,
            subject,
            evidence,
            now,
            |message| self.sign_hybrid(message).ok(),
        )
    }

    /// The answer to the secret in the linking QR, over our keys.
    pub(crate) fn device_link_key_proof(
        &self,
        secret: &[u8],
    ) -> std::result::Result<[u8; 32], CertError> {
        let hybrid = self
            .hybrid_signature_public_key()
            .ok_or(CertError::KeysMalformed)?;
        device_certificate::link_key_proof(secret, self.identity_public_key().as_ref(), &hybrid)
    }

    /// The social-recovery bundle, which carries the device keys, sealed under `vault_key`.
    pub(crate) fn seal_own_recovery_bundle(
        &self,
        vault_key: &[u8; 32],
        created_at: i64,
    ) -> Result<Vec<u8>> {
        let mut bundle = RecoveryBundle {
            device_signing_key: self.signing_key.0.as_ref().to_vec(),
            device_identity_key: self.identity_secret_key().as_ref().to_vec(),
            device_id: self.device_id(),
            created_at,
        };
        let sealed = social_recovery::seal_recovery_bundle(vault_key, &bundle);
        bundle.device_signing_key.zeroize();
        bundle.device_identity_key.zeroize();
        sealed
    }

    /// The history-file channel key on the receiving side:
    /// `HKDF-SHA256(ikm = X25519(identity, sender_eph) ‖ ML-KEM decapsulation of kem_ciphertext,
    /// salt = "construct_history_file_v1", info = snapshot_id)`, 32 bytes.
    ///
    /// The channel key and not the X25519 output, on purpose: a bare agreement with the identity
    /// key would open every box sealed to this device.
    pub(crate) fn history_file_channel_key(
        &self,
        sender_eph_pub: &[u8],
        kem_key_id: u32,
        kem_ciphertext: &[u8],
        snapshot_id: &[u8],
    ) -> std::result::Result<Vec<u8>, String> {
        let eph: [u8; 32] = sender_eph_pub
            .try_into()
            .map_err(|_| format!("sender ephemeral key is {} bytes", sender_eph_pub.len()))?;
        let mut ours: [u8; 32] = self
            .identity_secret_key()
            .as_ref()
            .try_into()
            .map_err(|_| "identity key is not 32 bytes".to_string())?;
        let shared = x25519_dalek::StaticSecret::from(ours)
            .diffie_hellman(&x25519_dalek::PublicKey::from(eph));
        ours.zeroize();
        let kem = self
            .decapsulate_with_kyber_prekey(kem_key_id, kem_ciphertext)
            .map_err(|e| e.to_string())?;

        let mut ikm = Vec::with_capacity(32 + kem.as_ref().len());
        ikm.extend_from_slice(shared.as_bytes());
        ikm.extend_from_slice(kem.as_ref());
        let mut key = vec![0u8; 32];
        let expanded = hkdf::Hkdf::<sha2::Sha256>::new(Some(HISTORY_FILE_SALT), &ikm)
            .expand(snapshot_id, &mut key)
            .map_err(|e| e.to_string());
        ikm.zeroize();
        expanded?;
        Ok(key)
    }
}
