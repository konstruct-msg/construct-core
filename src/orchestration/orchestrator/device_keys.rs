//! Device-key operations, prekey inventory, and the history key adapter.

use super::Orchestrator;
use crate::device_id::derive_device_id;
use crate::history::{HistoryFailure, session::DeviceKeys};
use crate::invite::{Invite, InviteError, InviteUse};
use zeroize::Zeroizing;

impl Orchestrator {
    /// Typed registration bundle fields (no JSON).
    pub fn get_registration_bundle_fields(
        &self,
    ) -> Result<crate::crypto::handshake::x3dh::X3DHPublicKeyBundle, String> {
        self.lifecycle
            .export_x3dh_registration_bundle()
            .map_err(|e| e.to_string())
    }

    /// Raw Ed25519 signing secret key bytes.
    pub fn get_signing_key_bytes(&self) -> Result<Vec<u8>, String> {
        self.lifecycle
            .signing_secret_key_bytes()
            .map_err(|e| e.to_string())
    }

    /// Raw X25519 identity secret key bytes.
    pub fn get_identity_key_bytes(&self) -> Result<Vec<u8>, String> {
        self.lifecycle
            .identity_secret_key_bytes()
            .map_err(|e| e.to_string())
    }

    // ── Operations with this device's own keys ────────────────────────────────
    // Each of these replaced a platform reading a secret out (`get_signing_key_bytes`,
    // `get_identity_key_bytes`, a Keychain copy of either) to do the operation itself. The secret
    // is borrowed here and never copied out.

    /// Ed25519 over `message` with this device's signing key: device auth.
    pub fn sign_with_device_key(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        self.lifecycle
            .sign_with_device_key(message)
            .map_err(|e| e.to_string())
    }

    /// A fresh invite from this device. The device it names is derived from the key it is signed
    /// beside, as a redeemer checks it.
    pub fn mint_invite(
        &self,
        user_id: &str,
        server: &str,
        addr: &[u8],
        purpose: InviteUse,
        now: i64,
    ) -> Result<Invite, InviteError> {
        let identity = self
            .get_registration_bundle_fields()
            .map_err(|_| InviteError::SigningFailed)?
            .identity_public;
        Invite::mint(
            user_id,
            derive_device_id(&identity),
            server,
            addr,
            purpose,
            now,
            |message| {
                self.sign_with_device_key(message)
                    .map_err(|_| InviteError::SigningFailed)
            },
        )
    }

    /// Open a box sealed to this device's X25519 identity key — a sender certificate, a
    /// sibling's device metadata.
    pub fn open_sealed_to_device(&self, sealed_box: &[u8]) -> Result<Vec<u8>, String> {
        self.lifecycle.open_sealed_to_device(sealed_box)
    }

    /// The tag our copy for `target_device_id` travels under (`crypto::device_copy_tag`).
    pub fn device_copy_tag(
        &self,
        base_message_id: &str,
        target_device_id: &str,
        peer_identity_public: &[u8],
    ) -> Result<String, String> {
        self.lifecycle
            .device_copy_tag(base_message_id, target_device_id, peer_identity_public)
    }

    /// Whether `tag` was written for this device by the device behind `peer_identity_public`.
    /// This device's id is derived from its own identity key, not taken from the caller: a caller
    /// passing the account id or a sibling's id would read every copy as foreign.
    pub fn device_copy_tag_matches(
        &self,
        tag: &str,
        base_message_id: &str,
        peer_identity_public: &[u8],
    ) -> bool {
        self.lifecycle
            .device_copy_tag_matches(tag, base_message_id, peer_identity_public)
    }

    /// The MLS signer: this device's Ed25519 pair. Not in the UDL — it goes straight into an
    /// `MlsStore`, which holds it for the store's lifetime and never returns it.
    pub fn mls_signer(&self) -> Result<(Vec<u8>, Vec<u8>), String> {
        self.lifecycle.mls_signer().map_err(|e| e.to_string())
    }

    /// The history-file (CTHF) channel key on the receiving side:
    /// `HKDF-SHA256(ikm = X25519(identity, sender_eph) ‖ ML-KEM decapsulation of kem_ciphertext,
    /// salt = "construct_history_file_v1", info = snapshot_id)`, 32 bytes. The same schedule as
    /// the Swift `TransferCrypto.deriveChannelKey(salt: .file)` it replaces on the receiver.
    ///
    /// Returns the channel key rather than the X25519 output on purpose: a bare agreement with the
    /// identity key would open every box sealed to this device. The device identity secret
    /// remains with the `Client`.
    pub fn history_file_channel_key(
        &self,
        sender_eph_pub: &[u8],
        kem_key_id: u32,
        kem_ciphertext: &[u8],
        snapshot_id: &[u8],
    ) -> Result<Vec<u8>, String> {
        self.lifecycle.history_file_channel_key(
            sender_eph_pub,
            kem_key_id,
            kem_ciphertext,
            snapshot_id,
        )
    }

    /// This device's social-recovery bundle, sealed under `vault_key`. The bundle carries the
    /// device keys by design — it is the backup — so they are packed and sealed here and only the
    /// ciphertext leaves; the platform read them from Keychain copies until 2026-09-29.
    pub fn seal_own_recovery_bundle(
        &self,
        vault_key: &[u8; 32],
        created_at: i64,
    ) -> Result<Vec<u8>, String> {
        self.lifecycle
            .seal_own_recovery_bundle(vault_key, created_at)
            .map_err(|e| e.to_string())
    }

    // Hybrid signature key ownership (centralized; all crypto key material lives here)
    pub fn ensure_hybrid_signature_key(&mut self) -> Result<Vec<u8>, String> {
        self.lifecycle
            .ensure_hybrid_signature_key()
            .map_err(|e| e.to_string())
    }

    pub fn hybrid_signature_public_key(&self) -> Option<Vec<u8>> {
        self.lifecycle.hybrid_signature_public_key()
    }

    pub fn sign_hybrid(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        self.lifecycle
            .sign_hybrid(message)
            .map_err(|e| e.to_string())
    }

    /// Vouch for a device being linked to this account (`crypto::device_certificate`). Refused
    /// unless `evidence` — what the link QR carried — names exactly these keys.
    pub fn issue_device_certificate(
        &self,
        subject: &crate::crypto::device_certificate::DeviceKeys<'_>,
        evidence: &crate::crypto::device_certificate::LinkEvidence<'_>,
    ) -> Result<Vec<u8>, crate::crypto::device_certificate::CertError> {
        self.lifecycle.issue_device_certificate(subject, evidence)
    }

    /// Flow A, on the new device: the answer to the secret in the old device's QR, over this
    /// device's own keys.
    pub fn device_link_key_proof(
        &self,
        secret: &[u8],
    ) -> Result<[u8; 32], crate::crypto::device_certificate::CertError> {
        self.lifecycle.device_link_key_proof(secret)
    }

    /// Verdicts for the devices the server lists for one account, given the ids of the devices
    /// of that account the platform already trusts. Each trusted device is held to the hybrid key
    /// this core pinned for it, when a session to it was ever opened.
    pub fn judge_peer_devices(
        &self,
        trusted_device_ids: &[String],
        offered: &[crate::crypto::device_certificate::OfferedDevice<'_>],
    ) -> Vec<crate::crypto::device_certificate::DeviceVerdict> {
        use crate::crypto::device_certificate::{TrustedDevice, judge};
        let trusted: Vec<TrustedDevice> = trusted_device_ids
            .iter()
            .map(|id| TrustedDevice {
                device_id: id.clone(),
                hybrid_pin: self.lifecycle.pinned_hybrid_identity(id).copied(),
            })
            .collect();
        judge(&trusted, offered)
    }

    /// Build the canonical X3DH prekey signature message (used for both
    /// classic Ed25519 and hybrid ML-DSA signatures).
    pub fn build_x3dh_sign_message(suite_id: u8, public_key: &[u8]) -> Vec<u8> {
        crate::crypto::handshake::signing::build_x3dh_sign_message(suite_id, public_key)
    }

    /// Build the bind message for hybrid identity cross-signature.
    pub fn build_hybrid_identity_bind_message(hybrid_public: &[u8]) -> Vec<u8> {
        crate::crypto::keys::KeyManager::<crate::crypto::suites::classic::ClassicSuiteProvider>::build_hybrid_identity_bind_message(
            hybrid_public,
        )
    }

    /// Ensure hybrid key and sign the standard prekey message with it.
    pub fn sign_hybrid_prekey(
        &mut self,
        suite_id: u8,
        public_key: &[u8],
    ) -> Result<Vec<u8>, String> {
        self.lifecycle
            .sign_hybrid_prekey(suite_id, public_key)
            .map_err(|e| e.to_string())
    }

    /// Import an existing hybrid signature private key (for migration from legacy separate keychain storage).
    /// After this, the hybrid key is owned by the core and will be persisted in CFE private keys.
    pub fn import_hybrid_signature_private_key(
        &mut self,
        priv_bytes: Vec<u8>,
    ) -> Result<(), String> {
        self.lifecycle
            .import_hybrid_signature_private_key(priv_bytes)
            .map_err(|e| e.to_string())
    }

    pub fn sign_bundle_bytes(&self, data: &[u8]) -> Result<Vec<u8>, String> {
        self.sign_with_device_key(data)
    }

    pub fn prekeys_available(&self) -> u32 {
        self.lifecycle.signed_prekey_count() as u32
    }

    /// Returns `(key_id, public_key_bytes)` pairs for the new OTPKs.
    pub fn generate_otpks(&mut self, count: u32) -> Result<Vec<(u32, Vec<u8>)>, String> {
        self.lifecycle.generate_one_time_prekeys(count)
    }

    pub fn otpk_count(&self) -> u32 {
        self.lifecycle.one_time_prekey_count() as u32
    }

    /// Prune OTPKs below `min_keep_id` after a replace-all upload converged the server set.
    pub fn prune_otpks_below(&mut self, min_keep_id: u32) -> u32 {
        self.lifecycle.prune_one_time_prekeys_below(min_keep_id) as u32
    }

    // ── Kyber prekeys (ML-KEM-1024, PQXDH v2) ─────────────────────────────────
    //
    // Every mutation changes the `KyberPrivateKeys` blob; the platform persists
    // `export_kyber_prekeys_cfe()` after each one, as it does the X25519 pool.

    pub fn generate_kyber_one_time_prekeys(
        &mut self,
        count: u32,
    ) -> Result<Vec<crate::crypto::kyber_prekeys::KyberPrekeyUpload>, String> {
        self.lifecycle
            .generate_kyber_one_time_prekeys(count)
            .map_err(|e| e.to_string())
    }

    pub fn kyber_one_time_prekey_count(&self) -> u32 {
        self.lifecycle.kyber_one_time_prekey_count() as u32
    }

    pub fn prune_kyber_one_time_prekeys_below(&mut self, min_keep_id: u32) -> u32 {
        self.lifecycle
            .prune_kyber_one_time_prekeys_below(min_keep_id) as u32
    }

    pub fn begin_kyber_spk_rotation(
        &mut self,
    ) -> Result<crate::crypto::kyber_prekeys::KyberPrekeyUpload, String> {
        self.lifecycle
            .begin_kyber_spk_rotation()
            .map_err(|e| e.to_string())
    }

    pub fn commit_kyber_spk_rotation(&mut self) -> bool {
        self.lifecycle.commit_kyber_spk_rotation()
    }

    pub fn rollback_kyber_spk_rotation(&mut self) {
        self.lifecycle.rollback_kyber_spk_rotation();
    }

    pub fn current_kyber_spk_upload(
        &self,
    ) -> Result<Option<crate::crypto::kyber_prekeys::KyberPrekeyUpload>, String> {
        self.lifecycle
            .current_kyber_spk_upload()
            .map_err(|e| e.to_string())
    }

    pub fn kyber_prekey_decapsulate(
        &self,
        key_id: u32,
        ciphertext: &[u8],
    ) -> Result<crate::crypto::SecretBytes, String> {
        self.lifecycle
            .kyber_prekey_decapsulate(key_id, ciphertext)
            .map_err(|e| e.to_string())
    }

    pub fn export_kyber_prekeys_cfe(&self) -> Result<Vec<u8>, String> {
        self.lifecycle
            .export_kyber_prekeys_cfe()
            .map_err(|e| e.to_string())
    }

    pub fn import_kyber_prekeys_cfe(&mut self, data: &[u8]) -> Result<(), String> {
        self.lifecycle
            .import_kyber_prekeys_cfe(data)
            .map_err(|e| e.to_string())
    }

    pub fn export_private_keys_cfe(&self) -> Result<Vec<u8>, String> {
        self.lifecycle.export_private_keys_cfe()
    }

    pub fn export_otpks_cfe(&self) -> Result<Vec<u8>, String> {
        self.lifecycle
            .export_one_time_prekeys_cfe()
            .map_err(|e| e.to_string())
    }

    pub fn import_otpks_cfe(&mut self, data: &[u8]) -> Result<(), String> {
        let snapshot = crate::crypto::keys::OtpkImport::decode(data).map_err(|e| e.to_string())?;
        self.lifecycle.restore_one_time_prekeys(snapshot);
        Ok(())
    }

    pub fn rotate_spk(&mut self) -> Result<(u32, Vec<u8>, Vec<u8>), String> {
        self.lifecycle
            .rotate_signed_prekey_for_upload()
            .map_err(|e| e.to_string())
    }
}

impl DeviceKeys for Orchestrator {
    fn identity_public(&self) -> Result<[u8; 32], HistoryFailure> {
        self.get_registration_bundle_fields()
            .map_err(|_| HistoryFailure::LocalKeysUnavailable)?
            .identity_public
            .try_into()
            .map_err(|_| HistoryFailure::LocalKeysUnavailable)
    }

    fn hybrid_public(&self) -> Result<Vec<u8>, HistoryFailure> {
        self.hybrid_signature_public_key()
            .ok_or(HistoryFailure::LocalKeysUnavailable)
    }

    fn current_kyber_key_id(&self) -> Result<u32, HistoryFailure> {
        self.current_kyber_spk_upload()
            .ok()
            .flatten()
            .map(|spk| spk.key_id)
            .ok_or(HistoryFailure::LocalKeysUnavailable)
    }

    fn sign_hybrid(&self, message: &[u8]) -> Result<Vec<u8>, HistoryFailure> {
        Orchestrator::sign_hybrid(self, message).map_err(|_| HistoryFailure::LocalKeysUnavailable)
    }

    fn kyber_decapsulate(
        &self,
        key_id: u32,
        kem_ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, HistoryFailure> {
        let ss = self
            .kyber_prekey_decapsulate(key_id, kem_ct)
            .map_err(|_| HistoryFailure::KemKeyIdMismatch)?;
        Ok(Zeroizing::new(ss.as_ref().to_vec()))
    }

    fn file_channel_key(
        &self,
        sender_eph: &[u8; 32],
        kem_key_id: u32,
        kem_ct: &[u8],
        snapshot_id: &[u8; 16],
    ) -> Result<Zeroizing<[u8; 32]>, HistoryFailure> {
        let key = self
            .history_file_channel_key(sender_eph, kem_key_id, kem_ct, snapshot_id)
            .map_err(|_| HistoryFailure::KemKeyIdMismatch)?;
        let key = Zeroizing::new(key);
        Ok(Zeroizing::new(
            key[..].try_into().map_err(|_| HistoryFailure::Malformed)?,
        ))
    }
}
