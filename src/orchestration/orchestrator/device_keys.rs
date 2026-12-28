//! Device-key operations, prekey inventory, and the history key adapter.

use super::Orchestrator;
use crate::cfe::CfeError;
use crate::history::{HistoryFailure, session::DeviceKeys};
use crate::invite::{Invite, InviteError, InviteUse};
use zeroize::Zeroizing;

impl Orchestrator {
    /// Our public keys, as a peer takes them to open a session with us. Never an error; a `Result`
    /// because the version-exchange example is compiled against released cores too.
    pub fn get_registration_bundle_fields(
        &self,
    ) -> crate::crypto::Result<crate::crypto::handshake::x3dh::X3DHPublicKeyBundle> {
        Ok(self.lifecycle.keys().registration_bundle())
    }

    // ── Operations with this device's own keys ────────────────────────────────
    // Each of these replaced a platform reading a secret out to do the operation itself. The
    // secret is borrowed here and never copied out.

    /// Ed25519 over `message` with this device's signing key: device auth.
    pub fn sign_with_device_key(&self, message: &[u8]) -> crate::crypto::Result<Vec<u8>> {
        self.lifecycle.keys().sign(message)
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
        Invite::mint(
            user_id,
            self.lifecycle.keys().device_id(),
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
        self.lifecycle
            .keys()
            .open_sealed_to_device(sealed_box)
            .map_err(|e| e.to_string())
    }

    /// The tag our copy for `target_device_id` travels under (`crypto::device_copy_tag`).
    pub fn device_copy_tag(
        &self,
        base_message_id: &str,
        target_device_id: &str,
        peer_identity_public: &[u8],
    ) -> Result<String, String> {
        self.lifecycle
            .keys()
            .device_copy_tag(base_message_id, target_device_id, peer_identity_public)
            .map_err(|e| e.to_string())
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
            .keys()
            .device_copy_tag_matches(tag, base_message_id, peer_identity_public)
    }

    /// The MLS signer: this device's Ed25519 pair. Not in the UDL — it goes straight into an
    /// `MlsStore`, which holds it for the store's lifetime and never returns it.
    pub fn mls_signer(&self) -> (Vec<u8>, Vec<u8>) {
        self.lifecycle.keys().mls_signer()
    }

    /// The history-file (CTHF) channel key on the receiving side
    /// (`KeyManager::history_file_channel_key`).
    pub fn history_file_channel_key(
        &self,
        sender_eph_pub: &[u8],
        kem_key_id: u32,
        kem_ciphertext: &[u8],
        snapshot_id: &[u8],
    ) -> Result<Vec<u8>, String> {
        self.lifecycle.keys().history_file_channel_key(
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
    ) -> crate::crypto::Result<Vec<u8>> {
        self.lifecycle
            .keys()
            .seal_own_recovery_bundle(vault_key, created_at)
    }

    pub fn ensure_hybrid_signature_key(&mut self) -> crate::crypto::Result<Vec<u8>> {
        self.lifecycle.keys_mut().ensure_hybrid_signature_key()
    }

    pub fn hybrid_signature_public_key(&self) -> Option<Vec<u8>> {
        self.lifecycle.keys().hybrid_signature_public_key()
    }

    pub fn sign_hybrid(&self, message: &[u8]) -> crate::crypto::Result<Vec<u8>> {
        self.lifecycle.keys().sign_hybrid(message)
    }

    /// Vouch for a device being linked to this account (`crypto::device_certificate`). Refused
    /// unless `evidence` — what the link QR carried — names exactly these keys.
    pub fn issue_device_certificate(
        &self,
        subject: &crate::crypto::device_certificate::DeviceKeys<'_>,
        evidence: &crate::crypto::device_certificate::LinkEvidence<'_>,
    ) -> Result<Vec<u8>, crate::crypto::device_certificate::CertError> {
        self.lifecycle
            .keys()
            .issue_device_certificate(subject, evidence, self.lifecycle.now_secs())
    }

    /// Flow A, on the new device: the answer to the secret in the old device's QR, over this
    /// device's own keys.
    pub fn device_link_key_proof(
        &self,
        secret: &[u8],
    ) -> Result<[u8; 32], crate::crypto::device_certificate::CertError> {
        self.lifecycle.keys().device_link_key_proof(secret)
    }

    /// Verdicts for the devices the server lists for one account, given the ids of the devices
    /// of that account the platform already trusts. Each trusted device is held to the hybrid key
    /// this core pinned for it, when a session to it was ever opened.
    pub fn judge_peer_devices(
        &self,
        trusted_device_ids: &[String],
        offered: &[crate::crypto::device_certificate::OfferedDevice<'_>],
    ) -> Vec<crate::crypto::device_certificate::DeviceVerdict> {
        crate::crypto::device_certificate::judge(&self.trusted_devices(trusted_device_ids), offered)
    }

    pub(super) fn trusted_devices(
        &self,
        ids: &[String],
    ) -> Vec<crate::crypto::device_certificate::TrustedDevice> {
        ids.iter()
            .map(|id| crate::crypto::device_certificate::TrustedDevice {
                device_id: id.clone(),
                hybrid_pin: self.lifecycle.pinned_hybrid_identity(id).copied(),
            })
            .collect()
    }

    /// Build the canonical X3DH prekey signature message (used for both
    /// classic Ed25519 and hybrid ML-DSA signatures).
    pub fn build_x3dh_sign_message(suite_id: u8, public_key: &[u8]) -> Vec<u8> {
        crate::crypto::handshake::signing::build_x3dh_sign_message(suite_id, public_key)
    }

    /// Build the bind message for hybrid identity cross-signature.
    pub fn build_hybrid_identity_bind_message(hybrid_public: &[u8]) -> Vec<u8> {
        crate::crypto::handshake::signing::build_hybrid_identity_bind_message(hybrid_public)
    }

    /// Ensure hybrid key and sign the standard prekey message with it.
    pub fn sign_hybrid_prekey(
        &mut self,
        suite_id: u8,
        public_key: &[u8],
    ) -> crate::crypto::Result<Vec<u8>> {
        self.lifecycle
            .keys_mut()
            .sign_hybrid_prekey(suite_id, public_key)
    }

    /// Import an existing hybrid signature private key (for migration from legacy separate keychain storage).
    /// After this, the hybrid key is owned by the core and will be persisted in CFE private keys.
    pub fn import_hybrid_signature_private_key(
        &mut self,
        priv_bytes: Vec<u8>,
    ) -> crate::crypto::Result<()> {
        self.lifecycle
            .keys_mut()
            .set_hybrid_signature_private(priv_bytes)
    }

    /// Returns `(key_id, public_key_bytes)` pairs for the new OTPKs.
    pub fn generate_otpks(&mut self, count: u32) -> Result<Vec<(u32, Vec<u8>)>, String> {
        self.lifecycle
            .keys_mut()
            .generate_one_time_prekeys(count)
            .map_err(|e| format!("Failed to generate OTPKs: {e}"))
    }

    pub fn otpk_count(&self) -> u32 {
        self.lifecycle.keys().one_time_prekey_count() as u32
    }

    /// Prune OTPKs below `min_keep_id` after a replace-all upload converged the server set.
    pub fn prune_otpks_below(&mut self, min_keep_id: u32) -> u32 {
        self.lifecycle
            .keys_mut()
            .prune_one_time_prekeys_below(min_keep_id) as u32
    }

    // ── Kyber prekeys (ML-KEM-1024, PQXDH v2) ─────────────────────────────────
    //
    // Every mutation changes the `KyberPrivateKeys` blob; the platform persists
    // `export_kyber_prekeys_cfe()` after each one, as it does the X25519 pool.

    pub fn generate_kyber_one_time_prekeys(
        &mut self,
        count: u32,
    ) -> crate::crypto::Result<Vec<crate::crypto::kyber_prekeys::KyberPrekeyUpload>> {
        let now = self.lifecycle.now_secs();
        self.lifecycle
            .keys_mut()
            .generate_kyber_one_time_prekeys(count, now)
    }

    pub fn kyber_one_time_prekey_count(&self) -> u32 {
        self.lifecycle.keys().kyber_one_time_prekey_count() as u32
    }

    pub fn prune_kyber_one_time_prekeys_below(&mut self, min_keep_id: u32) -> u32 {
        self.lifecycle
            .keys_mut()
            .prune_kyber_one_time_prekeys_below(min_keep_id) as u32
    }

    pub fn begin_kyber_spk_rotation(
        &mut self,
    ) -> crate::crypto::Result<crate::crypto::kyber_prekeys::KyberPrekeyUpload> {
        let now = self.lifecycle.now_secs();
        self.lifecycle.keys_mut().begin_kyber_spk_rotation(now)
    }

    pub fn commit_kyber_spk_rotation(&mut self) -> bool {
        let now = self.lifecycle.now_secs();
        self.lifecycle.keys_mut().commit_kyber_spk_rotation(now)
    }

    pub fn rollback_kyber_spk_rotation(&mut self) {
        self.lifecycle.keys_mut().rollback_kyber_spk_rotation();
    }

    pub fn current_kyber_spk_upload(
        &self,
    ) -> crate::crypto::Result<Option<crate::crypto::kyber_prekeys::KyberPrekeyUpload>> {
        self.lifecycle.keys().current_kyber_spk_upload()
    }

    pub fn export_kyber_prekeys_cfe(&self) -> Result<Vec<u8>, CfeError> {
        self.lifecycle.keys().export_kyber_prekeys_cfe()
    }

    pub fn import_kyber_prekeys_cfe(&mut self, data: &[u8]) -> Result<(), CfeError> {
        let now = self.lifecycle.now_secs();
        self.lifecycle
            .keys_mut()
            .import_kyber_prekeys_cfe(data, now)
    }

    pub fn export_private_keys_cfe(&self) -> Result<Vec<u8>, String> {
        self.lifecycle
            .keys()
            .export_private_keys_cfe()
            .map_err(|e| e.to_string())
    }

    pub fn export_otpks_cfe(&self) -> Result<Vec<u8>, CfeError> {
        self.lifecycle.keys().export_one_time_prekeys_cfe()
    }

    pub fn import_otpks_cfe(&mut self, data: &[u8]) -> Result<(), String> {
        self.lifecycle
            .keys_mut()
            .import_one_time_prekeys_cfe(data)
            .map_err(|e| e.to_string())
    }

    /// Start changing both signed prekeys. See `KeyManager::begin_spk_rotation`. The platform
    /// saves the key record and the Kyber blob before it sends the keys.
    pub fn begin_spk_rotation(
        &mut self,
    ) -> crate::crypto::Result<crate::crypto::keys::SpkRotation> {
        let now = self.lifecycle.now_secs();
        self.lifecycle.keys_mut().begin_spk_rotation(now)
    }

    /// The server took them. See `KeyManager::commit_spk_rotation`; the platform saves both again.
    pub fn commit_spk_rotation(&mut self, classic_key_id: u32, kyber_key_id: u32) -> bool {
        let now = self.lifecycle.now_secs();
        self.lifecycle
            .keys_mut()
            .commit_spk_rotation(classic_key_id, kyber_key_id, now)
    }
}

impl DeviceKeys for Orchestrator {
    fn judge_account(
        &self,
        trusted: &[String],
        account: &[crate::crypto::device_certificate::OfferedDevice<'_>],
    ) -> Vec<crate::crypto::device_certificate::DeviceVerdict> {
        self.judge_peer_devices(trusted, account)
    }

    fn identity_public(&self) -> Result<[u8; 32], HistoryFailure> {
        self.lifecycle
            .keys()
            .identity_public_key()
            .as_slice()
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
            .lifecycle
            .keys()
            .decapsulate_with_kyber_prekey(key_id, kem_ct)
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
