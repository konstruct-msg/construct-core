use super::super::device::{
    DeviceCertError, DeviceCertKeys, DeviceLinkEvidence, KtInclusionProof, KtSignedTreeHead,
    KtVerdicts, OfferedPeerDevice, PeerDeviceVerdict,
};
use super::super::error::{CryptoError, serialization_failed};
use super::super::keys::{KyberPrekeyUpload, OtpkPair, RegistrationBundleFields, RotatedSpkBundle};
use super::super::sealed::{CertificateVerdict, SenderCertificate};

use super::OrchestratorCore;
use crate::invite::{Invite, InviteError, InviteUse};

impl OrchestratorCore {
    /// Typed registration bundle fields — raw bytes across the FFI boundary.
    pub fn get_registration_bundle_fields(&self) -> Result<RegistrationBundleFields, CryptoError> {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let bundle = orch
            .get_registration_bundle_fields()
            .map_err(|_| CryptoError::InitializationFailed)?;
        Ok(RegistrationBundleFields::from(bundle))
    }

    pub fn export_private_keys(&self) -> Result<Vec<u8>, CryptoError> {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.export_private_keys_cfe()
            .map_err(|e| serialization_failed("orchestrator export_private_keys", e))
    }

    pub fn sign_bundle_data(&self, bundle_data_json: Vec<u8>) -> Result<Vec<u8>, CryptoError> {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.sign_bundle_bytes(&bundle_data_json)
            .map_err(|_| CryptoError::InitializationFailed)
    }

    // ── Hybrid PQ identity signature (owned by core) ──────────────────────────
    /// Ensure (generate if needed) the hybrid sig key. Returns the 1984 B public key.
    pub fn ensure_hybrid_signature_key(&self) -> Result<Vec<u8>, CryptoError> {
        let mut orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.ensure_hybrid_signature_key()
            .map_err(|_| CryptoError::InitializationFailed)
    }

    /// Current hybrid public (if ensured), 1984 B.
    pub fn hybrid_signature_public_key(&self) -> Option<Vec<u8>> {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.hybrid_signature_public_key()
    }

    /// Sign with the hybrid identity key (must have been ensured). 3373 B sig.
    pub fn sign_hybrid(&self, message: Vec<u8>) -> Result<Vec<u8>, CryptoError> {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.sign_hybrid(&message)
            .map_err(|_| CryptoError::InitializationFailed)
    }

    // ── Device certificates ──────────────────────────────────────────────────

    pub fn issue_device_certificate(
        &self,
        subject: DeviceCertKeys,
        evidence: DeviceLinkEvidence,
    ) -> Result<Vec<u8>, DeviceCertError> {
        use crate::crypto::device_certificate::LinkEvidence;
        let evidence = match &evidence {
            DeviceLinkEvidence::QrFingerprint { fingerprint } => {
                LinkEvidence::QrFingerprint(fingerprint)
            }
            DeviceLinkEvidence::QrSecret { secret, proof } => {
                LinkEvidence::QrSecret { secret, proof }
            }
        };
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        Ok(orch.issue_device_certificate(&subject.view(), &evidence)?)
    }

    pub fn device_link_key_proof(&self, secret: Vec<u8>) -> Result<Vec<u8>, DeviceCertError> {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        Ok(orch.device_link_key_proof(&secret)?.to_vec())
    }

    pub fn judge_peer_devices(
        &self,
        trusted_device_ids: Vec<String>,
        offered: Vec<OfferedPeerDevice>,
    ) -> Vec<PeerDeviceVerdict> {
        let views: Vec<crate::crypto::device_certificate::OfferedDevice<'_>> = offered
            .iter()
            .map(|d| crate::crypto::device_certificate::OfferedDevice {
                device_id: &d.device_id,
                keys: d.keys.view(),
                certificate: d.certificate.as_deref(),
            })
            .collect();
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.judge_peer_devices(&trusted_device_ids, &views)
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn sign_with_device_key(&self, message: Vec<u8>) -> Result<Vec<u8>, CryptoError> {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.sign_with_device_key(&message)
            .map_err(|_| CryptoError::InitializationFailed)
    }

    pub fn mint_invite(
        &self,
        user_id: String,
        server: String,
        addr: Vec<u8>,
        purpose: InviteUse,
        now_s: i64,
    ) -> Result<Invite, InviteError> {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.mint_invite(&user_id, &server, &addr, purpose, now_s)
    }

    pub fn open_sealed_to_device(&self, sealed_box: Vec<u8>) -> Result<Vec<u8>, CryptoError> {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.open_sealed_to_device(&sealed_box)
            .map_err(|message| CryptoError::DecryptionFailed { detail: message })
    }

    pub fn seal_own_recovery_bundle(
        &self,
        vault_key: Vec<u8>,
        created_at: i64,
    ) -> Result<Vec<u8>, CryptoError> {
        let key: [u8; 32] = vault_key
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyData)?;
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.seal_own_recovery_bundle(&key, created_at)
            .map_err(|message| CryptoError::EncryptionFailed { detail: message })
    }

    pub fn build_x3dh_sign_message(&self, suite_id: u8, public_key: Vec<u8>) -> Vec<u8> {
        // Pure function, no lock needed. We still go through the type for consistency.
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        // Drop the guard immediately; build doesn't mutate or read instance state.
        drop(orch);
        crate::orchestration::Orchestrator::build_x3dh_sign_message(suite_id, &public_key)
    }

    pub fn build_hybrid_identity_bind_message(&self, hybrid_public_key: Vec<u8>) -> Vec<u8> {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        drop(orch);
        crate::orchestration::Orchestrator::build_hybrid_identity_bind_message(&hybrid_public_key)
    }

    /// Ensure hybrid key + sign the standard X3DH prekey sign message with the hybrid key.
    pub fn sign_hybrid_prekey(
        &self,
        suite_id: u8,
        public_key: Vec<u8>,
    ) -> Result<Vec<u8>, CryptoError> {
        let mut orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.sign_hybrid_prekey(suite_id, &public_key)
            .map_err(|_| CryptoError::InitializationFailed)
    }

    /// Import legacy hybrid private key into core ownership (for migration from separate keychain storage).
    pub fn import_hybrid_signature_private_key(
        &self,
        priv_bytes: Vec<u8>,
    ) -> Result<(), CryptoError> {
        let mut orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.import_hybrid_signature_private_key(priv_bytes)
            .map_err(|_| CryptoError::InitializationFailed)
    }

    /// The server's certificate-signing keys. See `Orchestrator::set_trusted_server_keys`.
    pub fn set_trusted_server_keys(&self, keys: Vec<Vec<u8>>) {
        let mut orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.set_trusted_server_keys(keys);
    }

    /// Delegations of the server's hybrid keys. See `Orchestrator::admit_server_delegations`.
    pub fn admit_server_delegations(&self, delegations: Vec<Vec<u8>>) -> u32 {
        let mut orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.admit_server_delegations(delegations)
    }

    /// The label for a sender certificate. See `SenderCertificate::verdict`.
    pub fn certificate_verdict(&self, certificate: SenderCertificate) -> CertificateVerdict {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.certificate_verdict(&certificate)
    }

    /// Judge a bundle's KT proofs. See `Orchestrator::verify_kt_proofs`. A hybrid key without its
    /// proof, or the reverse, judges the identity proof alone.
    pub fn verify_kt_proofs(
        &self,
        device_id: String,
        identity_key: Vec<u8>,
        identity_proof: KtInclusionProof,
        hybrid_identity_key: Option<Vec<u8>>,
        hybrid_proof: Option<KtInclusionProof>,
        tree_head: Option<KtSignedTreeHead>,
    ) -> KtVerdicts {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let hybrid = hybrid_identity_key.as_deref().zip(hybrid_proof.as_ref());
        let (identity, hybrid) = orch.verify_kt_proofs(
            &device_id,
            &identity_key,
            &identity_proof,
            hybrid,
            tree_head.as_ref(),
        );
        KtVerdicts { identity, hybrid }
    }

    pub fn prekeys_available_count(&self) -> u32 {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.prekeys_available()
    }

    pub fn generate_one_time_prekeys(&self, count: u32) -> Result<Vec<OtpkPair>, CryptoError> {
        let mut orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let pairs = orch
            .generate_otpks(count)
            .map_err(|_| CryptoError::InitializationFailed)?;
        Ok(pairs
            .into_iter()
            .map(|(key_id, public_key)| OtpkPair { key_id, public_key })
            .collect())
    }

    pub fn one_time_prekey_count(&self) -> u32 {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.otpk_count()
    }

    pub fn export_one_time_prekeys(&self) -> Result<Vec<u8>, CryptoError> {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.export_otpks_cfe()
            .map_err(|e| serialization_failed("orchestrator export_one_time_prekeys", e))
    }

    pub fn import_one_time_prekeys(&self, data: Vec<u8>) -> Result<(), CryptoError> {
        let mut orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.import_otpks_cfe(&data)
            .map_err(|e| serialization_failed("orchestrator import_one_time_prekeys", e))
    }

    /// Prune stored OTPK private keys with `key_id < min_keep_id`; returns the number removed.
    /// Call after a successful replace-all upload — the server set is then exactly the new
    /// batch, so older keys can never be referenced by a future bundle fetch.
    pub fn prune_one_time_prekeys_below(&self, min_keep_id: u32) -> u32 {
        let mut orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.prune_otpks_below(min_keep_id)
    }

    pub fn generate_kyber_one_time_prekeys(
        &self,
        count: u32,
    ) -> Result<Vec<KyberPrekeyUpload>, CryptoError> {
        let mut orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let records = orch.generate_kyber_one_time_prekeys(count).map_err(|e| {
            tracing::error!(target: "crypto::uniffi", error = %e, "generate_kyber_one_time_prekeys failed");
            CryptoError::InitializationFailed
        })?;
        Ok(records.into_iter().map(KyberPrekeyUpload::from).collect())
    }

    pub fn kyber_one_time_prekey_count(&self) -> u32 {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.kyber_one_time_prekey_count()
    }

    pub fn prune_kyber_one_time_prekeys_below(&self, min_keep_id: u32) -> u32 {
        let mut orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.prune_kyber_one_time_prekeys_below(min_keep_id)
    }

    pub fn begin_kyber_spk_rotation(&self) -> Result<KyberPrekeyUpload, CryptoError> {
        let mut orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.begin_kyber_spk_rotation()
            .map(KyberPrekeyUpload::from)
            .map_err(|e| {
                tracing::error!(target: "crypto::uniffi", error = %e, "begin_kyber_spk_rotation failed");
                CryptoError::InitializationFailed
            })
    }

    pub fn commit_kyber_spk_rotation(&self) -> bool {
        let mut orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.commit_kyber_spk_rotation()
    }

    pub fn rollback_kyber_spk_rotation(&self) {
        let mut orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.rollback_kyber_spk_rotation();
    }

    pub fn current_kyber_spk_upload(&self) -> Result<Option<KyberPrekeyUpload>, CryptoError> {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.current_kyber_spk_upload()
            .map(|r| r.map(KyberPrekeyUpload::from))
            .map_err(|e| {
                tracing::error!(target: "crypto::uniffi", error = %e, "current_kyber_spk_upload failed");
                CryptoError::InitializationFailed
            })
    }

    pub fn kyber_prekey_decapsulate(
        &self,
        key_id: u32,
        ciphertext: Vec<u8>,
    ) -> Result<Vec<u8>, CryptoError> {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.kyber_prekey_decapsulate(key_id, &ciphertext)
            .map(crate::crypto::SecretBytes::into_vec)
            .map_err(|e| {
                tracing::warn!(target: "crypto::uniffi", key_id, error = %e, "kyber_prekey_decapsulate failed");
                CryptoError::DecryptionFailed { detail: e }
            })
    }

    pub fn export_kyber_prekeys(&self) -> Result<Vec<u8>, CryptoError> {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.export_kyber_prekeys_cfe()
            .map_err(|e| serialization_failed("orchestrator export_kyber_prekeys", e))
    }

    pub fn import_kyber_prekeys(&self, data: Vec<u8>) -> Result<(), CryptoError> {
        let mut orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.import_kyber_prekeys_cfe(&data)
            .map_err(|e| serialization_failed("orchestrator import_kyber_prekeys", e))
    }

    pub fn set_local_user_id(&self, user_id: String) {
        let mut orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.set_my_user_id(user_id);
    }

    pub fn rotate_signed_prekey(&self) -> Result<RotatedSpkBundle, CryptoError> {
        let mut orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let (key_id, public_key, signature) = orch
            .rotate_spk()
            .map_err(|_| CryptoError::InitializationFailed)?;
        Ok(RotatedSpkBundle {
            key_id,
            public_key,
            signature,
        })
    }
}
