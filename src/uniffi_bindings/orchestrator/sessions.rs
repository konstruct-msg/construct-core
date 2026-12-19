use rand::RngCore;

use crate::crypto::SuiteID;

use super::super::error::{CryptoError, serialization_failed};
use super::super::protocol::{
    BinaryKeyBundle, DecryptedMessageResult, ReorderStats, SessionHealthReport, SessionInitResult,
    binary_bundle_to_x3dh, check_bundle_freshness, kyber_keys_of,
};
use super::super::sealed::SenderCertificate;

use super::events::for_platform;
use super::opened::Late;
use super::{CfeAction, OrchestratorCore};

/// Generate a cryptographically random 32-byte storage key.
/// Each encrypt/decrypt call gets a unique key stored in MessageKeyStore on the Swift side.
/// Deleting the key permanently prevents decryption of the corresponding local ciphertext copy.
fn gen_storage_key() -> Vec<u8> {
    let mut key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut key);
    key.to_vec()
}

// Session initialization result with decrypted first message
// Note: We use UDL definition for UniFFI
/// Mirrors the UDL `ReceivingOpenResult`; see `Orchestrator::open_receiving`.
pub struct ReceivingOpenResult {
    pub opened_device: Option<String>,
    pub opener_message_id: Option<String>,
    pub actions: Vec<CfeAction>,
    pub tried_message_ids: Vec<String>,
    pub dropped_message_ids: Vec<String>,
    pub last_error: Option<String>,
    pub kyber_prekeys: Option<Vec<u8>>,
    pub awaiting_server_key: bool,
}

impl OrchestratorCore {
    /// Suite ID for the active session with `contact_id`. Returns 0 if no session.
    pub fn get_session_suite_id(&self, contact_id: String) -> u16 {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.get_session_suite_id(&contact_id)
    }

    /// How late messages have arrived since the process started (PQR-4).
    pub fn reorder_stats(&self) -> ReorderStats {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.reorder_stats().into()
    }

    /// Return a read-only health report for the session with `contact_id`.
    ///
    /// Returns `None` if no session exists for that contact.
    /// Does **not** mutate any session state.
    pub fn get_session_health(&self, contact_id: String) -> Option<SessionHealthReport> {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.get_session_health(&contact_id)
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

    /// Refused while a message its keys opened waits to be written (`StoreUnavailable`).
    pub fn export_session(&self, contact_id: String) -> Result<Vec<u8>, CryptoError> {
        let orch = self.settled()?;
        orch.export_session_cfe(&contact_id)
            .map_err(|_| CryptoError::SessionNotFound)
    }

    pub fn import_session(&self, contact_id: String, data: Vec<u8>) -> Result<String, CryptoError> {
        let mut orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.import_session_cfe(&contact_id, &data)
            .map_err(|e| serialization_failed("orchestrator import_session", e))
    }

    pub fn get_all_session_contact_ids(&self) -> Vec<String> {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.get_all_session_contact_ids()
    }

    /// Whether the next open with `contact_id` goes without a one-time prekey: asked before the
    /// bundle is fetched, so the platform does not spend one of the peer's on the server for
    /// nothing. The open drops it either way (`Orchestrator::init_session_with_bundle`).
    pub fn opens_without_one_time_prekey(&self, contact_id: String) -> bool {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.opens_without_one_time_prekey(&contact_id)
    }

    /// Asked before every send: an unanswered handshake past its age is retired first
    /// (`Orchestrator::has_session_for_sending`), so the platform opens a new state.
    pub fn has_session(&self, contact_id: String) -> bool {
        let mut orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.has_session_for_sending(&contact_id)
    }

    /// `Orchestrator::plan_control`.
    pub fn plan_control(&self, device_ids: Vec<String>) -> Vec<String> {
        let mut orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.plan_control(&device_ids)
    }

    pub fn init_session(
        &self,
        contact_id: String,
        recipient_bundle: BinaryKeyBundle,
    ) -> Result<String, CryptoError> {
        check_bundle_freshness(&recipient_bundle)?;
        self.init_session_inner(contact_id, recipient_bundle, false)
    }

    /// Degraded INITIATOR init: skips ONLY the SPK age-staleness reject. All other
    /// validation (`check_bundle_freshness`'s kyber-epoch requirement, the bundle
    /// signature verified inside the X3DH agreement) still applies. See the
    /// `stale-peer-reachability` decision record. The caller flags the session at-risk.
    pub fn init_session_allowing_stale(
        &self,
        contact_id: String,
        recipient_bundle: BinaryKeyBundle,
    ) -> Result<String, CryptoError> {
        // Still refuse a PQ bundle with no Kyber SPK — that is a correctness failure
        // (silent downgrade to classical-only), not a freshness concern.
        if recipient_bundle.suite_id == SuiteID::PQ_HYBRID.as_u16()
            && recipient_bundle.kyber_spk_rotation_epoch == 0
        {
            return Err(CryptoError::InvalidKeyData);
        }
        self.init_session_inner(contact_id, recipient_bundle, true)
    }

    /// The answer to `CfeAction::OpenSession`: open a session, replacing the one held only once
    /// the new one exists. See `Orchestrator::reopen_session_with_bundle`.
    pub fn reopen_session(
        &self,
        contact_id: String,
        recipient_bundle: BinaryKeyBundle,
    ) -> Result<String, CryptoError> {
        if let Err(e) = check_bundle_freshness(&recipient_bundle) {
            // Refused before the orchestrator saw it, so its own refusal path never ran.
            self.inner
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .reopen_refused(&contact_id);
            return Err(e);
        }
        self.open_session_inner(contact_id, recipient_bundle, false, true)
    }

    /// `reopen_session` for a bundle past the SPK age limit: what `init_session_allowing_stale` is
    /// to `init_session`, with the same check kept. The caller flags the session at-risk.
    pub fn reopen_session_allowing_stale(
        &self,
        contact_id: String,
        recipient_bundle: BinaryKeyBundle,
    ) -> Result<String, CryptoError> {
        if recipient_bundle.suite_id == SuiteID::PQ_HYBRID.as_u16()
            && recipient_bundle.kyber_spk_rotation_epoch == 0
        {
            self.inner
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .reopen_refused(&contact_id);
            return Err(CryptoError::InvalidKeyData);
        }
        self.open_session_inner(contact_id, recipient_bundle, true, true)
    }

    fn init_session_inner(
        &self,
        contact_id: String,
        recipient_bundle: BinaryKeyBundle,
        allow_stale: bool,
    ) -> Result<String, CryptoError> {
        self.open_session_inner(contact_id, recipient_bundle, allow_stale, false)
    }

    fn open_session_inner(
        &self,
        contact_id: String,
        recipient_bundle: BinaryKeyBundle,
        allow_stale: bool,
        replace: bool,
    ) -> Result<String, CryptoError> {
        let parsed = binary_bundle_to_x3dh(&recipient_bundle);
        let mut orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let public_bundle = match parsed {
            Ok(bundle) => bundle,
            Err(e) => {
                if replace {
                    orch.reopen_refused(&contact_id);
                }
                return Err(e);
            }
        };
        if let Some(regressed) =
            orch.spk_epoch_regression(&contact_id, public_bundle.spk_rotation_epoch)
        {
            if replace {
                orch.reopen_refused(&contact_id);
            }
            return Err(CryptoError::PeerSpkEpochRegressed {
                received: regressed.received,
                known: regressed.known,
            });
        }
        let open = if replace {
            crate::orchestration::orchestrator::Orchestrator::reopen_session_with_bundle
        } else {
            crate::orchestration::orchestrator::Orchestrator::init_session_with_bundle
        };
        open(
            &mut orch,
            &contact_id,
            public_bundle,
            kyber_keys_of(&recipient_bundle),
            allow_stale,
        )
        .map_err(|refusal| match refusal {
            crate::orchestration::OpenRefusal::PqRequired { reason, .. } => {
                CryptoError::PqRequired { reason }
            }
            crate::orchestration::OpenRefusal::Other(message) => {
                CryptoError::SessionInitializationFailed { detail: message }
            }
        })
    }

    /// Whether any of `devices` is opening a session with us right now. See
    /// `Orchestrator::peer_handshake_held`.
    pub fn peer_handshake_held(&self, devices: Vec<String>) -> bool {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.peer_handshake_held(&devices)
    }

    /// How many messages wait for a session with `contact_id`.
    pub fn pending_message_count(&self, contact_id: String) -> u32 {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.pending_message_count(&contact_id) as u32
    }

    /// Open a receiving session from what the core holds under `device`. See
    /// `Orchestrator::open_receiving`.
    ///
    /// `StoreUnavailable`: what it opened could not be written. Nothing is lost and nothing is given
    /// up — the answer comes with the next event that can write it.
    pub fn open_receiving(&self, device: String) -> Result<ReceivingOpenResult, CryptoError> {
        let mut orch = self.settled()?;
        let open = orch.open_receiving(&device);
        // Before the burned prekeys are taken: they may go only once the message they opened is kept.
        let actions = self
            .answer(&mut orch, open.actions, Late::Bring)
            .map(for_platform)?;
        Ok(ReceivingOpenResult {
            opened_device: open.opened_device,
            opener_message_id: open.opener_message_id,
            actions,
            tried_message_ids: open.tried_message_ids,
            dropped_message_ids: open.dropped_message_ids,
            last_error: open.last_error,
            kyber_prekeys: orch.take_kyber_prekeys_to_persist(),
            awaiting_server_key: open.awaiting_server_key,
        })
    }

    /// RESPONDER init of one message outside the queue, from the key its sender certificate names.
    /// See `Orchestrator::receiving_from_certificate`.
    pub fn init_receiving_session_from_wire_payload(
        &self,
        sender_certificate: SenderCertificate,
        wire_payload: Vec<u8>,
    ) -> Result<SessionInitResult, CryptoError> {
        let mut orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let (session_id, plaintext) = orch
            .receiving_from_certificate(&sender_certificate, &wire_payload)
            .map_err(|e| CryptoError::SessionInitializationFailed { detail: e })?;
        Ok(SessionInitResult {
            session_id,
            decrypted_message: plaintext,
            storage_key: gen_storage_key(),
            kyber_prekeys: orch.take_kyber_prekeys_to_persist(),
        })
    }

    /// Encrypt for `contact_id` and return the wire payload, handshake header and every other
    /// field included. The platform sends the bytes as they are: a copy rebuilt from components
    /// is how fields went missing on the way (the PQ-ratchet tags; the PN field; the answer to a
    /// KEM identity key — decisions/responder-authenticates-initiator-by-kem.md).
    pub fn encrypt_to_wire(
        &self,
        contact_id: String,
        plaintext: Vec<u8>,
    ) -> Result<Vec<u8>, CryptoError> {
        // The session moved by it must be saved, and cannot be while an opened message waits.
        let mut orch = self.settled()?;
        orch.encrypt_bytes_for(&contact_id, &plaintext)
            .map_err(|e| CryptoError::EncryptionFailed { detail: e })
    }

    /// Decrypt a wire payload from `contact_id` on the states held with it. The counterpart of
    /// `encrypt_to_wire`; the core reads every field from the bytes.
    pub fn decrypt_wire_payload(
        &self,
        contact_id: String,
        wire_payload: Vec<u8>,
    ) -> Result<DecryptedMessageResult, CryptoError> {
        let mut orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let plaintext = orch
            .decrypt_bytes_for(&contact_id, &wire_payload)
            .map_err(|e| CryptoError::DecryptionFailed { detail: e })?;
        Ok(DecryptedMessageResult {
            plaintext,
            storage_key: gen_storage_key(),
        })
    }

    pub fn remove_session(&self, contact_id: String) -> bool {
        let mut orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.remove_session_by_contact(&contact_id)
    }

    /// The person reset the session with `contact_id`. See `Orchestrator::retire_session`: local,
    /// nothing is sent, the next send opens a new state. Execute the returned save.
    pub fn retire_session(&self, contact_id: String) -> Result<Vec<CfeAction>, CryptoError> {
        let mut orch = self.settled()?;
        let actions = orch.retire_session(&contact_id);
        self.answer(&mut orch, actions, Late::Keep)
            .map(for_platform)
    }

    /// Drop every piece of local orchestration state this core holds about `contact_id`.
    ///
    /// `remove_session` is not this. It removes the ratchet and nothing else, so an archive, a
    /// heal record, a prekey counter, a PQ contribution and a cooldown all outlive it — and the
    /// next add for the same device is then steered by state describing a contact the platform
    /// has already forgotten. The platform has no way to reach any of them: they are private to
    /// this crate, which is why "delete the contact" could not be expressed until now.
    ///
    /// Deliberately silent on the wire. This is a local deletion boundary, not a protocol reset;
    /// since 2026-09-27 nothing tells a peer about one (`decisions/sessions-renew-by-sending.md`).
    pub fn forget_contact_state(&self, contact_id: String) {
        let mut orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.forget_contact_state(&contact_id);
    }
}
