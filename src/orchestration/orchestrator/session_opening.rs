//! Initiator and responder entry points for opening and replacing a session.

use super::{KyberBundleKeys, OpenRefusal, Orchestrator};
use crate::crypto::handshake::x3dh::X3DHPublicKeyBundle;
use crate::wire_payload::WireMessage;

impl Orchestrator {
    /// Whether the next open with `contact_id` goes without a one-time prekey. What a platform asks
    /// before fetching the bundle, so it does not spend one of the peer's on the server for
    /// nothing; the open drops it either way.
    pub fn opens_without_one_time_prekey(&self, contact_id: &str) -> bool {
        self.open_without_one_time_prekey.contains(contact_id)
    }

    /// Whether a bundle of `contact_id` with SPK rotation epoch `epoch` would be refused as a
    /// replay. What the FFI asks before an open, to answer with the typed error; the open itself
    /// refuses the same bundle (`reopen_session_with_bundle`).
    pub fn spk_epoch_regression(
        &self,
        contact_id: &str,
        epoch: u32,
    ) -> Option<crate::orchestration::SpkEpochRegressed> {
        self.lifecycle.spk_epoch_regression(contact_id, epoch)
    }

    /// Open a session to `contact_id` from its fetched bundle — PQXDH v2 — whether or not one is
    /// held.
    ///
    /// PQ is mandatory: the Kyber prekey is chosen and checked by `plan_pqxdh`, and a bundle that
    /// does not yield one is refused **before anything is created** (`PQ_REQUIRED: <reason>`).
    /// The ML-KEM-1024 secret goes into the session's initial key; the ciphertext and the prekey
    /// ids ride on every message of the first flight (`PrekeyHeader`) until the peer answers.
    ///
    /// A held session is replaced only once the new one exists, and becomes a previous state: what
    /// the peer sends on it before our first message on the new one reaches them still decrypts. A
    /// refusal, the ordinary outcome of the PQXDH v2 upgrade sweep while the peer is still on a
    /// build without Kyber-1024 keys, leaves it untouched; the caller ends the open
    /// (`reopen_refused`).
    pub fn reopen_session_with_bundle(
        &mut self,
        contact_id: &str,
        mut public_bundle: X3DHPublicKeyBundle,
        mut kyber: KyberBundleKeys,
        allow_stale: bool,
    ) -> Result<String, OpenRefusal> {
        // The peer said it does not hold the one-time prekey it would be given: open on its signed
        // prekeys alone, which it can always reproduce. Whatever the bundle carries is not used.
        if self.open_without_one_time_prekey.contains(contact_id) {
            public_bundle.one_time_prekey_public = None;
            public_bundle.one_time_prekey_id = None;
            kyber.one_time_prekey_id = None;
            kyber.one_time_prekey_public = None;
            kyber.one_time_prekey_created_at = None;
            kyber.one_time_prekey_signature = None;
            kyber.one_time_prekey_hybrid_signature = None;
        }
        self.lifecycle
            .open_from_bundle(contact_id, &public_bundle, &kyber, allow_stale)?;
        self.open_without_one_time_prekey.remove(contact_id);
        Ok(contact_id.to_string())
    }

    /// A refused open is over: the next one need not wait for it. Called by whoever took the
    /// bundle, since it may be refused before it reaches `reopen_session_with_bundle`.
    pub fn reopen_refused(&mut self, contact_id: &str) {
        self.opens.end(contact_id);
    }

    /// Whether any of `devices` is opening a session with us right now — a handshake of theirs
    /// queued within `PEER_INIT_FRESH_MS`. The platform passes an account's devices, including
    /// ones known so far only from a sender certificate.
    pub fn peer_handshake_held(&self, devices: &[String]) -> bool {
        self.router.handshake_arrived_within(
            devices,
            crate::orchestration::message_router::PEER_INIT_FRESH_MS,
        )
    }

    /// The Kyber prekeys to persist (`export_kyber_prekeys_cfe`) if a responder init burned a
    /// one-time key since the last call; `None` otherwise.
    pub fn take_kyber_prekeys_to_persist(&mut self) -> Option<Vec<u8>> {
        if !self.kyber_prekeys_dirty {
            return None;
        }
        // The flag clears only with the bytes in hand: cleared first, a failed export would have
        // left a burned one-time key reusable after a restart (TODO 195).
        match self.export_kyber_prekeys_cfe() {
            Ok(bytes) => {
                self.kyber_prekeys_dirty = false;
                Some(bytes)
            }
            Err(e) => {
                tracing::error!(
                    target: "orchestration",
                    error = %e,
                    "Kyber prekeys export failed — the burn stays unpersisted until the next take"
                );
                None
            }
        }
    }

    /// RESPONDER init of `first_message` against `remote_identity` — the key a checked sender
    /// certificate named — filed under `contact_id`, the device that key derives to.
    ///
    /// The initiator's identity key is the one thing the responder side of X3DH takes from the
    /// peer, and it is all this asks for. Until 2026-09-27 it took the initiator's whole bundle and
    /// verified the signature on the initiator's signed prekey, which authenticated nothing: that
    /// prekey takes no part in the responder's derivation.
    ///
    /// A state already held is kept as a previous one if the open succeeds, left alone if it fails.
    pub(super) fn reopen_responder_session(
        &mut self,
        contact_id: &str,
        remote_identity: &[u8],
        first_message: &WireMessage,
    ) -> Result<Vec<u8>, String> {
        let opened =
            self.lifecycle
                .open_from_first_message(contact_id, remote_identity, first_message)?;
        self.kyber_prekeys_dirty |= opened.kyber_prekey_burned;
        Ok(opened.plaintext)
    }

    /// RESPONDER init of one message that does not wait in the queue — a sibling's SENDER_SYNC.
    /// Opens with the key `certificate` names once it passes `identity_for_opening`, under the
    /// device it names. Returns that device and the first message's plaintext.
    ///
    /// A state already held with that device is left alone if the open fails, kept as a previous
    /// one if it succeeds — the same as `open_receiving`.
    pub fn receiving_from_certificate(
        &mut self,
        certificate: &crate::crypto::sealed_sender::SenderCertificate,
        wire_payload: &[u8],
    ) -> Result<(String, Vec<u8>), String> {
        let identity = certificate
            .identity_for_opening(&self.server_trust, self.clock.now_secs() as i64)
            .map_err(|refusal| format!("SENDER_CERTIFICATE_REFUSED: {refusal:?}"))?
            .to_vec();
        let first = crate::wire_payload::unpack(wire_payload)
            .map_err(|e| format!("wire_payload unpack failed: {e}"))?;
        let device = certificate.device_id.clone();
        let plaintext = self.reopen_responder_session(&device, &identity, &first)?;
        Ok((device, plaintext))
    }
}
