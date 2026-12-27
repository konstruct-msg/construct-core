//! Initiator and responder entry points for opening and replacing a session.

use super::events::read_message;
use super::{KyberBundleKeys, OpenRefusal, Orchestrator, ReceivingOpen};
use crate::crypto::handshake::x3dh::X3DHPublicKeyBundle;
use crate::crypto::sealed_sender::SenderRefusal;
use crate::orchestration::actions::Action;
use crate::orchestration::decryption_error::DecryptionErrorHint;
use crate::orchestration::message_router::{IncomingMessage, mark_processed};
use crate::wire_payload::WireMessage;
use std::collections::HashSet;

/// Why a waiting message names no key to open a session with.
enum NoOpener {
    /// Its certificate cannot be checked yet: no server key is set.
    AwaitingServerKey,
    /// It never will, and why.
    Refused(String),
}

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

    /// Open a receiving session from what waits under `device`.
    ///
    /// Each carrier opens with the key its own sender certificate names, once that certificate
    /// passes `SenderCertificate::identity_for_opening` against the server keys held now. One
    /// attempt per carrier, in arrival order (only handshakes wait there): the key names the device, so there
    /// is no set of bundles to search (`decisions/first-message-opens-without-the-server.md`).
    /// Until 2026-09-27 the platform fetched the account's bundles and the core walked carriers ×
    /// bundles, because nothing the recipient held said which device had written the message —
    /// while the certificate beside it said so, signed.
    ///
    /// A failed attempt leaves nothing behind. One that opens replaces a session already held with
    /// `device`, and the old one is kept as a previous state.
    ///
    /// A certificate that could not be checked because no server key is set yet is not a failure:
    /// nothing is dropped and the answer says so (`awaiting_server_key`), so the platform retries
    /// instead of telling the peer to start over.
    pub fn open_receiving(&mut self, device: &str) -> ReceivingOpen {
        let mut last_error = None;
        let mut tried: Vec<String> = Vec::new();
        let mut prekey_missing: HashSet<String> = HashSet::new();
        let mut awaiting_server_key = false;
        for carrier in self.router.pending_messages(device) {
            let refusal = match self.opener_identity(device, &carrier) {
                Err(NoOpener::AwaitingServerKey) => {
                    awaiting_server_key = true;
                    continue;
                }
                Err(NoOpener::Refused(refusal)) => refusal,
                Ok(identity) => {
                    match self.reopen_responder_session(device, &identity, &carrier.wire) {
                        Ok(plaintext) => return self.receiving_opened(device, carrier, plaintext),
                        Err(e) => {
                            if e.starts_with("OTPK id=") || e.starts_with("PQXDH_KEY_UNAVAILABLE") {
                                prekey_missing.insert(carrier.message_id.clone());
                            }
                            e
                        }
                    }
                }
            };
            tried.push(carrier.message_id);
            last_error = Some(refusal);
        }

        // The opening the queue asked for ends either way; what differs is the queue.
        self.opens.end(device);
        if awaiting_server_key {
            return ReceivingOpen {
                last_error,
                awaiting_server_key,
                ..Default::default()
            };
        }
        ReceivingOpen {
            actions: self.give_up_waiting(device, &prekey_missing),
            tried_message_ids: tried,
            last_error,
            ..Default::default()
        }
    }

    /// The key to open a session with `device` with, which the certificate of `carrier` names.
    fn opener_identity(
        &self,
        device: &str,
        carrier: &IncomingMessage,
    ) -> Result<Vec<u8>, NoOpener> {
        let Some(certificate) = &carrier.sender_certificate else {
            return Err(NoOpener::Refused(
                "SENDER_CERTIFICATE_MISSING: an unsealed message cannot open a session".to_string(),
            ));
        };
        let now = self.clock.now_secs() as i64;
        let identity = certificate
            .identity_for_opening(&self.server_trust, now)
            .map_err(|refusal| match refusal {
                SenderRefusal::NoTrustedKey => NoOpener::AwaitingServerKey,
                refusal => NoOpener::Refused(format!("SENDER_CERTIFICATE_REFUSED: {refusal:?}")),
            })?;
        // The certificate is consistent (its key derives to the device it names); what is
        // checked here is that the platform filed the message under that device.
        let named = crate::device_id::derive_device_id(identity);
        if named != device {
            return Err(NoOpener::Refused(format!(
                "SENDER_DEVICE_MISMATCH: queued under {device}, the certificate names {named}"
            )));
        }
        Ok(identity.to_vec())
    }

    /// Nothing that waits under `device` opened a session. What was tried is proven unopenable; the
    /// rest cannot open without a session either. The queue goes, and the writer is told about each
    /// message in it — by a decryption error it can act on, where it used to get a blind
    /// END_SESSION.
    fn give_up_waiting(&mut self, device: &str, prekey_missing: &HashSet<String>) -> Vec<Action> {
        let mut actions = Vec::new();
        for message in self.router.take_pending(device) {
            let hint = if prekey_missing.contains(&message.message_id) {
                DecryptionErrorHint::PrekeyUnavailable
            } else {
                DecryptionErrorHint::None
            };
            let route = self.reply_route(
                message.envelope_session.as_deref(),
                message.sender_certificate.as_ref(),
                device,
            );
            actions.extend(self.decryption_error_for(
                device,
                &message.message_id,
                message.wire.dh_public_key,
                route,
                hint,
            ));
            // Given up is answered: a redelivery is a duplicate, not a second open or error.
            actions.push(mark_processed(&message.message_id));
        }
        actions
    }

    /// The success half of `open_receiving`.
    fn receiving_opened(
        &mut self,
        device: &str,
        opener: IncomingMessage,
        plaintext: Vec<u8>,
    ) -> ReceivingOpen {
        self.router.remove_pending(device, &opener.message_id);
        self.opens.end(device);

        // The opener is a message like any other from here on: recorded as processed, and
        // answered with what a live decrypt of it would be answered with. Its session is saved by
        // `after_session_opened`.
        let mut actions = read_message(
            device.to_string(),
            opener.message_id.clone(),
            plaintext,
            opener.envelope,
            None,
        );
        actions.extend(self.after_session_opened(device));

        ReceivingOpen {
            opened_device: Some(device.to_string()),
            opener_message_id: Some(opener.message_id),
            actions,
            ..Default::default()
        }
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
