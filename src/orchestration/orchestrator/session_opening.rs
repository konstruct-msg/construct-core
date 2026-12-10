//! Initiator and responder entry points for opening and replacing a session.

use std::collections::HashSet;

use super::{IncomingFirstMessage, KyberBundleKeys, OpenRefusal, Orchestrator, ReceivingOpen};
use crate::orchestration::decryption_error::DecryptionErrorHint;
use crate::orchestration::message_router::{IncomingMessage, RoutingDecision};
use crate::orchestration::session_lifecycle::SessionLifecycleManager;
use crate::orchestration::session_machine::Event as SessionEvent;

impl Orchestrator {
    /// Open a session to `contact_id` from its fetched bundle — PQXDH v2.
    ///
    /// PQ is mandatory: the Kyber prekey is chosen and checked by `plan_pqxdh`, and a bundle that
    /// does not yield one is refused **before anything is created** (`PQ_REQUIRED: <reason>`).
    /// The ML-KEM-1024 secret goes into the session's initial key; the ciphertext and the prekey
    /// ids ride on every message of the first flight (`PrekeyHeader`) until the peer answers.
    pub fn init_session_with_bundle(
        &mut self,
        contact_id: &str,
        public_bundle: crate::crypto::handshake::x3dh::X3DHPublicKeyBundle,
        kyber: KyberBundleKeys,
        allow_stale: bool,
    ) -> Result<String, OpenRefusal> {
        Self::init_initiator_session(
            &mut self.lifecycle,
            &mut self.open_without_one_time_prekey,
            contact_id,
            public_bundle,
            kyber,
            allow_stale,
        )
    }

    fn init_initiator_session(
        lifecycle: &mut SessionLifecycleManager,
        open_without_one_time_prekey: &mut HashSet<String>,
        contact_id: &str,
        mut public_bundle: crate::crypto::handshake::x3dh::X3DHPublicKeyBundle,
        mut kyber: KyberBundleKeys,
        allow_stale: bool,
    ) -> Result<String, OpenRefusal> {
        use crate::crypto::messaging::double_ratchet::PrekeyHeader;

        // The peer said it does not hold the one-time prekey it would be given: open on its signed
        // prekeys alone, which it can always reproduce. Whatever the bundle carries is not used.
        if open_without_one_time_prekey.contains(contact_id) {
            public_bundle.one_time_prekey_public = None;
            public_bundle.one_time_prekey_id = None;
            kyber.one_time_prekey_id = None;
            kyber.one_time_prekey_public = None;
            kyber.one_time_prekey_created_at = None;
            kyber.one_time_prekey_signature = None;
            kyber.one_time_prekey_hybrid_signature = None;
        }

        // Before anything is spent on it: a bundle that goes back behind what this device has
        // admitted from the peer is a replay, whoever asked for the open (TODO 176).
        let spk_epoch = public_bundle.spk_rotation_epoch;
        if let Some(regressed) = lifecycle.spk_epoch_regression(contact_id, spk_epoch) {
            return Err(regressed.to_string().into());
        }

        let one_time_prekey_id = public_bundle.one_time_prekey_id.unwrap_or(0);

        let (header, hybrid_pin, first_flight) = {
            use crate::crypto::handshake::PqxdhInput;
            use crate::orchestration::pq_prekey_plan::{
                KyberPrekeyOffer, PqxdhContext, PqxdhOffer, PqxdhRefusal, plan_pqxdh,
            };

            fn prekey<'a>(
                id: Option<u32>,
                public: &'a Option<Vec<u8>>,
                created_at: Option<u64>,
                signature: &'a Option<Vec<u8>>,
                hybrid_signature: &'a Option<Vec<u8>>,
            ) -> Option<KyberPrekeyOffer<'a>> {
                Some(KyberPrekeyOffer {
                    key_id: id.unwrap_or(0),
                    public: public.as_deref().filter(|p| !p.is_empty())?,
                    created_at,
                    signature: signature.as_deref(),
                    hybrid_signature: hybrid_signature.as_deref(),
                })
            }
            let offer = PqxdhOffer {
                verifying_key: &public_bundle.verifying_key,
                hybrid_identity_key: kyber.hybrid_identity_key.as_deref(),
                hybrid_identity_signature: kyber.hybrid_identity_signature.as_deref(),
                signed_prekey: prekey(
                    kyber.pre_key_id,
                    &kyber.pre_key_public,
                    kyber.pre_key_created_at,
                    &kyber.pre_key_signature,
                    &kyber.pre_key_hybrid_signature,
                ),
                one_time_prekey: prekey(
                    kyber.one_time_prekey_id,
                    &kyber.one_time_prekey_public,
                    kyber.one_time_prekey_created_at,
                    &kyber.one_time_prekey_signature,
                    &kyber.one_time_prekey_hybrid_signature,
                ),
            };
            let ctx = PqxdhContext {
                now: lifecycle.now_secs(),
                pinned_hybrid_identity: lifecycle.pinned_hybrid_identity(contact_id),
            };
            let choice = plan_pqxdh(&offer, &ctx).map_err(|reason| {
                tracing::error!(
                    target: "crypto::security",
                    contact_id = %contact_id,
                    reason = ?reason,
                    "PQXDH refused: this bundle does not yield a Kyber prekey this device can trust"
                );
                OpenRefusal::PqRequired {
                    reason,
                    contact_id: contact_id.to_string(),
                }
            })?;
            match choice.one_time_prekey_rejected {
                Some(
                    PqxdhRefusal::KyberSignatureInvalid | PqxdhRefusal::HybridSignatureInvalid,
                ) => {
                    tracing::error!(
                        target: "crypto::security",
                        contact_id = %contact_id,
                        "Kyber one-time prekey signature does not verify — using the signed prekey"
                    );
                }
                Some(reason) => tracing::debug!(
                    target: "crypto::orchestrator",
                    contact_id = %contact_id,
                    reason = ?reason,
                    "Kyber one-time prekey unusable — using the signed prekey"
                ),
                None => {}
            }

            let enc = crate::crypto::pq_x3dh::mlkem1024_encapsulate(&choice.kyber_public)
                .map_err(|e| format!("PQXDH_ENCAPSULATION_FAILED: {e}"))?;
            let kem_identity = lifecycle
                .kem_identity_public()
                .map_err(|e| format!("KEM_IDENTITY_UNAVAILABLE: {e}"))?;
            let pq = PqxdhInput {
                shared_secret: enc.shared_secret.expose(),
                kyber_public: &choice.kyber_public,
                kem_ciphertext: &enc.ciphertext,
                initiator_kem_identity: &kem_identity,
            };
            lifecycle.init_pqxdh_initiator(
                contact_id,
                &public_bundle,
                one_time_prekey_id,
                allow_stale,
                &pq,
            )?;
            let first_flight = crate::crypto::sealed_sender::first_flight::FiledFirstFlightKey {
                ciphertext_hash: crate::crypto::sealed_sender::first_flight::ciphertext_hash(
                    &enc.ciphertext,
                ),
                key: crate::crypto::sealed_sender::first_flight::FirstFlightKey::from_kem_secret(
                    enc.shared_secret.expose(),
                ),
                handshake_at: lifecycle.now_secs(),
            };
            let header = PrekeyHeader {
                one_time_prekey_id,
                kyber_prekey_id: choice.kyber_prekey_id,
                kem_ciphertext: enc.ciphertext.clone(),
                kem_identity,
            };
            (header, choice.hybrid_identity_fingerprint, first_flight)
        };

        lifecycle.finish_initiator_open(contact_id, header, hybrid_pin, first_flight, spk_epoch);
        open_without_one_time_prekey.remove(contact_id);
        tracing::info!(
            target: "crypto::orchestrator",
            contact_id = %contact_id,
            pq = true,
            "session opened (PQXDH v2 initiator)"
        );
        Ok(contact_id.to_string())
    }

    /// Whether the next open with `contact_id` goes without a one-time prekey. What a platform asks
    /// before fetching the bundle, so it does not spend one of the peer's on the server for
    /// nothing; the open drops it either way.
    pub fn opens_without_one_time_prekey(&self, contact_id: &str) -> bool {
        self.open_without_one_time_prekey.contains(contact_id)
    }

    /// Whether a bundle of `contact_id` with SPK rotation epoch `epoch` would be refused as a
    /// replay. What the FFI asks before an open, to answer with the typed error; the open itself
    /// refuses the same bundle (`init_session_with_bundle`).
    pub fn spk_epoch_regression(
        &self,
        contact_id: &str,
        epoch: u32,
    ) -> Option<crate::orchestration::SpkEpochRegressed> {
        self.lifecycle.spk_epoch_regression(contact_id, epoch)
    }

    /// Open a session to `contact_id` from its fetched bundle, **replacing** the one held, but
    /// only once the new one exists.
    ///
    /// The answer to `OpenSession`, whether or not a session is held. `init_session_with_bundle`
    /// refuses while one is, so a reopen used to be "remove, then init" on the platform — and a
    /// refused init after the remove left the pair with no session at all. That is the ordinary
    /// outcome of the PQXDH v2 upgrade sweep while the peer is still on a build without
    /// Kyber-1024 keys (`PQ_REQUIRED`), so the order is the core's: the held session is set
    /// aside, the new one is built, and on any error the held one is put back exactly as it was.
    /// On success the old one becomes a previous state: what the peer sends on it before our first
    /// message on the new one reaches them still decrypts.
    pub fn reopen_session_with_bundle(
        &mut self,
        contact_id: &str,
        public_bundle: crate::crypto::handshake::x3dh::X3DHPublicKeyBundle,
        kyber: KyberBundleKeys,
        allow_stale: bool,
    ) -> Result<String, OpenRefusal> {
        let open_without_one_time_prekey = &mut self.open_without_one_time_prekey;
        let opened = self.lifecycle.reopen_with(contact_id, |lifecycle| {
            Self::init_initiator_session(
                lifecycle,
                open_without_one_time_prekey,
                contact_id,
                public_bundle,
                kyber,
                allow_stale,
            )
        });
        if let Err(e) = &opened {
            if self.lifecycle.has_active_session(contact_id) {
                tracing::warn!(
                    target: "crypto::orchestrator",
                    contact_id = %contact_id,
                    error = %e,
                    "reopen refused — keeping the session already held"
                );
            }
            self.reopen_refused(contact_id);
        }
        opened
    }

    /// The machine's half of a refused reopen: the `Opening` it granted ends, gate included.
    /// Called from here and, for a bundle refused before it reaches the orchestrator, from the FFI
    /// `reopen_session`. Idempotent: a device not in `Opening` is left as it is.
    pub fn reopen_refused(&mut self, contact_id: &str) {
        self.sessions.handle(contact_id, SessionEvent::OpenFailed);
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

    /// Open a receiving session from what waits under `device`.
    ///
    /// Each carrier opens with the key its own sender certificate names, once that certificate
    /// passes `SenderCertificate::identity_for_opening` against the server keys held now. One
    /// attempt per carrier, in arrival order, handshakes only: the key names the device, so there
    /// is no set of bundles to search (`decisions/first-message-opens-without-the-server.md`).
    /// Until 2026-09-27 the platform fetched the account's bundles and the core walked carriers ×
    /// bundles, because nothing the recipient held said which device had written the message —
    /// while the certificate beside it said so, signed.
    ///
    /// A failed attempt leaves nothing behind: a session already held with `device` is taken aside
    /// first and put back unless the attempt opens. One that opens replaces it, and the old one is
    /// kept as a previous state.
    ///
    /// A certificate that could not be checked because no server key is set yet is not a failure:
    /// nothing is dropped and the answer says so (`awaiting_server_key`), so the platform retries
    /// instead of telling the peer to start over.
    pub fn open_receiving(&mut self, device: &str) -> ReceivingOpen {
        use crate::crypto::sealed_sender::SenderRefusal;
        use crate::orchestration::receiving_init_plan::{
            ReceivingInitCarrier, ReceivingInitKind, receiving_init_kind,
        };

        let now = self.clock.now_secs() as i64;
        let mut last_error = None;
        let mut tried: Vec<String> = Vec::new();
        let mut prekey_missing: HashSet<String> = HashSet::new();
        let mut awaiting_server_key = false;
        for carrier in self.router.pending_messages(device) {
            let Ok(first) = IncomingFirstMessage::from_wire_payload(&carrier.wire_payload) else {
                continue;
            };
            let shape = ReceivingInitCarrier {
                message_number: first.message_number,
                one_time_prekey_id: first.one_time_prekey_id,
                kem_ciphertext_bytes: first.kem_ciphertext.len() as u32,
                pq_message_epoch: first.pq_message_epoch,
            };
            if receiving_init_kind(&shape) != ReceivingInitKind::Handshake {
                continue;
            }
            let checked = carrier
                .sender_certificate
                .as_ref()
                .map(|c| c.identity_for_opening(&self.server_trust, now));
            let identity = match checked {
                Some(Ok(key)) => key.to_vec(),
                Some(Err(SenderRefusal::NoTrustedKey)) => {
                    awaiting_server_key = true;
                    continue;
                }
                Some(Err(refusal)) => {
                    tried.push(carrier.message_id.clone());
                    last_error = Some(format!("SENDER_CERTIFICATE_REFUSED: {refusal:?}"));
                    continue;
                }
                None => {
                    tried.push(carrier.message_id.clone());
                    last_error = Some(
                        "SENDER_CERTIFICATE_MISSING: an unsealed message cannot open a session"
                            .to_string(),
                    );
                    continue;
                }
            };
            tried.push(carrier.message_id.clone());
            // The certificate is consistent (its key derives to the device it names); what is
            // checked here is that the platform filed the message under that device.
            let named = crate::device_id::derive_device_id(&identity);
            if named != device {
                last_error = Some(format!(
                    "SENDER_DEVICE_MISMATCH: queued under {device}, the certificate names {named}"
                ));
                continue;
            }

            match self.reopen_responder_session(device, &identity, &first) {
                Ok(plaintext) => return self.receiving_opened(device, carrier, plaintext),
                Err(e) => {
                    if e.starts_with("OTPK id=") || e.starts_with("PQXDH_KEY_UNAVAILABLE") {
                        prekey_missing.insert(carrier.message_id.clone());
                    }
                    last_error = Some(e);
                }
            }
        }

        // The opening the queue asked for ends either way; what differs is the queue.
        self.sessions.handle(device, SessionEvent::OpenFailed);
        if awaiting_server_key {
            return ReceivingOpen {
                opened_device: None,
                opener_message_id: None,
                actions: Vec::new(),
                tried_message_ids: Vec::new(),
                dropped_message_ids: Vec::new(),
                last_error,
                awaiting_server_key: true,
            };
        }
        // Nothing opened. What was tried is proven unopenable; the rest cannot open without a
        // session either. The queue goes, and the writer is told about each message in it — by a
        // decryption error it can act on, where it used to get a blind END_SESSION.
        let given_up = self.router.take_pending(device);
        let mut actions = Vec::new();
        for message in &given_up {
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
            let ratchet_key = crate::wire_payload::unpack(&message.wire_payload)
                .ok()
                .map(|header| header.dh_public_key);
            actions.extend(self.decryption_error_for(
                device,
                &message.message_id,
                ratchet_key,
                route,
                hint,
            ));
            // Given up is answered: a redelivery is a duplicate, not a second open or error.
            actions.extend(self.lifecycle.ack_mark_processed(&message.message_id));
        }
        let dropped = given_up
            .into_iter()
            .map(|m| m.message_id)
            .filter(|id| !tried.contains(id))
            .collect();
        ReceivingOpen {
            opened_device: None,
            opener_message_id: None,
            actions,
            tried_message_ids: tried,
            dropped_message_ids: dropped,
            last_error,
            awaiting_server_key: false,
        }
    }

    /// The success half of `open_receiving`.
    fn receiving_opened(
        &mut self,
        device: &str,
        opener: IncomingMessage,
        plaintext: Vec<u8>,
    ) -> ReceivingOpen {
        let mut actions = Vec::new();
        self.router.remove_pending(device, &opener.message_id);

        // The opener is a message like any other from here on: recorded as processed, and
        // answered with what a live decrypt of it would be answered with.
        let processed = self.lifecycle.ack_mark_processed(&opener.message_id);
        actions.extend(self.decide_actions(
            RoutingDecision::Decrypted {
                contact_id: device.to_string(),
                message_id: opener.message_id.clone(),
                plaintext,
                content_type: opener.content_type,
                actions: processed,
            },
            device,
        ));

        self.sessions.handle(device, SessionEvent::OpenFinished);
        actions.extend(self.after_session_opened(device));

        ReceivingOpen {
            opened_device: Some(device.to_string()),
            opener_message_id: Some(opener.message_id),
            actions,
            tried_message_ids: Vec::new(),
            dropped_message_ids: Vec::new(),
            last_error: None,
            awaiting_server_key: false,
        }
    }

    /// PQXDH v2 responder: the ML-KEM part of a first message, decapsulated with our own Kyber
    /// prekey. Returns the Kyber public key and the shared secret for `PqxdhInput`.
    ///
    /// `pqxdh_v2` is the wire flag; a first message without it, or without a ciphertext, comes
    /// from a build this one does not talk to (`PQXDH_REQUIRED`). A prekey this device no longer
    /// holds — a one-time key already burned, a signed prekey past its 14 days — means the
    /// session cannot be derived at all (`PQXDH_KEY_UNAVAILABLE`).
    fn responder_kem(
        lifecycle: &SessionLifecycleManager,
        ratchet_suite_id: u16,
        pqxdh_v2: bool,
        kyber_prekey_id: u32,
        kem_ciphertext: &[u8],
    ) -> Result<(Vec<u8>, crate::crypto::SecretBytes), String> {
        if !pqxdh_v2 || kem_ciphertext.is_empty() {
            return Err(
                "PQXDH_REQUIRED: first message without a PQXDH v2 handshake — the sender's \
                 build predates the cutover"
                    .to_string(),
            );
        }
        if ratchet_suite_id != crate::crypto::SuiteID::PQ_RATCHET.as_u16() {
            return Err(format!(
                "PQXDH_REQUIRED: first message on suite {ratchet_suite_id}; the PQ-ratchet suite is mandatory"
            ));
        }
        lifecycle
            .decapsulate_responder_kyber_prekey(kyber_prekey_id, kem_ciphertext)?
            .ok_or_else(|| {
                format!("PQXDH_KEY_UNAVAILABLE: Kyber prekey {kyber_prekey_id} is not held")
            })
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
    pub fn init_receiving_with_identity(
        &mut self,
        contact_id: &str,
        remote_identity: &[u8],
        first_message: &IncomingFirstMessage,
    ) -> Result<Vec<u8>, String> {
        Self::init_responder_session(
            &mut self.lifecycle,
            &mut self.kyber_prekeys_dirty,
            contact_id,
            remote_identity,
            first_message,
        )
    }

    fn reopen_responder_session(
        &mut self,
        contact_id: &str,
        remote_identity: &[u8],
        first_message: &IncomingFirstMessage,
    ) -> Result<Vec<u8>, String> {
        let kyber_prekeys_dirty = &mut self.kyber_prekeys_dirty;
        self.lifecycle.reopen_with(contact_id, |lifecycle| {
            Self::init_responder_session(
                lifecycle,
                kyber_prekeys_dirty,
                contact_id,
                remote_identity,
                first_message,
            )
        })
    }

    fn init_responder_session(
        lifecycle: &mut SessionLifecycleManager,
        kyber_prekeys_dirty: &mut bool,
        contact_id: &str,
        remote_identity: &[u8],
        first_message: &IncomingFirstMessage,
    ) -> Result<Vec<u8>, String> {
        use crate::crypto::messaging::double_ratchet::EncryptedRatchetMessage;

        let sealed_box = &first_message.content;
        if sealed_box.len() < 12 {
            return Err("sealed_box too short".to_string());
        }
        let nonce = sealed_box[..12].to_vec();
        let ciphertext = sealed_box[12..].to_vec();

        let dh_public_key: [u8; 32] = first_message
            .ephemeral_public_key
            .clone()
            .try_into()
            .map_err(|_| "ephemeral_public_key must be 32 bytes".to_string())?;

        let encrypted_first_message = EncryptedRatchetMessage {
            dh_public_key,
            message_number: first_message.message_number,
            ciphertext,
            nonce,
            previous_chain_length: 0,
            // Carry the DR message's NEGOTIATED suite / PQ tags from the wire — NOT the bundle's
            // crypto suite. The responder must reconstruct the exact AEAD associated data the
            // initiator authenticated; defaulting these to the bundle suite made PQ-ratchet msg0
            // fail to decrypt (task #12). The key index rides with the epoch.
            suite_id: first_message.suite_id,
            pq_message_epoch: first_message.pq_message_epoch,
            pq_key_index: first_message.pq_key_index,
            pq_ratchet_field: first_message.pq_ratchet_field.clone(),
            // A first flight is the initiator's: it names a KEM identity key, it never answers one.
            identity_proof_ciphertext: None,
            ad_version: first_message.ad_version,
        };

        let kyber_prekey_id = first_message.kyber_prekey_id;
        let kem_ciphertext = &first_message.kem_ciphertext;
        let (kyber_public, shared) = Self::responder_kem(
            lifecycle,
            encrypted_first_message.suite_id,
            first_message.pqxdh_v2,
            kyber_prekey_id,
            kem_ciphertext,
        )?;
        let (kem_identity, answer) =
            Self::admit_kem_identity(lifecycle, contact_id, first_message.kem_identity.as_deref())?;
        let pq = crate::crypto::handshake::PqxdhInput {
            shared_secret: shared.expose(),
            kyber_public: &kyber_public,
            kem_ciphertext,
            initiator_kem_identity: kem_identity,
        };

        let plaintext = lifecycle.init_pqxdh_responder(
            contact_id,
            remote_identity,
            &encrypted_first_message,
            first_message.one_time_prekey_id,
            &pq,
        )?;
        lifecycle.finish_responder_open(
            contact_id,
            &pq,
            &answer,
            kyber_prekey_id,
            kyber_prekeys_dirty,
        )?;
        Ok(plaintext)
    }

    /// RESPONDER: the initiator's KEM identity key, checked against the one pinned for its device,
    /// and the answer to it (`IdentityProof`). Mandatory — a first flight that names no key is
    /// refused, as one without an ML-KEM ciphertext is (decisions/responder-authenticates-initiator-by-kem.md).
    fn admit_kem_identity<'a>(
        lifecycle: &SessionLifecycleManager,
        contact_id: &str,
        kem_identity: Option<&'a [u8]>,
    ) -> Result<(&'a [u8], crate::crypto::pq_x3dh::MLKEMEncapsulation), String> {
        let key = kem_identity.ok_or_else(|| {
            format!(
                "KEM_IDENTITY_REQUIRED: the first message from device {contact_id} names no KEM \
                 identity key — sent by a core older than the responder's proof of the initiator"
            )
        })?;
        let fingerprint = crate::orchestration::pq_prekey_plan::kem_identity_fingerprint(key);
        if let Some(pinned) = lifecycle.pinned_kem_identity(contact_id)
            && *pinned != fingerprint
        {
            tracing::error!(
                target: "crypto::security",
                contact_id = %contact_id,
                "first message names a KEM identity key other than the one pinned for its device"
            );
            return Err(format!(
                "KEM_IDENTITY_CHANGED: device {contact_id} presented a KEM identity key other than \
                 the pinned one"
            ));
        }
        let answer = crate::crypto::pq_x3dh::mlkem1024_encapsulate(key)
            .map_err(|e| format!("KEM_IDENTITY_INVALID: {e}"))?;
        Ok((key, answer))
    }

    /// RESPONDER init of one message that does not wait in the queue — a sibling's SENDER_SYNC.
    /// Opens with the key `certificate` names once it passes `identity_for_opening`, under the
    /// device it names. Returns that device and the first message's plaintext.
    ///
    /// A state already held with that device is set aside while the new one is built: put back
    /// if the open fails, kept as a previous state if it succeeds — the same as `open_receiving`.
    pub fn receiving_from_certificate(
        &mut self,
        certificate: &crate::crypto::sealed_sender::SenderCertificate,
        wire_payload: &[u8],
    ) -> Result<(String, Vec<u8>), String> {
        let identity = certificate
            .identity_for_opening(&self.server_trust, self.clock.now_secs() as i64)
            .map_err(|refusal| format!("SENDER_CERTIFICATE_REFUSED: {refusal:?}"))?
            .to_vec();
        let first = IncomingFirstMessage::from_wire_payload(wire_payload)?;
        let device = certificate.device_id.clone();
        let plaintext = self.reopen_responder_session(&device, &identity, &first)?;
        Ok((device, plaintext))
    }
}
