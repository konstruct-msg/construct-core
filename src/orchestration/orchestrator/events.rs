//! Dispatch incoming events and translate routing decisions into ordered platform actions.

use super::{
    DECRYPT_FAILED, OpenRefusal, Orchestrator, PQ_UPGRADE_BATCH, PQ_UPGRADE_BATCH_INTERVAL_MS,
    PQ_UPGRADE_SWEEP_DELAY_MS, SessionBundle,
};
use crate::orchestration::actions::{Action, EnvelopeFacts, IncomingEvent, SecureStoreSlot};
use crate::orchestration::decryption_error::{DecryptionError, DecryptionErrorHint};
use crate::orchestration::message_router::{IncomingMessage, RoutingDecision};
use crate::orchestration::session_lifecycle::RatchetKeyOwner;

// ── Constants ─────────────────────────────────────────────────────────────────

/// How often the GC sweep runs after its first run on launch: ACK-cache pruning, lifecycle
/// pruning and the retirement of unanswered handshakes past their age.
pub(super) const GC_SWEEP_INTERVAL_MS: u64 = 10 * 60 * 1000;

/// Where a DECRYPTION_ERROR goes (`Orchestrator::reply_route`).
pub(super) enum ReplyRoute {
    /// Back along the session envelope pair with this session id.
    Envelope(String),
    /// Sealed to this X25519 identity key, which the writer's certificate vouched for.
    Identity(Vec<u8>),
}

impl Orchestrator {
    // ── Public API ────────────────────────────────────────────────────────────

    /// Unified event handler — the **only** method Swift / Kotlin need to call.
    ///
    /// Returns a list of `Action`s that the platform must execute in order.
    /// After executing I/O actions (network, storage), the platform feeds
    /// results back via further `handle_event` calls.
    pub fn handle_event(&mut self, event: IncomingEvent) -> Vec<Action> {
        self.dispatch_event(event)
    }

    fn dispatch_event(&mut self, event: IncomingEvent) -> Vec<Action> {
        match event {
            IncomingEvent::MessageReceived {
                message_id,
                from,
                data,
                sender_certificate,
                envelope_session,
                envelope,
            } => self.handle_message_received(
                message_id,
                from,
                data,
                sender_certificate.map(|c| *c),
                envelope_session,
                envelope,
            ),
            IncomingEvent::OutgoingMessage {
                contact_id,
                message_id,
                plaintext,
                content_type,
            } => self.handle_outgoing_message(contact_id, message_id, plaintext, content_type),
            IncomingEvent::OutgoingCallSignal {
                contact_id,
                message_id,
                proto_bytes,
            } => self.handle_outgoing_call_signal(contact_id, message_id, proto_bytes),
            IncomingEvent::SessionInitCompleted {
                contact_id,
                session_data,
            } => self.handle_session_init_completed(contact_id, session_data),
            IncomingEvent::AckReceived { message_id } => self.handle_ack_received(message_id),
            IncomingEvent::SessionBundleFetched { contact_id, bundle } => {
                self.handle_session_bundle_fetched(contact_id, *bundle)
            }
            IncomingEvent::SessionBundleUnavailable { contact_id } => {
                self.reopen_refused(&contact_id);
                Vec::new()
            }
            IncomingEvent::SessionNeeded { contact_id } => self.handle_session_needed(contact_id),
            IncomingEvent::NetworkReconnected => self.handle_network_reconnected(),
            IncomingEvent::AppLaunched => self.handle_app_launched(),
            IncomingEvent::TimerFired { timer_id } => self.handle_timer_fired(timer_id),
            IncomingEvent::AckDbResult {
                message_id,
                is_processed,
            } => self.handle_ack_db_result(message_id, is_processed),
            IncomingEvent::HeartbeatReceived {
                contact_id,
                message_id,
                data,
            } => self.handle_heartbeat_received(contact_id, message_id, data),
            IncomingEvent::DecryptionErrorReceived {
                contact_id,
                payload,
                opened,
            } => self.handle_decryption_error_received(contact_id, payload, opened),
        }
    }

    /// A peer could not read something we sent it: `payload` is its sealed DECRYPTION_ERROR.
    ///
    /// The error names the ratchet key of the message it could not read, and two questions are
    /// answered from it separately:
    ///
    /// - **Retire?** Only when the key is our current state's. The next send then opens a new
    ///   state. A key of a state already replaced is a stale error — redelivered, reordered, or one
    ///   of several about the same state — and retires nothing: the exactness END_SESSION lacked
    ///   and made up for with time windows.
    /// - **Resend?** Whenever the key is one of ours, current or previous — every error of a burst
    ///   names a different lost message — and once per message: a resend that fails too brings a
    ///   second error, which does not send it a third time. That is the loop's bound.
    ///
    /// A key that is none of ours asks nothing of us.
    fn handle_decryption_error_received(
        &mut self,
        contact_id: String,
        payload: Vec<u8>,
        opened: bool,
    ) -> Vec<Action> {
        // From a session envelope it is the error itself: the envelope's pair already named the
        // writer and opened it (`open_envelope`).
        let error = if opened {
            match DecryptionError::decode(&payload) {
                Ok(error) => error,
                Err(e) => {
                    return vec![Action::NotifyError {
                        code: "DECRYPTION_ERROR_UNREADABLE".to_string(),
                        message: format!("{e} (from {contact_id})"),
                    }];
                }
            }
        } else {
            match self.open_boxed_decryption_error(&contact_id, &payload) {
                Ok(error) => error,
                Err(actions) => return actions,
            }
        };
        self.answer_decryption_error(contact_id, error)
    }

    /// The X25519 box a DECRYPTION_ERROR arrives in when the message it is about came with a
    /// certificate rather than an envelope.
    fn open_boxed_decryption_error(
        &self,
        contact_id: &str,
        payload: &[u8],
    ) -> Result<DecryptionError, Vec<Action>> {
        use crate::crypto::decryption_error::BoxOpenError;

        self.lifecycle.open_decryption_error(payload).map_err(|e| {
            let message = match e {
                BoxOpenError::IdentityUnavailable(e) => {
                    format!("no identity key to open it with: {e:?}")
                }
                BoxOpenError::Unreadable(e) => format!("{e} (from {contact_id})"),
            };
            vec![Action::NotifyError {
                code: "DECRYPTION_ERROR_UNREADABLE".to_string(),
                message,
            }]
        })
    }

    fn answer_decryption_error(
        &mut self,
        contact_id: String,
        error: DecryptionError,
    ) -> Vec<Action> {
        let owner = self
            .lifecycle
            .ratchet_key_owner(&contact_id, &error.ratchet_key);
        tracing::info!(
            target: "orchestration",
            contact_id = %contact_id,
            message_id = %error.message_id,
            ?owner,
            "decryption error received"
        );

        let mut actions = Vec::new();
        match owner {
            RatchetKeyOwner::Unknown => return actions,
            RatchetKeyOwner::Previous => {}
            RatchetKeyOwner::Current => {
                self.lifecycle.retire_current(&contact_id);
                if let Ok(bytes) = self.lifecycle.export_session_bytes_for(&contact_id) {
                    actions.push(Action::SaveToSecureStore {
                        slot: SecureStoreSlot::Session {
                            contact_id: contact_id.clone(),
                        },
                        data: bytes.into(),
                    });
                }
                let without_one_time_prekey = error.hint == DecryptionErrorHint::PrekeyUnavailable;
                if without_one_time_prekey {
                    self.open_without_one_time_prekey.insert(contact_id.clone());
                }
                actions.push(Action::SessionRetired {
                    contact_id: contact_id.clone(),
                    without_one_time_prekey,
                });
            }
        }
        if self.resent_after_error.insert(error.message_id.clone()) {
            actions.push(Action::ResendMessage {
                contact_id,
                message_id: error.message_id,
            });
        }
        actions
    }

    /// Build the DECRYPTION_ERROR for a message from `contact_id` we could not read.
    ///
    /// `None` when the message does not carry what the error needs: a header to name the writer's
    /// state by, and a sender certificate to seal it to. An unsealed message has no certificate
    /// — only DEBUG builds send one — and the writer then learns nothing; there is no address to
    /// tell it at that the relay could not also read.
    /// The key to seal a decryption error to, if `certificate` names a writer we may answer: it
    /// passes `identity_for_opening` against the server keys held now, and its key derives to
    /// `device`, the device the message was filed under.
    ///
    /// Both paths that answer an unread message ask this — a failed receiving open and a message
    /// no held state reads. Until 2026-09-28 only the first did; the second sealed the error to
    /// whatever key the certificate named, signed or not (construct-protocol `DE-1`). Anyone who
    /// knows our public identity key can seal an envelope to us, so an unchecked certificate made
    /// us answer a stranger's claim, to a device the stranger chose.
    /// How a DECRYPTION_ERROR reaches the writer of an unread message: back along the session
    /// envelope it came in, or — for a message that came with a certificate — sealed to the
    /// identity key the server vouches for.
    pub(super) fn reply_route(
        &self,
        envelope_session: Option<&str>,
        certificate: Option<&crate::crypto::sealed_sender::SenderCertificate>,
        device: &str,
    ) -> Option<ReplyRoute> {
        match envelope_session {
            Some(session_id) => Some(ReplyRoute::Envelope(session_id.to_string())),
            None => self
                .vouched_writer(certificate, device)
                .map(ReplyRoute::Identity),
        }
    }

    fn vouched_writer(
        &self,
        certificate: Option<&crate::crypto::sealed_sender::SenderCertificate>,
        device: &str,
    ) -> Option<Vec<u8>> {
        let now = self.clock.now_secs() as i64;
        certificate
            .and_then(|c| c.identity_for_opening(&self.server_trust, now).ok())
            .map(|key| key.to_vec())
            .filter(|key| crate::device_id::derive_device_id(key) == device)
    }

    pub(super) fn decryption_error_for(
        &self,
        contact_id: &str,
        message_id: &str,
        ratchet_key: Option<Vec<u8>>,
        route: Option<ReplyRoute>,
        hint: DecryptionErrorHint,
    ) -> Option<Action> {
        let (Some(ratchet_key), Some(route)) = (ratchet_key, route) else {
            tracing::warn!(
                target: "orchestration",
                contact_id = %contact_id,
                message_id = %message_id,
                "unreadable message carries no ratchet key, no envelope and no certificate — no error can be sent"
            );
            return None;
        };
        let error = DecryptionError {
            ratchet_key,
            message_id: message_id.to_string(),
            hint,
        };
        let sealed = match &route {
            // Back along the pair the message came by — post-quantum, and still possible when the
            // state it was written on is gone here (the pair is kept, retired).
            ReplyRoute::Envelope(session_id) => self
                .lifecycle
                .seal_decryption_error_reply(session_id, &error),
            ReplyRoute::Identity(writer_identity) => error.seal(writer_identity),
        };
        match sealed {
            Ok(payload) => Some(Action::SendDecryptionError {
                contact_id: contact_id.to_string(),
                message_id: message_id.to_string(),
                payload,
                enveloped: matches!(route, ReplyRoute::Envelope(_)),
            }),
            Err(e) => {
                tracing::warn!(target: "orchestration", contact_id = %contact_id, "{e}");
                None
            }
        }
    }

    // ── Event handlers ────────────────────────────────────────────────────────

    /// The message number the router needs, read from the payload itself. `None` when the
    /// payload does not parse: decrypt uses the same parser, so such a message can never open,
    /// and routing it would spuriously start a receiving open or a DECRYPTION_ERROR.
    pub(super) fn routing_message_number(data: &[u8]) -> Result<u32, String> {
        crate::wire_payload::unpack(data)
            .map(|d| d.message_number)
            .map_err(|e| e.to_string())
    }

    fn handle_message_received(
        &mut self,
        message_id: String,
        from: String,
        data: Vec<u8>,
        sender_certificate: Option<crate::crypto::sealed_sender::SenderCertificate>,
        envelope_session: Option<String>,
        envelope: EnvelopeFacts,
    ) -> Vec<Action> {
        // A KEM ciphertext on the wire is the initiator's handshake header (PQXDH v2); the core
        // decapsulates it itself, when this message opens a session.
        let msg_num = match Self::routing_message_number(&data) {
            Ok(n) => n,
            Err(e) => return malformed(&message_id, &from, e),
        };

        // All content types — including CALL_SIGNAL (12) — go through the full
        // routing pipeline (ACK dedup, session check, receiving open, teardown).
        let incoming = IncomingMessage {
            sender_certificate,
            envelope_session,
            envelope,
            contact_id: from.clone(),
            wire_payload: data,
            message_id,
            msg_number: msg_num,
        };

        let mut actions = Vec::new();

        let decision = self.router.route_message(&mut self.lifecycle, &incoming);
        let needs_state_save = Self::decision_mutates_coordination_state(&decision);
        actions.extend(self.decision_to_actions(decision, &from));
        if needs_state_save && let Some(save_action) = self.orchestrator_state_action() {
            actions.push(save_action);
        }
        actions
    }

    /// Encrypt a regular outgoing message and pack it into a WirePayload ready to send.
    ///
    /// Called when Swift feeds `OutgoingMessage` — single source of truth for all outgoing
    /// E2EE text encryption. Emits `SaveToSecureStore` to persist updated DR state.
    fn handle_outgoing_message(
        &mut self,
        contact_id: String,
        message_id: String,
        plaintext: Vec<u8>,
        content_type: u8,
    ) -> Vec<Action> {
        let payload = match self.encrypt_message_for(&contact_id, &plaintext) {
            Ok(message) => match crate::wire_payload::pack(&message) {
                Ok(p) => p,
                Err(e) => {
                    return vec![Action::NotifyError {
                        code: "OUTGOING_MESSAGE_PACK_FAILED".to_string(),
                        message: e.to_string(),
                    }];
                }
            },
            Err(e) => {
                return vec![Action::NotifyError {
                    code: "OUTGOING_MESSAGE_ENCRYPT_FAILED".to_string(),
                    message: e,
                }];
            }
        };

        self.save_then_send(contact_id, message_id, payload, content_type)
    }

    /// The save of the advanced ratchet state, then the send — in that order. Sent first and
    /// crashed before the save, the peer's chain would advance on decryption while this side's
    /// stays stale, and the session is broken; saved first and crashed before the send, the
    /// message is advanced-but-unsent, which a resend recovers.
    fn save_then_send(
        &self,
        contact_id: String,
        message_id: String,
        payload: Vec<u8>,
        content_type: u8,
    ) -> Vec<Action> {
        let mut actions = Vec::with_capacity(2);
        if let Ok(session_bytes) = self.lifecycle.export_session_bytes_for(&contact_id) {
            actions.push(Action::SaveToSecureStore {
                slot: SecureStoreSlot::Session {
                    contact_id: contact_id.clone(),
                },
                data: session_bytes.into(),
            });
        }
        actions.push(Action::SendEncryptedMessage {
            to: contact_id,
            payload,
            message_id,
            content_type,
        });
        actions
    }

    /// Encrypt a call signal proto blob and pack it into a WirePayload ready to send.
    ///
    /// Called when Swift feeds `OutgoingCallSignal` — no base64, no JSON, no Strings.
    /// Also emits `SaveToSecureStore` to persist the updated DR state.
    fn handle_outgoing_call_signal(
        &mut self,
        contact_id: String,
        message_id: String,
        proto_bytes: Vec<u8>,
    ) -> Vec<Action> {
        match self.encrypt_bytes_for(&contact_id, &proto_bytes) {
            Ok(payload) => self.save_then_send(
                contact_id,
                message_id,
                payload,
                crate::knst::ContentType::CallSignal as u8,
            ),
            Err(e) => vec![Action::NotifyError {
                code: "CALL_SIGNAL_ENCRYPT_FAILED".to_string(),
                message: e,
            }],
        }
    }

    /// Decrypt a CALL_SIGNAL message using the existing JSON wire format path.
    ///
    /// Called when `handle_message_received` sees `content_type == 12`.
    fn handle_session_init_completed(
        &mut self,
        contact_id: String,
        session_data: Vec<u8>,
    ) -> Vec<Action> {
        let mut actions: Vec<Action> = Vec::new();

        self.opens.end(&contact_id);

        // If the import fails nothing was opened: say so, and do not drain the queue or announce
        // a session.
        if !session_data.is_empty()
            && let Err(e) = self
                .lifecycle
                .import_session_bytes(&contact_id, &session_data)
        {
            tracing::error!(
                target: "orchestration",
                contact_id = %contact_id,
                error = %e,
                "SessionInitCompleted: import_session_bytes failed — aborting session init"
            );
            actions.push(Action::NotifyError {
                code: "session_import_failed".to_string(),
                message: format!("contact={}: {}", contact_id, e),
            });
            return actions;
        }

        actions.extend(self.after_session_opened(&contact_id));
        actions
    }

    /// Everything a session that now exists settles: the save, the queue behind it, the notice.
    ///
    /// Shared by the platform's `SessionInitCompleted`, `open_receiving` and the answer to
    /// `OpenSession` (`SessionBundleFetched`). The caller ends the open in flight before this, so
    /// that what is drained may open.
    pub(super) fn after_session_opened(&mut self, contact_id: &str) -> Vec<Action> {
        let mut actions = Vec::new();
        if let Ok(bytes) = self.lifecycle.export_session_bytes_for(contact_id) {
            actions.push(Action::SaveToSecureStore {
                slot: SecureStoreSlot::Session {
                    contact_id: contact_id.to_string(),
                },
                data: bytes.into(),
            });
        }

        let drained = self.router.drain_pending(contact_id, &mut self.lifecycle);
        for decision in drained {
            actions.extend(self.decision_to_actions(decision, contact_id));
        }

        actions.push(Action::NotifySessionCreated {
            contact_id: contact_id.to_string(),
        });

        actions
    }

    fn handle_ack_received(&mut self, message_id: String) -> Vec<Action> {
        vec![Action::MarkMessageDelivered { message_id }]
    }

    fn handle_ack_db_result(&mut self, message_id: String, is_processed: bool) -> Vec<Action> {
        let decision =
            self.router
                .resume_after_ack_check(&message_id, is_processed, &mut self.lifecycle);
        let needs_state_save = Self::decision_mutates_coordination_state(&decision);
        let mut actions = self.decision_to_actions(decision, "");
        if needs_state_save && let Some(save_action) = self.orchestrator_state_action() {
            actions.push(save_action);
        }
        actions
    }

    /// Whether acting on `decision` changes what `orchestrator_state_action` persists: a read
    /// message can settle the first-flight key in the envelope book. One answer for
    /// `MessageReceived` and `AckDbResult`.
    fn decision_mutates_coordination_state(decision: &RoutingDecision) -> bool {
        matches!(decision, RoutingDecision::Decrypted { .. })
    }

    /// The platform's answer to `OpenSession`: reopen from the bundle, and settle everything the
    /// open settles — `after_session_opened` saves the record and drains what waited behind the
    /// open, exactly as for a receiving open. A refusal keeps the held session (the reopen puts it
    /// back) and ends the open; the reason goes out as `OPEN_SESSION_REFUSED`, its message
    /// starting with the core's prefix (`PQ_REQUIRED: …` for a peer without Kyber-1024 keys).
    ///
    /// A bundle past the signed-prekey age limit opens only when no session is held and waiting
    /// for a rotation would not help (`plan_stale_spk` → `OpenDegraded`), and the answer then
    /// says so (`SessionOpenedAtRisk`). With a session held it is refused: the held one still
    /// works, and a degraded state would replace a sound one.
    fn handle_session_bundle_fetched(
        &mut self,
        contact_id: String,
        bundle: Result<SessionBundle, String>,
    ) -> Vec<Action> {
        let mut at_risk = false;
        let opened = bundle.map_err(OpenRefusal::Other).and_then(|b| {
            if let Some(age_secs) = b.stale_age_secs {
                at_risk = self.opens_stale_bundle(&contact_id, age_secs)?;
            }
            self.reopen_session_with_bundle(&contact_id, b.x3dh, b.kyber, at_risk)
        });
        match opened {
            Ok(_) => {
                self.opens.end(&contact_id);
                let mut actions = self.after_session_opened(&contact_id);
                if at_risk {
                    tracing::warn!(
                        target: "crypto::orchestrator",
                        contact_id = %contact_id,
                        "opened from a stale signed prekey — at risk until the device writes"
                    );
                    actions.push(Action::SessionOpenedAtRisk { contact_id });
                }
                actions
            }
            Err(reason) => {
                // `reopen_session_with_bundle` does this for its own refusals; a bundle the FFI
                // refused never reached it.
                self.reopen_refused(&contact_id);
                vec![Action::NotifyError {
                    code: "OPEN_SESSION_REFUSED".to_string(),
                    message: format!("contact={contact_id}: {reason}"),
                }]
            }
        }
    }

    /// Whether a bundle `age_secs` past its signed prekey's upload may open a session with
    /// `contact_id`: `Ok(true)` to open at risk, `Err` with the refusal otherwise.
    fn opens_stale_bundle(&self, contact_id: &str, age_secs: u64) -> Result<bool, OpenRefusal> {
        use crate::orchestration::stale_spk_plan::{StaleSpkPlan, plan_stale_spk};
        let refused =
            || OpenRefusal::Other(format!("PeerSpkStale: signed prekey {age_secs} s old"));
        if self.lifecycle.has_active_session(contact_id) {
            return Err(refused());
        }
        match plan_stale_spk(age_secs) {
            StaleSpkPlan::OpenDegraded => Ok(true),
            StaleSpkPlan::WaitForRotation => Err(refused()),
        }
    }

    /// A send of ours needs a session with `contact_id` and the platform holds none. One open per
    /// device: the first send is told to open, every later one to wait for it.
    fn handle_session_needed(&mut self, contact_id: String) -> Vec<Action> {
        if self.has_session_for_sending(&contact_id) {
            return vec![Action::SessionHeld { contact_id }];
        }
        if self.opens.begin(&contact_id) {
            vec![Action::OpenSession { contact_id }]
        } else {
            vec![Action::OpenInFlight { contact_id }]
        }
    }

    fn handle_network_reconnected(&mut self) -> Vec<Action> {
        let mut actions = vec![Action::ScheduleTimer {
            timer_id: "gc_sweep".to_string(),
            delay_ms: 1_000,
        }];

        // Drain any messages that were queued while offline.
        // Collect contact IDs first to avoid borrow conflicts.
        let pending_ids = self.router.contacts_with_pending();
        for contact_id in pending_ids {
            let decisions = self.router.drain_pending(&contact_id, &mut self.lifecycle);
            for decision in decisions {
                actions.extend(self.decision_to_actions(decision, &contact_id));
            }
        }

        actions
    }

    fn handle_app_launched(&mut self) -> Vec<Action> {
        // Schedule a GC sweep on launch.
        let mut actions = vec![Action::ScheduleTimer {
            timer_id: "gc_sweep".to_string(),
            delay_ms: 5_000,
        }];
        actions.push(Action::ScheduleTimer {
            timer_id: "pq_upgrade_sweep".to_string(),
            delay_ms: PQ_UPGRADE_SWEEP_DELAY_MS,
        });
        actions
    }

    /// Devices whose session should be reopened to get PQXDH v2 (design §6).
    ///
    /// A session opened before the cutover whose ML-KEM contribution never landed
    /// (`PqHandshake::None`) stays classical for its whole life: nothing in the ratchet brings PQ
    /// in later. A new session is v2 from its first message, so reopening is the whole upgrade.
    /// `DeferredV1` sessions are left alone — only their first flight, long since sent, was
    /// classical, and a new session would not protect it.
    ///
    /// Both ends see the same classical session after they update, and both may ask: the two new
    /// states cross like any two openings, each side keeps both, and the first message either
    /// reads settles on one.
    ///
    /// Devices already asked since launch are left out (`pq_upgrade_asked`). Sorted, so the
    /// batches are the same on every run.
    pub fn pq_upgrade_candidates(&self) -> Vec<String> {
        use crate::crypto::kyber_prekey_auth::PqHandshake;

        let mut candidates: Vec<String> = self
            .get_all_session_contact_ids()
            .into_iter()
            .filter(|contact_id| !self.pq_upgrade_asked.contains(contact_id))
            .filter(|contact_id| {
                self.get_session_health(contact_id)
                    .is_some_and(|health| health.pq_handshake == PqHandshake::None)
            })
            .collect();
        candidates.sort();
        candidates
    }

    /// One batch of the upgrade: reopen.
    ///
    /// `OpenSession` and not a teardown first. The platform answers it by fetching the peer's
    /// bundle and calling `reopen_session_with_bundle`, which keeps the held session when the
    /// peer has no Kyber-1024 keys yet (`PQ_REQUIRED`). So a peer still on an old build
    /// keeps its working classical session, and only a peer that can take a v2 session gets one.
    /// A teardown first would leave the pair with no session at all until the peer updated.
    ///
    /// An opening already in flight ends in a new session anyway, and a new session is v2, so
    /// those devices count as asked too.
    fn pq_upgrade_sweep(&mut self) -> Vec<Action> {
        let candidates = self.pq_upgrade_candidates();
        let more = candidates.len() > PQ_UPGRADE_BATCH;
        let mut actions = Vec::new();
        for contact_id in candidates.into_iter().take(PQ_UPGRADE_BATCH) {
            self.pq_upgrade_asked.insert(contact_id.clone());
            if self.opens.begin(&contact_id) {
                tracing::info!(
                    target: "crypto::orchestrator",
                    contact_id = %contact_id,
                    "reopening a classical session to upgrade it to PQXDH v2"
                );
                actions.push(Action::OpenSession { contact_id });
            }
        }
        if more {
            actions.push(Action::ScheduleTimer {
                timer_id: "pq_upgrade_sweep".to_string(),
                delay_ms: PQ_UPGRADE_BATCH_INTERVAL_MS,
            });
        }
        actions
    }

    fn handle_timer_fired(&mut self, timer_id: String) -> Vec<Action> {
        match timer_id.as_str() {
            "gc_sweep" => {
                let mut actions = self.lifecycle.prune_expired_acks();
                self.opens.prune_expired();
                actions.extend(self.retire_stale_handshakes());
                // Re-armed here: until 2026-10-20 the sweep ran once per launch or reconnect
                // and never again in a long-lived process (TODO 195).
                actions.push(Action::ScheduleTimer {
                    timer_id: "gc_sweep".to_string(),
                    delay_ms: GC_SWEEP_INTERVAL_MS,
                });
                actions
            }
            "pq_upgrade_sweep" => self.pq_upgrade_sweep(),
            _ => vec![],
        }
    }

    fn handle_heartbeat_received(
        &mut self,
        contact_id: String,
        message_id: String,
        data: Vec<u8>,
    ) -> Vec<Action> {
        let msg_num = match Self::routing_message_number(&data) {
            Ok(n) => n,
            Err(e) => return malformed(&message_id, &contact_id, e),
        };
        // Route the heartbeat through the normal decrypt path.
        let msg = crate::orchestration::message_router::IncomingMessage {
            sender_certificate: None,
            // A heartbeat's envelope is not carried here: an unreadable one is not answered.
            envelope_session: None,
            envelope: EnvelopeFacts::default(),
            message_id,
            contact_id: contact_id.clone(),
            wire_payload: data,
            msg_number: msg_num,
        };
        let decision = self.router.route_message(&mut self.lifecycle, &msg);
        match decision {
            RoutingDecision::Decrypted { actions, .. } => {
                // Read: the session is healthy and nothing is shown. The ratchet moved, though,
                // and the id is now in the ACK cache: the save and the ack are the same as for
                // any message. Until 2026-10-20 both were dropped here, so a heartbeat advanced
                // the chain in memory only (TODO 195).
                let mut all = actions;
                if let Some(save) = self.orchestrator_state_action() {
                    all.push(save);
                }
                all
            }
            other => self.decision_to_actions(other, &contact_id),
        }
    }

    // ── Decision → Actions ────────────────────────────────────────────────────

    /// Every decision a refused decrypt produced also says *why* it was refused.
    ///
    /// The decision itself is a decryption error, and it is the same for every cause; the
    /// cause is what a divergence is diagnosed from. Until 2026-09-24 it was dropped here
    /// (`reason: _`) and on the heal path (gone since 2026-09-27) never left the router, so a device log could
    /// show two phones answering every message with END_SESSION and not one word on what the
    /// ratchet had objected to. The platform bridge's `log_event` is not wired on iOS, so an
    /// action is the only channel that reaches the log.
    pub(super) fn decision_to_actions(
        &mut self,
        decision: RoutingDecision,
        contact_id: &str,
    ) -> Vec<Action> {
        let refused = match &decision {
            RoutingDecision::DecryptionErrorNeeded { reason, .. } => Some(reason.clone()),
            _ => None,
        };
        let mut actions = self.decide_actions(decision, contact_id);
        if let Some(reason) = refused {
            actions.push(decrypt_failed(reason));
        }
        actions
    }

    pub(super) fn decide_actions(
        &mut self,
        decision: RoutingDecision,
        _contact_id: &str,
    ) -> Vec<Action> {
        match decision {
            RoutingDecision::Decrypted {
                plaintext,
                envelope,
                actions,
                contact_id: cid,
                message_id: mid,
            } => {
                // Ahead of `actions`, which give the session out: see `Action::KeepOpened`.
                let mut all = Vec::with_capacity(actions.len() + 3);
                if is_kept(&plaintext) {
                    all.push(Action::KeepOpened {
                        contact_id: cid.clone(),
                        message_id: mid.clone(),
                        frame: crate::crypto::SecretBytes::from_slice(&plaintext),
                        envelope: envelope.clone(),
                    });
                }
                all.extend(actions);
                all.extend(decrypted_actions(cid, mid, plaintext, envelope));
                all
            }
            RoutingDecision::NeedSessionInit {
                contact_id: cid,
                queued_count,
            } => {
                if self.opens.begin(&cid) {
                    vec![Action::OpenReceiving { contact_id: cid }]
                } else {
                    // Our own open is in flight. The message waits in `pending_queues` (see
                    // `enqueue_or_reject`) and is routed again when it completes: it decrypts on
                    // the state we built, or opens beside it.
                    vec![Action::MessageQueuedPendingInit {
                        contact_id: cid,
                        queued_count: queued_count as u32,
                    }]
                }
            }
            RoutingDecision::DecryptionErrorNeeded {
                contact_id: cid,
                message_id,
                ratchet_key,
                writer_certificate,
                envelope_session,
                // Reported by `decision_to_actions`, which wraps this for every refusal.
                reason: _,
            } => {
                // Nothing held reads it and it carries no handshake: the writer is on a state we
                // do not have. Tell it, by the key it wrote with, and let the message go — the
                // writer resends it on the state it opens next. Recorded as processed once the
                // error exists, so a redelivery is a duplicate and sends no second one: one per
                // unread message. With no error to send (an unsealed message names no writer to
                // seal to) nothing is recorded: the platform may still try the sessions of the
                // sender's other devices, and a recorded message would read as a duplicate there.
                let route = self.reply_route(
                    envelope_session.as_deref(),
                    writer_certificate.as_deref(),
                    &cid,
                );
                match self.decryption_error_for(
                    &cid,
                    &message_id,
                    ratchet_key,
                    route,
                    DecryptionErrorHint::None,
                ) {
                    Some(error) => {
                        let mut actions = self.lifecycle.ack_mark_processed(&message_id);
                        actions.push(error);
                        actions
                    }
                    None => Vec::new(),
                }
            }
            RoutingDecision::Duplicate {
                message_id,
                recorded,
                actions,
            } => {
                let mut all = actions;
                all.push(Action::DuplicateDropped {
                    message_id,
                    recorded,
                });
                all
            }
            RoutingDecision::PendingAckCheck { message_id } => {
                vec![Action::CheckAckInDb { message_id }]
            }
            RoutingDecision::QueueFull { contact_id: cid } => {
                vec![Action::NotifyError {
                    code: "QUEUE_FULL".to_string(),
                    message: format!("Message queue full for {}", cid),
                }]
            }
            RoutingDecision::Error { message } => {
                vec![Action::NotifyError {
                    code: "ROUTING_ERROR".to_string(),
                    message,
                }]
            }
        }
    }

    // ── Orchestrator state persistence ────────────────────────────────────────

    /// The save of the orchestrator coordination state, after an event that changed it
    /// (`decision_mutates_coordination_state`).
    fn orchestrator_state_action(&self) -> Option<Action> {
        self.export_orchestrator_state_cfe()
            .ok()
            .map(|cfe| Action::SaveToSecureStore {
                slot: SecureStoreSlot::OrchestratorState,
                data: cfe.into(),
            })
    }
}

fn preview(plaintext: &[u8]) -> String {
    let s = String::from_utf8_lossy(plaintext);
    let chars: String = s.chars().take(50).collect();
    chars
}

/// The verdict, then the reason for the log. The verdict is what the platform acts on.
fn malformed(message_id: &str, from: &str, reason: String) -> Vec<Action> {
    vec![
        Action::MalformedDropped {
            message_id: message_id.to_string(),
        },
        Action::NotifyError {
            code: "MALFORMED_WIRE_PAYLOAD".to_string(),
            message: format!("{reason} (message {message_id} from {from})"),
        },
    ]
}

fn decrypt_failed(reason: String) -> Action {
    Action::NotifyError {
        code: DECRYPT_FAILED.to_string(),
        message: reason,
    }
}

/// Whether a decrypted message is kept until the platform has handled it (`Action::KeepOpened`):
/// whatever loses something for good when the app dies first.
///
/// The rest is only remembered as processed. A frame nothing reads and a silent type with no effect
/// lose nothing. A call signal is about a call this app was holding: handed out by a later launch,
/// it would ring for a call that is over.
fn is_kept(plaintext: &[u8]) -> bool {
    use crate::knst::{ControlType, Reading};
    crate::knst::Frame::parse(plaintext).is_ok_and(|frame| match frame.reading() {
        Reading::Message | Reading::Unsupported => true,
        Reading::Control(control) => match control {
            ControlType::DeliveryReceipt
            | ControlType::ContactCard
            | ControlType::Profile
            | ControlType::ReadSync => true,
            ControlType::Heartbeat
            | ControlType::SessionPing
            | ControlType::SessionReady
            | ControlType::Unknown { .. } => false,
        },
        Reading::CallSignal | Reading::ControlInParts => false,
    })
}

/// What a decrypted message becomes. Its type is read from the frame alone: a sealed envelope says
/// GENERIC, and what an unsealed one says is the server's to write.
///
/// Every sender frames what it encrypts, so a plaintext that is no frame is damaged, or of a frame
/// version this build does not read. It is dropped by name, like a payload that does not parse:
/// shown as text it would be noise, and held it would never complete.
///
/// Decrypting a silent control frame does advance the Double Ratchet chain
/// (receiving_chain_length, possibly last_ratchet_at on a DH step): heartbeats must exercise the
/// real path so session health is accurate, and last_ratchet_at is local-only, never sent to the
/// server.
pub(crate) fn decrypted_actions(
    contact_id: String,
    message_id: String,
    mut plaintext: Vec<u8>,
    envelope: EnvelopeFacts,
) -> Vec<Action> {
    use crate::knst::Reading;
    use zeroize::Zeroize;
    let actions = match crate::knst::Frame::parse(&plaintext) {
        Err(refusal) => malformed(&message_id, &contact_id, refusal.to_string()),
        Ok(frame) => match frame.reading() {
            Reading::Message => vec![
                Action::NotifyNewMessage {
                    chat_id: contact_id.clone(),
                    preview: preview(frame.body),
                },
                Action::MessageDecrypted {
                    contact_id,
                    message_id,
                    part: frame.into(),
                    envelope,
                },
            ],
            Reading::CallSignal => vec![Action::CallSignalDecrypted {
                contact_id,
                message_id,
                proto_bytes: frame.body.to_vec(),
                envelope,
            }],
            Reading::Control(control) => vec![Action::ControlFrameDecrypted {
                contact_id,
                message_id,
                control,
                body: frame.body.to_vec(),
                envelope,
            }],
            // Its other parts are never put together, and a part of it is not a message.
            Reading::ControlInParts => malformed(
                &message_id,
                &contact_id,
                format!(
                    "a silent frame of type {} in {} parts",
                    frame.content_type, frame.total_chunks
                ),
            ),
            // Its body is not handed over: nothing here can read it, and shown as text it was noise.
            Reading::Unsupported => vec![Action::UnsupportedMessage {
                contact_id,
                message_id,
                e2e_message_id: crate::knst::message_id_string(&frame.message_id),
                content_type: frame.content_type,
                envelope,
            }],
        },
    };
    // Only the body leaves, copied out; the frame it came from is zeroed, not merely freed.
    plaintext.zeroize();
    actions
}
