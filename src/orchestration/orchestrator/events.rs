//! Dispatch incoming events and translate routing decisions into ordered platform actions.

use super::{
    OpenRefusal, Orchestrator, PQ_UPGRADE_BATCH, PQ_UPGRADE_BATCH_INTERVAL_MS,
    PQ_UPGRADE_SWEEP_DELAY_MS, SessionBundle,
};
use crate::crypto::SecretBytes;
use crate::orchestration::actions::{Action, EnvelopeFacts, IncomingEvent, SecureStoreSlot};
use crate::orchestration::decryption_error::{DecryptionError, DecryptionErrorHint};
use crate::orchestration::message_router::{IncomingMessage, RoutingDecision, mark_processed};
use crate::orchestration::session_lifecycle::RatchetKeyOwner;

// ── Constants ─────────────────────────────────────────────────────────────────

/// `NotifyError` code for a decrypt the ratchet refused. The message is the ratchet's own error.
pub(super) const DECRYPT_FAILED: &str = "decrypt_failed";

/// How long a processed message id is remembered: 30 days. A shorter one lets the server's
/// redelivery of an old message be processed twice.
const PROCESSED_KEPT_SECS: u64 = 30 * 24 * 60 * 60;

/// How often the GC sweep runs after its first run on launch: old processed ids, openings past
/// their time and the retirement of unanswered handshakes past their age.
pub(super) const GC_SWEEP_INTERVAL_MS: u64 = 10 * 60 * 1000;

/// The timers the platform is asked for and answers with `TimerFired`.
const GC_SWEEP: &str = "gc_sweep";
const PQ_UPGRADE_SWEEP: &str = "pq_upgrade_sweep";

/// Where a DECRYPTION_ERROR goes (`Orchestrator::reply_route`).
pub(super) enum ReplyRoute {
    /// Back along the session envelope pair with this session id.
    Envelope(String),
    /// Sealed to this X25519 identity key, which the writer's certificate vouched for.
    Identity(Vec<u8>),
}

impl Orchestrator {
    /// What `event` asks of the platform: the actions to carry out, in order. What comes of a
    /// network or storage action returns as a further event.
    pub fn handle_event(&mut self, event: IncomingEvent) -> Vec<Action> {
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
            } => self.encrypt_and_send(
                contact_id,
                message_id,
                &plaintext,
                content_type,
                "OUTGOING_MESSAGE_ENCRYPT_FAILED",
            ),
            IncomingEvent::OutgoingCallSignal {
                contact_id,
                message_id,
                proto_bytes,
            } => self.encrypt_and_send(
                contact_id,
                message_id,
                &proto_bytes,
                crate::knst::ContentType::CallSignal as u8,
                "CALL_SIGNAL_ENCRYPT_FAILED",
            ),
            IncomingEvent::SessionInitCompleted {
                contact_id,
                session_data,
            } => self.handle_session_init_completed(contact_id, session_data),
            IncomingEvent::AckReceived { message_id } => {
                vec![Action::MarkMessageDelivered { message_id }]
            }
            IncomingEvent::SessionBundleFetched { contact_id, bundle } => {
                self.handle_session_bundle_fetched(contact_id, *bundle)
            }
            IncomingEvent::SessionBundleUnavailable { contact_id } => {
                self.reopen_refused(&contact_id);
                Vec::new()
            }
            IncomingEvent::SessionNeeded { contact_id } => self.handle_session_needed(contact_id),
            IncomingEvent::NetworkReconnected => self.handle_network_reconnected(),
            IncomingEvent::AppLaunched => vec![
                schedule(GC_SWEEP, 5_000),
                schedule(PQ_UPGRADE_SWEEP, PQ_UPGRADE_SWEEP_DELAY_MS),
            ],
            IncomingEvent::TimerFired { timer_id } => self.handle_timer_fired(&timer_id),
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
        // writer and opened it (`open_envelope`). When the message it is about came with a
        // certificate, it is in an X25519 box.
        let error = if opened {
            DecryptionError::decode(&payload)
        } else {
            self.lifecycle.keys().open_decryption_error(&payload)
        };
        match error {
            Ok(error) => self.answer_decryption_error(contact_id, error),
            Err(e) => vec![notify_error(
                "DECRYPTION_ERROR_UNREADABLE",
                format!("{e} (from {contact_id})"),
            )],
        }
    }

    fn answer_decryption_error(
        &mut self,
        contact_id: String,
        error: DecryptionError,
    ) -> Vec<Action> {
        let owner = self
            .lifecycle
            .ratchet_key_owner(&contact_id, &error.ratchet_key);
        tracing::warn!(
            target: "orchestration",
            contact_id = %contact_id,
            message_id = %error.message_id,
            state = ?owner,
            "the peer could not read a message of ours"
        );

        let mut actions = Vec::new();
        match owner {
            RatchetKeyOwner::Unknown => return actions,
            RatchetKeyOwner::Previous => {}
            RatchetKeyOwner::Current => {
                self.lifecycle.retire_current(&contact_id);
                actions.extend(self.session_save(&contact_id));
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

    /// The key to seal a decryption error to, if `certificate` names a writer we may answer: it
    /// passes `identity_for_opening` against the server keys held now, and its key derives to
    /// `device`, the device the message was filed under.
    ///
    /// Both paths that answer an unread message ask this — a failed receiving open and a message
    /// no held state reads. Until 2026-09-28 only the first did; the second sealed the error to
    /// whatever key the certificate named, signed or not (construct-protocol `DE-1`). Anyone who
    /// knows our public identity key can seal an envelope to us, so an unchecked certificate made
    /// us answer a stranger's claim, to a device the stranger chose.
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

    /// Build the DECRYPTION_ERROR for a message from `contact_id` we could not read.
    ///
    /// `None` without a `route`: the message came in no envelope of ours and with no certificate we
    /// may answer. An unsealed message has none — only DEBUG builds send one — and the writer then
    /// learns nothing; there is no address to tell it at that the relay could not also read.
    pub(super) fn decryption_error_for(
        &self,
        contact_id: &str,
        message_id: &str,
        ratchet_key: [u8; 32],
        route: Option<ReplyRoute>,
        hint: DecryptionErrorHint,
    ) -> Option<Action> {
        let Some(route) = route else {
            tracing::warn!(
                target: "orchestration",
                contact_id = %contact_id,
                message_id = %message_id,
                "unreadable message carries no envelope and no certificate — no error can be sent"
            );
            return None;
        };
        let error = DecryptionError {
            ratchet_key: ratchet_key.to_vec(),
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

    fn handle_message_received(
        &mut self,
        message_id: String,
        from: String,
        data: Vec<u8>,
        sender_certificate: Option<crate::crypto::sealed_sender::SenderCertificate>,
        envelope_session: Option<String>,
        envelope: EnvelopeFacts,
    ) -> Vec<Action> {
        // What does not parse can never open: routed, it would start a receiving open or a
        // DECRYPTION_ERROR for nothing.
        let wire = match crate::wire_payload::unpack(&data) {
            Ok(wire) => wire,
            Err(e) => return malformed(&message_id, &from, e.to_string()),
        };

        let incoming = IncomingMessage {
            sender_certificate,
            envelope_session,
            envelope,
            contact_id: from.clone(),
            wire,
            message_id,
        };

        let decision = self.router.route_message(&mut self.lifecycle, &incoming);
        // Only a read message changes what the coordination state holds: it can settle the
        // first-flight key in the envelope book.
        let read = matches!(decision, RoutingDecision::Decrypted { .. });
        let mut actions = self.decision_to_actions(decision);
        if read {
            actions.extend(self.orchestrator_state_save());
        }
        actions
    }

    /// Encrypt `frame` for `contact_id` and send it as `content_type`; a refusal goes out under the
    /// code `refused`.
    ///
    /// The save of the advanced ratchet state, then the send — in that order. Sent first and
    /// crashed before the save, the peer's chain would advance on decryption while this side's
    /// stays stale, and the session is broken; saved first and crashed before the send, the
    /// message is advanced-but-unsent, which a resend recovers.
    fn encrypt_and_send(
        &mut self,
        contact_id: String,
        message_id: String,
        frame: &[u8],
        content_type: u8,
        refused: &str,
    ) -> Vec<Action> {
        let payload = match self.encrypt_bytes_for(&contact_id, frame) {
            Ok(payload) => payload,
            Err(e) => return vec![notify_error(refused, e)],
        };
        let mut actions = Vec::with_capacity(2);
        actions.extend(self.session_save(&contact_id));
        actions.push(Action::SendEncryptedMessage {
            to: contact_id,
            payload,
            message_id,
            content_type,
        });
        actions
    }

    fn handle_session_init_completed(
        &mut self,
        contact_id: String,
        session_data: Vec<u8>,
    ) -> Vec<Action> {
        self.opens.end(&contact_id);

        // If the import fails nothing was opened: say so, and do not drain the queue or announce
        // a session.
        if !session_data.is_empty()
            && let Err(e) = self
                .lifecycle
                .import_session_bytes(&contact_id, &session_data)
        {
            return vec![notify_error(
                "session_import_failed",
                format!("contact={contact_id}: {e}"),
            )];
        }

        self.after_session_opened(&contact_id)
    }

    /// Everything a session that now exists settles: the save, the queue behind it, the notice.
    ///
    /// Shared by the platform's `SessionInitCompleted`, `open_receiving` and the answer to
    /// `OpenSession` (`SessionBundleFetched`). The caller ends the open in flight before this, so
    /// that what is drained may open.
    pub(super) fn after_session_opened(&mut self, contact_id: &str) -> Vec<Action> {
        let mut actions = Vec::from_iter(self.session_save(contact_id));
        actions.extend(self.drain_waiting(contact_id));
        actions.push(Action::NotifySessionCreated {
            contact_id: contact_id.to_string(),
        });
        actions
    }

    /// What the messages waiting for a session with `contact_id` become now.
    fn drain_waiting(&mut self, contact_id: &str) -> Vec<Action> {
        self.router
            .drain_pending(contact_id, &mut self.lifecycle)
            .into_iter()
            .flat_map(|decision| self.decision_to_actions(decision))
            .collect()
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
                self.reopen_refused(&contact_id);
                vec![notify_error(
                    "OPEN_SESSION_REFUSED",
                    format!("contact={contact_id}: {reason}"),
                )]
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
        let mut actions = vec![schedule(GC_SWEEP, 1_000)];
        for contact_id in self.router.contacts_with_pending() {
            actions.extend(self.drain_waiting(&contact_id));
        }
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
    pub(super) fn pq_upgrade_candidates(&self) -> Vec<String> {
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
                actions.push(Action::OpenSession { contact_id });
            }
        }
        if more {
            actions.push(schedule(PQ_UPGRADE_SWEEP, PQ_UPGRADE_BATCH_INTERVAL_MS));
        }
        actions
    }

    fn handle_timer_fired(&mut self, timer_id: &str) -> Vec<Action> {
        match timer_id {
            GC_SWEEP => {
                let mut actions = vec![Action::ForgetProcessed {
                    cutoff_secs: self.clock.now_secs().saturating_sub(PROCESSED_KEPT_SECS),
                }];
                self.opens.prune_expired();
                actions.extend(self.retire_stale_handshakes());
                // Re-armed here: until 2026-10-20 the sweep ran once per launch or reconnect
                // and never again in a long-lived process (TODO 195).
                actions.push(schedule(GC_SWEEP, GC_SWEEP_INTERVAL_MS));
                actions
            }
            PQ_UPGRADE_SWEEP => self.pq_upgrade_sweep(),
            _ => vec![],
        }
    }

    // ── Decision → Actions ────────────────────────────────────────────────────

    pub(super) fn decision_to_actions(&mut self, decision: RoutingDecision) -> Vec<Action> {
        match decision {
            RoutingDecision::Decrypted {
                contact_id,
                message_id,
                plaintext,
                envelope,
                session,
            } => {
                let save = save_of(contact_id.clone(), session);
                read_message(contact_id, message_id, plaintext, envelope, Some(save))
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
                reason,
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
                let error = self.decryption_error_for(
                    &cid,
                    &message_id,
                    ratchet_key,
                    route,
                    DecryptionErrorHint::None,
                );
                let mut actions = Vec::new();
                if let Some(error) = error {
                    actions.extend([mark_processed(&message_id), error]);
                }
                // What the ratchet objected to. The answer is the same for every cause, and the
                // cause is what a divergence is diagnosed from: until 2026-09-24 it was dropped
                // here, and a device log could show two phones refusing every message without a
                // word on why.
                actions.push(notify_error(DECRYPT_FAILED, reason));
                actions
            }
            // Already decrypted, and nobody recorded it: a duplicate, not a desync. Recorded now,
            // so the next copy does not come here.
            RoutingDecision::Duplicate { message_id } => vec![
                mark_processed(&message_id),
                Action::DuplicateDropped {
                    message_id,
                    recorded: false,
                },
            ],
            RoutingDecision::QueueFull { contact_id: cid } => vec![notify_error(
                "QUEUE_FULL",
                format!("Message queue full for {cid}"),
            )],
        }
    }

    // ── Saves ─────────────────────────────────────────────────────────────────

    /// The save of the record held with `contact_id`, as it is now.
    pub(super) fn session_save(&self, contact_id: &str) -> Option<Action> {
        let bytes = self.lifecycle.export_session_bytes_for(contact_id).ok()?;
        Some(save_of(contact_id.to_string(), bytes.into()))
    }

    /// The save of the coordination state, as it is now.
    fn orchestrator_state_save(&self) -> Option<Action> {
        let bytes = self.export_orchestrator_state_cfe().ok()?;
        Some(Action::SaveToSecureStore {
            slot: SecureStoreSlot::OrchestratorState,
            data: bytes.into(),
        })
    }
}

fn save_of(contact_id: String, session: SecretBytes) -> Action {
    Action::SaveToSecureStore {
        slot: SecureStoreSlot::Session { contact_id },
        data: session,
    }
}

fn schedule(timer_id: &str, delay_ms: u64) -> Action {
    Action::ScheduleTimer {
        timer_id: timer_id.to_string(),
        delay_ms,
    }
}

fn notify_error(code: &str, message: String) -> Action {
    Action::NotifyError {
        code: code.to_string(),
        message,
    }
}

/// What a message just read asks for: that it is kept and recorded, then `save` — the session with
/// its key spent — and then what it says. In that order: see `Action::KeepOpened`.
pub(super) fn read_message(
    contact_id: String,
    message_id: String,
    plaintext: Vec<u8>,
    envelope: EnvelopeFacts,
    save: Option<Action>,
) -> Vec<Action> {
    let mut actions = Vec::with_capacity(5);
    if is_kept(&plaintext) {
        actions.push(Action::KeepOpened {
            contact_id: contact_id.clone(),
            message_id: message_id.clone(),
            frame: SecretBytes::from_slice(&plaintext),
            envelope: envelope.clone(),
        });
    }
    actions.push(mark_processed(&message_id));
    actions.extend(save);
    actions.extend(decrypted_actions(
        contact_id, message_id, plaintext, envelope,
    ));
    actions
}

fn preview(plaintext: &[u8]) -> String {
    String::from_utf8_lossy(plaintext)
        .chars()
        .take(50)
        .collect()
}

/// The verdict, then the reason for the log. The verdict is what the platform acts on.
fn malformed(message_id: &str, from: &str, reason: String) -> Vec<Action> {
    vec![
        Action::MalformedDropped {
            message_id: message_id.to_string(),
        },
        notify_error(
            "MALFORMED_WIRE_PAYLOAD",
            format!("{reason} (message {message_id} from {from})"),
        ),
    ]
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
            | ControlType::ReadSync
            | ControlType::ChatJoins => true,
            ControlType::Heartbeat
            | ControlType::SessionPing
            | ControlType::SessionReady
            // Asked for again with the next listing; a secret is not written down for that.
            | ControlType::AccountKey
            | ControlType::AccountKeyRequest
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
