/// Orchestrator — top-level facade (Phase 5).
///
/// Single entry point for all platform events. Swift / Kotlin call ONE function:
///
/// ```swift
/// let actions = orchestrator.handleEvent(event)
/// // execute each action, then feed results back as new events
/// ```
///
/// The `Orchestrator` holds the full orchestration state:
/// - `SessionLifecycleManager` (sessions current and previous, ACK, PQ)
/// - `MessageRouter` (routing decisions)
/// - Coordinator state: init locks, cooldowns
use std::collections::HashSet;
use std::sync::Arc;

use crate::crypto::client_api::ClassicClient;
use crate::crypto::suites::classic::ClassicSuiteProvider;
use crate::orchestration::actions::{Action, IncomingEvent, SecureStoreSlot};
use crate::orchestration::clock::{Clock, system_clock};
use crate::orchestration::decryption_error::{DecryptionError, DecryptionErrorHint};
use crate::orchestration::message_router::{IncomingMessage, MessageRouter, RoutingDecision};
use crate::orchestration::session_lifecycle::RatchetKeyOwner;
use crate::orchestration::session_lifecycle::SessionLifecycleManager;
use crate::orchestration::session_machine::{
    Effect as SessionEffect, Event as SessionEvent, SessionMachine,
};

mod device_keys;

// Keep the existing public Rust import paths for the event payload types.
pub use super::session_bundle::{KyberBundleKeys, SessionBundle};

// ── Constants ─────────────────────────────────────────────────────────────────

/// How often the GC sweep runs after its first run on launch: ACK-cache pruning, lifecycle
/// pruning and the retirement of unanswered handshakes past their age.
const GC_SWEEP_INTERVAL_MS: u64 = 10 * 60 * 1000;

// ── Orchestrator ──────────────────────────────────────────────────────────────

/// Binary first message for RESPONDER path — replaces JSON-encoded `&[u8]`.
pub struct IncomingFirstMessage {
    pub ephemeral_public_key: Vec<u8>,
    pub message_number: u32,
    /// Raw sealed box: nonce[12] ++ ciphertext
    pub content: Vec<u8>,
    pub one_time_prekey_id: u32,
    /// DR message suite (the NEGOTIATED suite the initiator encrypted with, e.g.
    /// `SuiteID::PQ_RATCHET`), distinct from the bundle's crypto suite. Must be carried from
    /// the wire so the responder rebuilds the exact AEAD associated data — see task #12.
    pub suite_id: u16,
    /// PQ epoch tag the initiator authenticated into the AD (0 for other suites).
    pub pq_message_epoch: u32,
    /// Its key's index in the sender's chain of that epoch (0 with epoch 0).
    pub pq_key_index: u32,
    /// Sparse PQ-ratchet field (initiator KEM public / responder ciphertext); `None`
    /// for other suites.
    pub pq_ratchet_field: Option<crate::crypto::messaging::double_ratchet::PqRatchetWireField>,
    /// The wire carried `PQXDH_V2_FLAG` (`DecodedWirePayload::pqxdh_v2`).
    pub pqxdh_v2: bool,
    /// Our Kyber prekey the initiator encapsulated to (wire `kyber_otpk_id`).
    pub kyber_prekey_id: u32,
    /// ML-KEM-1024 ciphertext (1568 bytes).
    pub kem_ciphertext: Vec<u8>,
    /// The initiator's ML-KEM-1024 identity key (1568 bytes) — pinned and answered to.
    pub kem_identity: Option<Vec<u8>>,
    /// The AD version the sealed box was authenticated with (`DecodedWirePayload::ad_version`).
    pub ad_version: u8,
}

impl IncomingFirstMessage {
    /// The first message as the envelope carries it (`encrypted_payload`), unpacked here so that
    /// no field the responder needs — the PQXDH v2 flag, the Kyber prekey id, the KEM ciphertext,
    /// the PQ-ratchet tags — passes through a platform copy on the way in.
    pub fn from_wire_payload(wire_payload: &[u8]) -> Result<Self, String> {
        let d = crate::wire_payload::unpack(wire_payload)
            .map_err(|e| format!("wire_payload unpack failed: {e}"))?;
        Ok(Self {
            ephemeral_public_key: d.dh_public_key,
            message_number: d.message_number,
            content: d.sealed_box,
            one_time_prekey_id: d.one_time_prekey_id,
            suite_id: d.suite_id,
            pq_message_epoch: d.pq_message_epoch,
            pq_key_index: d.pq_key_index,
            pq_ratchet_field: d.pq_ratchet_field,
            pqxdh_v2: d.pqxdh_v2,
            kyber_prekey_id: d.kyber_otpk_id,
            kem_ciphertext: d.kem_ciphertext.unwrap_or_default(),
            kem_identity: d.kem_identity,
            ad_version: d.ad_version,
        })
    }
}

/// An encrypted outgoing message and the handshake header it carries, ready to pack.
#[derive(Debug, Clone)]
pub struct OutgoingEncrypted {
    pub message: crate::crypto::messaging::double_ratchet::EncryptedRatchetMessage,
    /// `nonce || ciphertext`.
    pub sealed_box: Vec<u8>,
    /// Present on the initiator's first flight (`PrekeyHeader`).
    pub header: Option<crate::crypto::messaging::double_ratchet::PrekeyHeader>,
}

impl OutgoingEncrypted {
    /// The wire payload. What is present sets the flags (`wire_payload::pack`).
    pub fn pack(&self) -> Result<Vec<u8>, crate::wire_payload::WirePayloadError> {
        let (otpk_id, kyber_prekey_id, kem, kem_identity) = match &self.header {
            Some(h) => (
                h.one_time_prekey_id,
                h.kyber_prekey_id,
                (!h.kem_ciphertext.is_empty()).then_some(h.kem_ciphertext.as_slice()),
                (!h.kem_identity.is_empty()).then_some(h.kem_identity.as_slice()),
            ),
            None => (0, 0, None, None),
        };
        crate::wire_payload::pack_message(
            self.message.ad_version,
            &self.message.dh_public_key,
            self.message.message_number,
            otpk_id,
            kyber_prekey_id,
            self.message.previous_chain_length,
            self.message.suite_id,
            kem,
            kem_identity,
            self.message.identity_proof_ciphertext.as_deref(),
            &self.sealed_box,
            self.message.pq_message_epoch,
            self.message.pq_key_index,
            self.message.pq_ratchet_field.clone(),
        )
    }
}

/// The peek's verdict on a decrypted payload, and the payload wiped: in the extension the text
/// has no reader, so it is zeroed as soon as it is classified rather than left in freed memory.
fn peek_verdict(plaintext: &mut Vec<u8>, content_type: u8) -> PeekVerdict {
    use zeroize::Zeroize;
    let kind = decrypted_kind(plaintext, content_type);
    plaintext.zeroize();
    match kind {
        DecryptedKind::Message { announced: true } => PeekVerdict::Visible,
        _ => PeekVerdict::Control,
    }
}

/// What a sealed delivery is, decided without acting on it (`Orchestrator::peek_sealed`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeekVerdict {
    /// Already processed by the app: its message key is spent in the stored session.
    AlreadyHandled,
    /// A message the app would announce.
    Visible,
    /// A silent control frame, a call signal or a DECRYPTION_ERROR: nothing to announce.
    Control,
    /// Not read here, for any reason. The alert shows.
    Unreadable,
}

pub struct Orchestrator {
    lifecycle: SessionLifecycleManager,
    router: MessageRouter,
    /// What phase each ratchet is in, and the only thing that decides whether a session may be
    /// opened or torn down right now.
    ///
    /// Replaces three maps — `init_locks`, `cooldowns` and `pending_end_sessions` — which were
    /// three views of one lifecycle, each with its own window and no owner of the sequence. See
    /// `session_machine` and `decisions/session-is-one-state-machine.md`.
    sessions: SessionMachine,
    /// A responder init burned a Kyber one-time prekey since `take_kyber_prekeys_to_persist`.
    kyber_prekeys_dirty: bool,
    /// Devices the PQXDH v2 upgrade sweep has already asked to reopen since launch.
    ///
    /// In memory on purpose: "once" means once per launch, not once ever. A reopen refused
    /// because the peer is still on a build without Kyber-1024 keys leaves the classical session
    /// in place, and the next launch is when to try again — the peer may have updated by then.
    /// Within a launch, a second ask is the loop the batch timer would otherwise become.
    pq_upgrade_asked: HashSet<String>,
    /// Messages already resent after a peer's decryption error. In memory: it bounds a loop within
    /// a run, and a restart that forgets it costs at most one more resend of each.
    resent_after_error: HashSet<String>,
    /// Devices whose next open goes without a one-time prekey, classical or Kyber: the peer said in
    /// a decryption error that it does not hold the one it would be given
    /// (`DecryptionErrorHint::PrekeyUnavailable`). Until 0.64 each platform kept this beside the
    /// `SessionRetired` action, iOS per account in memory and dropping only the classical key,
    /// Android per device and fetching no one-time keys at all (todo/253). Cleared by the open that
    /// honours it. In memory, as both platform copies were: a restart costs at most one more
    /// refused handshake, which asks again.
    open_without_one_time_prekey: HashSet<String>,
    /// The server keys a sender certificate is checked against before it opens a session
    /// (`set_trusted_server_keys`). In memory: the platform sets them at every launch.
    server_trust: crate::crypto::sealed_sender::ServerTrust,
    /// Read for a certificate's age; the same clock as the router's and the machine's.
    clock: Arc<dyn Clock>,
}

/// What `Orchestrator::open_receiving` did.
#[derive(Debug)]
pub struct ReceivingOpen {
    /// The device the session opened with.
    pub opened_device: Option<String>,
    /// The message the session opened from.
    pub opener_message_id: Option<String>,
    /// The opener's own answer, the save, the drain, the notice; on failure, a decryption error
    /// for each message given up.
    pub actions: Vec<Action>,
    /// On failure: every carrier attempted or refused — each proven unable to open.
    pub tried_message_ids: Vec<String>,
    /// On failure: the rest of the queue, dropped with it.
    pub dropped_message_ids: Vec<String>,
    /// On failure: the last attempt's refusal, for the platform's key-repair and 3-DH hint.
    pub last_error: Option<String>,
    /// A certificate could not be checked for want of a server key: nothing was dropped, and the
    /// same open may succeed once `set_trusted_server_keys` has been called.
    pub awaiting_server_key: bool,
}

/// Why a bundle opened no session. `Display` is the text `OPEN_SESSION_REFUSED` carries.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OpenRefusal {
    /// PQXDH v2 is mandatory and this bundle yields no Kyber prekey this device can trust.
    #[error("PQ_REQUIRED: {reason:?} — no session opened to device {contact_id}")]
    PqRequired {
        reason: crate::orchestration::pq_prekey_plan::PqxdhRefusal,
        contact_id: String,
    },
    #[error("{0}")]
    Other(String),
}

impl From<String> for OpenRefusal {
    fn from(message: String) -> Self {
        OpenRefusal::Other(message)
    }
}

/// A sealed delivery opened by `Orchestrator::open_sealed`: the route `sealed_route` chose and its
/// answer. This is what the platform's sender resolution used to compute across three separate
/// calls and a hand-parsed `SealedInner`; the route is decided here, so no client reads
/// `SealedInner` fields or branches on them again (construct-docs TODO 140).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealedOpen {
    /// A session envelope named the writer. The platform labels a DECRYPTION_ERROR's content
    /// type from `kind`.
    SessionEnvelope {
        writer_device: String,
        session_id: String,
        body: Vec<u8>,
        kind: crate::crypto::sealed_sender::envelope::EnvelopeKind,
        retired: bool,
    },
    /// A session's first flight sealed whole. The certificate names the writer; the wire payload
    /// goes to the platform as before. `content_type` is `SealedInner.content_type`.
    FirstFlight {
        writer_account: String,
        writer_device: String,
        certificate: crate::crypto::sealed_sender::SenderCertificate,
        trust: crate::crypto::sealed_sender::CertificateVerdict,
        first_flight_payload: Vec<u8>,
        content_type: u8,
    },
    /// A sender certificate sealed to this device's identity key; the wire payload travels in
    /// `SealedInner.encrypted_payload` beside it.
    CertSealed {
        writer_account: String,
        writer_device: String,
        certificate: crate::crypto::sealed_sender::SenderCertificate,
        trust: crate::crypto::sealed_sender::CertificateVerdict,
        content_type: u8,
        encrypted_payload: Vec<u8>,
    },
}

/// How long after `AppLaunched` the PQXDH v2 upgrade sweep runs (ms).
///
/// After the launch-time fetch of pending messages, not with them: the
/// backlog then decrypts on the state it was written on without first being tried against the
/// new one.
pub const PQ_UPGRADE_SWEEP_DELAY_MS: u64 = 15_000;

/// How many devices one pass of the upgrade sweep reopens.
///
/// Each reopen is a bundle fetch and one of the peer's one-time prekeys. A device with many
/// classical sessions reopens them in batches rather than in one burst.
pub const PQ_UPGRADE_BATCH: usize = 8;

/// The pause between two batches of the upgrade sweep (ms).
pub const PQ_UPGRADE_BATCH_INTERVAL_MS: u64 = 30_000;

/// Where a DECRYPTION_ERROR goes (`Orchestrator::reply_route`).
enum ReplyRoute {
    /// Back along the session envelope pair with this session id.
    Envelope(String),
    /// Sealed to this X25519 identity key, which the writer's certificate vouched for.
    Identity(Vec<u8>),
}

impl Orchestrator {
    /// Create a new orchestrator for the given local user.
    ///
    /// `client` is a freshly constructed (or key-restored) `ClassicClient`.
    pub fn new(client: ClassicClient<ClassicSuiteProvider>, my_user_id: String) -> Self {
        Self::new_with_clock(client, my_user_id, system_clock())
    }

    pub fn new_with_clock(
        client: ClassicClient<ClassicSuiteProvider>,
        my_user_id: String,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            lifecycle: SessionLifecycleManager::new_with_clock(client, my_user_id, clock.clone()),
            router: MessageRouter::with_clock(clock.clone()),
            sessions: SessionMachine::new(clock.clone()),
            kyber_prekeys_dirty: false,
            pq_upgrade_asked: HashSet::new(),
            resent_after_error: HashSet::new(),
            open_without_one_time_prekey: HashSet::new(),
            server_trust: crate::crypto::sealed_sender::ServerTrust::pinned(),
            clock,
        }
    }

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
                content_type,
                sender_certificate,
                envelope_session,
            } => self.handle_message_received(
                message_id,
                from,
                data,
                content_type,
                sender_certificate.map(|c| *c),
                envelope_session,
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
    fn reply_route(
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

    fn decryption_error_for(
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

    // ── Accessors ─────────────────────────────────────────────────────────────

    pub fn my_user_id(&self) -> &str {
        self.lifecycle.my_user_id()
    }

    pub fn has_active_session(&self, contact_id: &str) -> bool {
        self.lifecycle.has_active_session(contact_id)
    }

    /// Whether a message to `contact_id` can be written on the current state — what the platform
    /// asks before every send. A handshake the peer has not answered within
    /// `MAX_UNANSWERED_HANDSHAKE_AGE_SECS` is retired first: a first flight written on it could
    /// reach the peer after the prekey it was sealed to is gone, and nobody could tell who wrote
    /// it. The platform then opens a new state from a fresh bundle, as for any missing session;
    /// the retired one still reads a late answer.
    pub fn has_session_for_sending(&mut self, contact_id: &str) -> bool {
        self.lifecycle.retire_stale_handshake(contact_id);
        self.lifecycle.has_active_session(contact_id)
    }

    /// `retire_stale_handshake` for every device with a current state (the GC sweep), and the
    /// save of each record it changed — a retirement that stays in memory comes back as the
    /// current state after a restart.
    fn retire_stale_handshakes(&mut self) -> Vec<Action> {
        let mut actions = Vec::new();
        for contact_id in self.lifecycle.active_contacts() {
            if self.lifecycle.retire_stale_handshake(&contact_id)
                && let Ok(bytes) = self.lifecycle.export_session_bytes_for(&contact_id)
            {
                actions.push(Action::SaveToSecureStore {
                    slot: SecureStoreSlot::Session { contact_id },
                    data: bytes.into(),
                });
            }
        }
        actions
    }

    pub fn pending_message_count(&self, contact_id: &str) -> usize {
        self.router.pending_count(contact_id)
    }

    /// Remove all volatile local orchestration state for a contact the platform
    /// deliberately forgot.
    ///
    /// This is not a protocol reset and does not emit END_SESSION. It exists so
    /// local delete/re-add cannot reuse stale pending/control state and
    /// force the next add down the RESPONDER path.
    /// The person reset the session with `contact_id`: retire the current state, as a peer's
    /// decryption error would, and let the next send open a new one. Nothing is sent — the peer
    /// opens the new state from its header beside the one it holds. What the peer still sends on
    /// the retired state decrypts.
    ///
    /// Returns the save of the record, or nothing when there was no current state.
    pub fn retire_session(&mut self, contact_id: &str) -> Vec<Action> {
        if !self.lifecycle.retire_current(contact_id) {
            return Vec::new();
        }
        self.lifecycle
            .export_session_bytes_for(contact_id)
            .map(|bytes| {
                vec![Action::SaveToSecureStore {
                    slot: SecureStoreSlot::Session {
                        contact_id: contact_id.to_string(),
                    },
                    data: bytes.into(),
                }]
            })
            .unwrap_or_default()
    }

    pub fn forget_contact_state(&mut self, contact_id: &str) {
        self.router.forget_contact(contact_id);
        self.lifecycle.forget_contact_state(contact_id);
        self.sessions.handle(contact_id, SessionEvent::Forget);
    }

    pub fn ack_is_processed(&self, message_id: &str) -> crate::orchestration::AckCheckResult {
        self.lifecycle.ack_is_processed(message_id)
    }

    pub fn ack_mark_processed(&mut self, message_id: &str) -> Vec<crate::orchestration::Action> {
        self.lifecycle.ack_mark_processed(message_id)
    }

    /// Export the full orchestrator coordination state as a CFE binary blob.
    ///
    /// Captures init locks, the identity pins and the envelope book.  Persist under `SecureStoreSlot::OrchestratorState`.
    pub fn export_orchestrator_state_cfe(&self) -> Result<Vec<u8>, String> {
        // Serialise only the device ids — timestamps are ephemeral, and the machine re-dates
        // what it restores (`SessionMachine::restore_opening`).
        let lock_ids: std::collections::HashSet<String> =
            self.sessions.opening_device_ids().into_iter().collect();
        self.lifecycle.export_orchestrator_state_cfe(&lock_ids)
    }

    /// Restore the full orchestrator coordination state from a CFE binary blob.
    ///
    /// All in-memory queues and the init_locks set are replaced.
    pub fn import_orchestrator_state_cfe(&mut self, data: &[u8]) -> Result<(), String> {
        let restored_ids = self.lifecycle.import_orchestrator_state_cfe(data)?;
        self.sessions.restore_opening(restored_ids);
        Ok(())
    }

    // ── Session-crypto delegates ──────────────────────────────────────────────

    pub fn get_all_session_contact_ids(&self) -> Vec<String> {
        self.lifecycle.active_contacts()
    }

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

    /// The server's certificate-signing keys, as the platform holds them: the well-known key and
    /// its pins. Replaced whole; nothing opens a receiving session before the first call.
    pub fn set_trusted_server_keys(&mut self, keys: Vec<Vec<u8>>) {
        self.server_trust.legacy_keys = keys;
    }

    /// Admit delegations of the server's hybrid keys — as `/.well-known` serves them, or as the
    /// platform cached them. Each is kept only if a root this build pins signed it; the rest are
    /// ignored, so a server cannot add a key by serving one. Returns how many were admitted.
    /// In memory, like the Ed25519 keys: the platform hands them over at every launch.
    pub fn admit_server_delegations(&mut self, delegations: Vec<Vec<u8>>) -> u32 {
        let mut admitted = 0;
        for d in delegations {
            match self.server_trust.ring.admit(&d) {
                Ok(_) => admitted += 1,
                Err(e) => tracing::warn!(error = %e, "server delegation not admitted"),
            }
        }
        admitted
    }

    /// What may be said about `certificate`: the checks a session opens on, as a label.
    pub fn certificate_verdict(
        &self,
        certificate: &crate::crypto::sealed_sender::SenderCertificate,
    ) -> crate::crypto::sealed_sender::CertificateVerdict {
        certificate.verdict(&self.server_trust, self.clock.now_secs() as i64)
    }

    /// Judge a bundle's KT proofs: the X25519 identity key's, the hybrid key's when the device has
    /// one, against the head they share. `crypto::key_transparency::verify_proof`.
    pub fn verify_kt_proofs(
        &self,
        device_id: &str,
        identity_key: &[u8],
        identity_proof: &crate::crypto::key_transparency::KtInclusionProof,
        hybrid: Option<(&[u8], &crate::crypto::key_transparency::KtInclusionProof)>,
        head: Option<&crate::crypto::key_transparency::KtSignedTreeHead>,
    ) -> (
        crate::crypto::key_transparency::KtVerdict,
        Option<crate::crypto::key_transparency::KtVerdict>,
    ) {
        use crate::crypto::key_transparency::{LEAF_HYBRID, LEAF_IDENTITY, verify_proof};
        let now = self.clock.now_secs() as i64;
        let identity = verify_proof(
            LEAF_IDENTITY,
            device_id,
            identity_key,
            identity_proof,
            head,
            &self.server_trust,
            now,
        );
        let hybrid = hybrid.map(|(key, proof)| {
            verify_proof(
                LEAF_HYBRID,
                device_id,
                key,
                proof,
                head,
                &self.server_trust,
                now,
            )
        });
        (identity, hybrid)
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

    /// Drop the current ratchet locally, leaving its retired envelope pair and other state.
    pub fn remove_session_by_contact(&mut self, contact_id: &str) -> bool {
        self.lifecycle.remove_current(contact_id)
    }

    /// Suite ID for the active session with `contact_id`. Returns 0 if no session.
    pub fn get_session_suite_id(&self, contact_id: &str) -> u16 {
        self.lifecycle
            .active_session_suite(contact_id)
            .map_or(0, crate::crypto::SuiteID::as_u16)
    }

    /// How late messages have arrived since the process started (PQR-4).
    pub fn reorder_stats(&self) -> super::ReorderStats {
        self.lifecycle.reorder_stats()
    }

    /// Seal `wire_payload` — just encrypted for `contact_id` — as a session envelope, or `None`
    /// when it must go with a certificate instead (construct-docs
    /// `decisions/sealed-envelope-keyed-by-the-session.md`):
    ///
    /// - the current state is still in its first flight (the handshake header rides on it): the
    ///   peer has no session yet, so no tag of ours can find it;
    /// - there is no current state, or its pair is not in the book (made before the envelope).
    pub fn seal_envelope(&self, contact_id: &str, wire_payload: &[u8]) -> Option<Vec<u8>> {
        self.lifecycle.seal_envelope(contact_id, wire_payload)
    }

    /// Seal a first flight to `contact_id` — `wire_payload` written on a session whose peer has not
    /// answered yet — with the sender `certificate`, under the session's first-flight key
    /// (`crypto::sealed_sender::first_flight`). `recipient_identity` is the X25519 identity key the
    /// session was opened to; it must derive to `contact_id`.
    ///
    /// `None` when `wire_payload` carries no PQXDH handshake — not a first flight (a
    /// DECRYPTION_ERROR body, a mid-ratchet message): it goes with a certificate. Fails when it is
    /// a first flight that cannot be sealed: never send that one any other way, the header names
    /// the sender.
    pub fn seal_first_flight(
        &self,
        contact_id: &str,
        recipient_identity: &[u8],
        wire_payload: &[u8],
        certificate: &[u8],
    ) -> Result<Option<Vec<u8>>, String> {
        self.lifecycle
            .seal_first_flight(contact_id, recipient_identity, wire_payload, certificate)
    }

    /// Open a first flight sealed to this device: the handshake's key from the book when an
    /// earlier first flight of it opened the session, otherwise by decapsulating with the Kyber
    /// prekey it names. Changes nothing — the platform then hands the certificate and the wire
    /// payload over as before.
    pub fn open_first_flight(
        &self,
        sealed: &[u8],
    ) -> Result<crate::crypto::sealed_sender::first_flight::OpenedFirstFlight, String> {
        self.lifecycle.open_first_flight(sealed)
    }

    /// Find who wrote `envelope` by its tag and open it. `None` when no pair this device holds
    /// matches. Changes nothing: the platform restores the named device's session, then hands
    /// the body over as `MessageReceived` (with `envelope_session`) or `DecryptionErrorReceived`
    /// (`opened`).
    pub fn open_envelope(
        &self,
        envelope: &[u8],
    ) -> Option<crate::crypto::sealed_sender::book::OpenedEnvelope> {
        self.lifecycle.open_envelope(envelope)
    }

    /// Open a sealed delivery (`SealedInner`) and return who wrote it and what it carries.
    ///
    /// The route is read here (`sealed_route`), not by the platform: a session envelope, a first
    /// flight, or a sender certificate sealed to this device. Changes nothing — the platform then
    /// opens the session (`open_receiving` / `MessageReceived`) or hands the body over as before.
    ///
    /// A certificate's `trust` is the same check a session opens on (`certificate_verdict`); a
    /// platform that keeps a KT-verified key per contact composes its own label on top of it.
    pub fn open_sealed(&self, sealed_inner: &[u8]) -> Result<SealedOpen, String> {
        use crate::crypto::sealed_sender::decode_sender_certificate;
        use crate::crypto::sealed_sender::sealed_inner::{self, SealedRoute, sealed_route};

        match sealed_route(sealed_inner) {
            Some(SealedRoute::SessionEnvelope(envelope)) => {
                let opened = self
                    .open_envelope(envelope)
                    .ok_or_else(|| "SEALED_OPEN: no session envelope pair matched".to_string())?;
                Ok(SealedOpen::SessionEnvelope {
                    writer_device: opened.device,
                    session_id: opened.session_id,
                    body: opened.body,
                    kind: opened.kind,
                    retired: opened.retired,
                })
            }
            Some(SealedRoute::FirstFlight(sealed)) => {
                let opened = self.open_first_flight(sealed)?;
                let certificate = decode_sender_certificate(&opened.certificate)?;
                let trust = certificate.verdict(&self.server_trust, self.clock.now_secs() as i64);
                Ok(SealedOpen::FirstFlight {
                    writer_account: certificate.user_id.clone(),
                    writer_device: certificate.device_id.clone(),
                    certificate,
                    trust,
                    first_flight_payload: opened.wire_payload,
                    content_type: sealed_inner::content_type(sealed_inner),
                })
            }
            Some(SealedRoute::SenderCertificate(ciphertext)) => {
                let cert_bytes = self.open_sealed_to_device(ciphertext)?;
                let certificate = decode_sender_certificate(&cert_bytes)?;
                let trust = certificate.verdict(&self.server_trust, self.clock.now_secs() as i64);
                Ok(SealedOpen::CertSealed {
                    writer_account: certificate.user_id.clone(),
                    writer_device: certificate.device_id.clone(),
                    certificate,
                    trust,
                    content_type: sealed_inner::content_type(sealed_inner),
                    encrypted_payload: sealed_inner::encrypted_payload(sealed_inner),
                })
            }
            None => Err("SEALED_OPEN: no writer named".to_string()),
        }
    }

    /// A throwaway instance for `peek_sealed`, built from what the app keeps: the key record
    /// (`export_private_keys_cfe`) and, when there is one, the orchestrator state
    /// (`export_orchestrator_state_cfe`), which carries the envelope book.
    /// Session states are handed over per device as a peek asks for them.
    pub fn for_peek(
        key_record: &[u8],
        my_user_id: String,
        orchestrator_state: Option<&[u8]>,
    ) -> Result<Self, String> {
        let keys = crate::cfe::decode_as::<crate::cfe::CfePrivateKeysV1>(
            key_record,
            crate::cfe::CfeMessageType::PrivateKeys,
        )
        .map_err(|e| e.to_string())?;
        let client = ClassicClient::<ClassicSuiteProvider>::from_private_keys_cfe(keys)
            .map_err(|e| e.to_string())?;
        let mut peek = Self::new(client, my_user_id);
        if let Some(state) = orchestrator_state {
            peek.import_orchestrator_state_cfe(state)?;
        }
        Ok(peek)
    }

    /// What a sealed delivery carries, asked without consequences: the notification extension's
    /// one question (construct-docs `decisions/notification-extension-reads-only.md`).
    ///
    /// `sealed_inner` is the delivery's `SealedInner` as the server returned it; the route is read
    /// here (`sealed_route`), not by the platform. For a session envelope this runs what
    /// `MessageReceived` runs after its ACK check: the router and the classification of
    /// `decrypted_actions`. It returns only the verdict, and no action leaves, so nothing is
    /// saved, sent or marked outside this instance. Meant for a throwaway instance built from a
    /// snapshot. It advances that instance's ratchet in memory as the app's will, so several
    /// deliveries are peeked in server order on one instance.
    ///
    /// A first flight or a certificate-sealed delivery is `Unreadable`, so the alert shows. Both
    /// open a session or name a writer through steps that write, and both are rare against the
    /// envelope a session's every later message, receipts included, travels in.
    ///
    /// `load_session` hands over the stored state of the device the envelope names, when this
    /// instance does not hold it yet. A state that does not import is left where it is, and the
    /// verdict is `Unreadable`.
    pub fn peek_sealed(
        &mut self,
        message_id: &str,
        sealed_inner: &[u8],
        load_session: &mut dyn FnMut(&str) -> Option<Vec<u8>>,
    ) -> PeekVerdict {
        use crate::crypto::sealed_sender::sealed_inner::{SealedRoute, sealed_route};

        // No ACK cache check: the exported state carries none (`processed_ids` is written
        // empty), and the app's processed ids live in its own store. What the app read is known
        // here only by its key being spent.
        match sealed_route(sealed_inner) {
            Some(SealedRoute::SessionEnvelope(envelope)) => {
                self.peek_envelope(message_id, envelope, load_session)
            }
            Some(SealedRoute::FirstFlight(_) | SealedRoute::SenderCertificate(_)) | None => {
                PeekVerdict::Unreadable
            }
        }
    }

    fn peek_envelope(
        &mut self,
        message_id: &str,
        envelope: &[u8],
        load_session: &mut dyn FnMut(&str) -> Option<Vec<u8>>,
    ) -> PeekVerdict {
        use crate::crypto::sealed_sender::envelope::EnvelopeKind;

        let Some(opened) = self.open_envelope(envelope) else {
            return PeekVerdict::Unreadable;
        };
        if opened.kind == EnvelopeKind::DecryptionError {
            return PeekVerdict::Control;
        }
        if !self.lifecycle.has_active_session(&opened.device) {
            let Some(stored) = load_session(&opened.device) else {
                return PeekVerdict::Unreadable;
            };
            if self
                .lifecycle
                .import_session_bytes(&opened.device, &stored)
                .is_err()
            {
                return PeekVerdict::Unreadable;
            }
        }
        let Ok(msg_number) = Self::routing_message_number(&opened.body) else {
            return PeekVerdict::Unreadable;
        };
        let incoming = IncomingMessage {
            sender_certificate: None,
            envelope_session: Some(opened.session_id),
            contact_id: opened.device,
            wire_payload: opened.body,
            message_id: message_id.to_string(),
            msg_number,
            // An envelope's outer type is generic; the frame inside says what it is.
            content_type: 0,
        };
        match self
            .router
            .route_after_ack_check(&mut self.lifecycle, &incoming)
        {
            RoutingDecision::Decrypted {
                mut plaintext,
                content_type,
                ..
            } => peek_verdict(&mut plaintext, content_type),
            // The key is already spent: the app read it first.
            RoutingDecision::Duplicate { .. } => PeekVerdict::AlreadyHandled,
            _ => PeekVerdict::Unreadable,
        }
    }

    /// Return a health snapshot for the session with `contact_id`, or `None` if absent.
    pub fn get_session_health(
        &self,
        contact_id: &str,
    ) -> Option<crate::crypto::messaging::double_ratchet::DrHealthSnapshot> {
        self.lifecycle.active_session_health(contact_id)
    }

    pub fn set_my_user_id(&mut self, user_id: String) {
        self.lifecycle.set_my_user_id(user_id);
    }

    /// Export a session as a CFE binary blob (MessagePack + CRC32 header).
    pub fn export_session_cfe(&self, contact_id: &str) -> Result<Vec<u8>, String> {
        self.lifecycle.export_session_bytes_for(contact_id)
    }

    /// Import a session record from a `CfeSessionStateV1` binary blob — the platforms' restore.
    ///
    /// The whole record: its previous states, and whether its top state is retired
    /// (`SessionLifecycleManager::import_session_bytes`). Until 2026-09-28 this read the top state
    /// alone and installed it as current, so every restart dropped the previous states, and a
    /// state the peer's decryption error had retired came back as current and the next message
    /// went out on it again (stand 2026-09-28). The lifecycle's own import, which the tests
    /// exercised, was right; this path, which the apps use, did not call it.
    ///
    /// Returns the current state's session id, or an empty string for a record with none.
    pub fn import_session_cfe(&mut self, contact_id: &str, data: &[u8]) -> Result<String, String> {
        self.lifecycle.import_session_bytes(contact_id, data)?;
        Ok(self
            .lifecycle
            .active_session_id(contact_id)
            .unwrap_or_default())
    }

    /// Encrypt for `contact_id`: the ratchet message, its sealed box, and the handshake header it
    /// must carry (the initiator's first flight, until the peer answers).
    pub fn encrypt_message_for(
        &mut self,
        contact_id: &str,
        plaintext: &[u8],
    ) -> Result<OutgoingEncrypted, String> {
        let (message, header) = self
            .lifecycle
            .encrypt_with_prekey_header(contact_id, plaintext)?;
        let mut sealed_box = Vec::with_capacity(message.nonce.len() + message.ciphertext.len());
        sealed_box.extend_from_slice(&message.nonce);
        sealed_box.extend_from_slice(&message.ciphertext);
        Ok(OutgoingEncrypted {
            message,
            sealed_box,
            header,
        })
    }

    /// Encrypt for `contact_id` and pack the wire payload (`wire_payload::pack`), header included.
    fn encrypt_to_wire(&mut self, contact_id: &str, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let out = self.encrypt_message_for(contact_id, plaintext)?;
        out.pack().map_err(|e| e.to_string())
    }

    /// Encrypt arbitrary binary bytes using the Double Ratchet session and pack
    /// the result into a WirePayload blob ready to send over gRPC.
    ///
    /// Used for binary content types (e.g. CALL_SIGNAL = 12) where no base64
    /// round-trip should occur.
    pub fn encrypt_bytes_for(
        &mut self,
        contact_id: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, String> {
        self.encrypt_to_wire(contact_id, plaintext)
    }

    /// Decrypt a WirePayload blob and return the raw plaintext bytes.
    ///
    /// Used for binary content types (e.g. CALL_SIGNAL = 12).
    pub fn decrypt_bytes_for(
        &mut self,
        contact_id: &str,
        wire_payload: &[u8],
    ) -> Result<Vec<u8>, String> {
        use crate::crypto::messaging::double_ratchet::EncryptedRatchetMessage;

        let decoded = crate::wire_payload::unpack(wire_payload).map_err(|e| e.to_string())?;

        if decoded.sealed_box.len() < 12 {
            return Err("sealed_box too short".to_string());
        }
        let nonce = decoded.sealed_box[..12].to_vec();
        let ciphertext = decoded.sealed_box[12..].to_vec();

        let dh_public_key: [u8; 32] = decoded
            .dh_public_key
            .try_into()
            .map_err(|_| "dh_public_key must be 32 bytes".to_string())?;

        let encrypted_message = EncryptedRatchetMessage {
            dh_public_key,
            message_number: decoded.message_number,
            ciphertext,
            nonce,
            previous_chain_length: decoded.previous_chain_length,
            suite_id: decoded.suite_id,
            pq_message_epoch: decoded.pq_message_epoch,
            pq_key_index: decoded.pq_key_index,
            pq_ratchet_field: decoded.pq_ratchet_field,
            identity_proof_ciphertext: decoded.identity_proof_ciphertext,
            ad_version: decoded.ad_version,
        };

        self.lifecycle
            .decrypt_ratchet_message(contact_id, &encrypted_message)
    }

    // ── Event handlers ────────────────────────────────────────────────────────

    /// The message number the router needs, read from the payload itself. `None` when the
    /// payload does not parse: decrypt uses the same parser, so such a message can never open,
    /// and routing it would spuriously start a receiving open or a DECRYPTION_ERROR.
    fn routing_message_number(data: &[u8]) -> Result<u32, String> {
        crate::wire_payload::unpack(data)
            .map(|d| d.message_number)
            .map_err(|e| e.to_string())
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

    fn handle_message_received(
        &mut self,
        message_id: String,
        from: String,
        data: Vec<u8>,
        content_type: u8,
        sender_certificate: Option<crate::crypto::sealed_sender::SenderCertificate>,
        envelope_session: Option<String>,
    ) -> Vec<Action> {
        // A KEM ciphertext on the wire is the initiator's handshake header (PQXDH v2); the core
        // decapsulates it itself, when this message opens a session.
        let msg_num = match Self::routing_message_number(&data) {
            Ok(n) => n,
            Err(e) => return Self::malformed(&message_id, &from, e),
        };

        // All content types — including CALL_SIGNAL (12) — go through the full
        // routing pipeline (ACK dedup, session check, receiving open, teardown).
        let incoming = IncomingMessage {
            sender_certificate,
            envelope_session,
            contact_id: from.clone(),
            wire_payload: data,
            message_id,
            msg_number: msg_num,
            content_type,
        };

        let mut actions = Vec::new();

        let decision = self.router.route_message(&mut self.lifecycle, &incoming);
        // Decrypted: ack_store.mark_processed() mutates the ACK cache — persist it so the L1
        // in-memory dedup survives a restart (without this, every message received since the
        // last orchestrator_state save would hit L2 DB on restart, creating duplicate-processing
        // risk before the DB check fires).
        let needs_state_save = Self::decision_mutates_coordination_state(&decision);
        actions.extend(self.decision_to_actions(decision, &from));
        // Persist coordination state (ACK cache, init_locks) for
        // paths that don't already trigger a session-keyed save on the Swift side.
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
            Ok(out) => match out.pack() {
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
                crate::knst::CONTENT_TYPE_CALL_SIGNAL,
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

        // Import the newly created session from CFE binary (or JSON legacy fallback).
        // If import fails, emit an error action and abort — do not drain the queue
        // or notify the platform of a session that was never actually created. The phase is
        // settled by what the import says: nothing opened is `OpenFailed`, not `OpenFinished`.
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
            self.sessions.handle(&contact_id, SessionEvent::OpenFailed);
            actions.push(Action::NotifyError {
                code: "session_import_failed".to_string(),
                message: format!("contact={}: {}", contact_id, e),
            });
            return actions;
        }

        // Releases the `Opening` phase and voids any teardown owed from before this session was
        // built — sending it would tear down the session that just replaced the broken one.
        self.sessions
            .handle(&contact_id, SessionEvent::OpenFinished);

        actions.extend(self.after_session_opened(&contact_id));
        actions
    }

    /// Everything a session that now exists settles: the save, the queue behind it, the notice.
    ///
    /// Shared by the platform's `SessionInitCompleted`, `open_receiving` and the answer to
    /// `OpenSession` (`SessionBundleFetched`). The machine's phase is settled by the caller, after
    /// the import — which can fail, and then it is `OpenFailed` — and before this.
    fn after_session_opened(&mut self, contact_id: &str) -> Vec<Action> {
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

    /// Whether acting on `decision` changes what `orchestrator_state_action` persists — the ACK
    /// cache (`mark_processed`) or the init locks — on a path with no session-keyed save of its
    /// own. One answer for `MessageReceived` and `AckDbResult`: until 2026-10-20 the second had
    /// none, and a message that went through the DB check left its ack in memory only (TODO 195).
    fn decision_mutates_coordination_state(decision: &RoutingDecision) -> bool {
        matches!(
            decision,
            RoutingDecision::Decrypted { .. }
                | RoutingDecision::NeedSessionInit { .. }
                | RoutingDecision::DecryptionErrorNeeded { .. }
        )
    }

    /// The platform's answer to `OpenSession`: reopen from the bundle, and settle everything the
    /// open settles — `after_session_opened` saves the record and drains what waited behind the
    /// open, exactly as for a receiving open. A refusal keeps the held session (the reopen puts it
    /// back) and ends `Opening`; the reason goes out as `OPEN_SESSION_REFUSED`, its message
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
                self.sessions
                    .handle(&contact_id, SessionEvent::OpenFinished);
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
                // `reopen_session_with_bundle` ends the phase on its own refusals; a bundle the
                // FFI refused never reached it. Idempotent either way.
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
        match self
            .sessions
            .handle(&contact_id, SessionEvent::SendNeedsOpen)
        {
            SessionEffect::Open => vec![Action::OpenSession { contact_id }],
            SessionEffect::WaitForOpen => vec![Action::OpenInFlight { contact_id }],
            // The machine answers a want with `Open` or `WaitForOpen`; nothing else reaches here.
            SessionEffect::Nothing => Vec::new(),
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

    /// One batch of the upgrade: reopen, through the machine.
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
            if let SessionEffect::Open = self.sessions.handle(&contact_id, SessionEvent::WantToOpen)
            {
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
                self.sessions.prune_expired();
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
            Err(e) => return Self::malformed(&message_id, &contact_id, e),
        };
        // Route the heartbeat through the normal decrypt path.
        // A content_type we treat as "heartbeat" — content type 13.
        let msg = crate::orchestration::message_router::IncomingMessage {
            sender_certificate: None,
            // A heartbeat's envelope is not carried here: an unreadable one is not answered.
            envelope_session: None,
            message_id,
            contact_id: contact_id.clone(),
            wire_payload: data,
            msg_number: msg_num,
            content_type: 13, // HEARTBEAT content type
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
    fn decision_to_actions(&mut self, decision: RoutingDecision, contact_id: &str) -> Vec<Action> {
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

    fn decide_actions(&mut self, decision: RoutingDecision, _contact_id: &str) -> Vec<Action> {
        match decision {
            RoutingDecision::Decrypted {
                plaintext,
                actions,
                contact_id: cid,
                message_id: mid,
                content_type,
            } => {
                let mut all = actions;
                all.extend(decrypted_actions(cid, mid, plaintext, content_type));
                all
            }
            RoutingDecision::NeedSessionInit {
                contact_id: cid,
                queued_count,
            } => {
                match self.sessions.handle(&cid, SessionEvent::WantToOpen) {
                    // Our own init is in flight. The message waits in `pending_queues` (see
                    // `enqueue_or_reject`) and is routed again when the init completes: it
                    // decrypts on the state we built, or opens beside it.
                    SessionEffect::WaitForOpen => {
                        vec![Action::MessageQueuedPendingInit {
                            contact_id: cid,
                            queued_count: queued_count as u32,
                        }]
                    }
                    _ => vec![Action::OpenReceiving { contact_id: cid }],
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
                actions,
            } => {
                let mut all = actions;
                all.push(Action::DuplicateDropped { message_id });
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

    /// Build a `SaveToSecureStore` action that persists the full
    /// orchestrator coordination state (init_locks, pins, envelope book) to the platform's secure store.
    ///
    /// Must be called after any event that mutates coordination state and does
    /// NOT already trigger a session-keyed save (e.g. NeedSessionInit,
    /// DecryptionErrorNeeded).  The `Decrypted` path already causes
    /// Swift to call `saveOrchestratorStateCFE()` as a side-effect of the
    /// session save, so it does not need this action.
    fn orchestrator_state_action(&self) -> Option<Action> {
        let lock_ids: std::collections::HashSet<String> =
            self.sessions.opening_device_ids().into_iter().collect();
        self.lifecycle
            .export_orchestrator_state_cfe(&lock_ids)
            .ok()
            .map(|cfe| Action::SaveToSecureStore {
                slot: SecureStoreSlot::OrchestratorState,
                data: cfe.into(),
            })
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn preview(plaintext: &[u8]) -> String {
    let s = String::from_utf8_lossy(plaintext);
    let chars: String = s.chars().take(50).collect();
    chars
}

// ── Tests ─────────────────────────────────────────────────────────────────────

/// `NotifyError` code for a decrypt the ratchet refused. The message is the ratchet's own error.
pub const DECRYPT_FAILED: &str = "decrypt_failed";

fn decrypt_failed(reason: String) -> Action {
    Action::NotifyError {
        code: DECRYPT_FAILED.to_string(),
        message: reason,
    }
}

/// What a decrypted message becomes.
///
/// A call signal is recognised by its type in the KNST frame as well as by the envelope's: a
/// sealed envelope says GENERIC, and the real type is only in byte 5 of the decrypted frame.
/// Until 0.29 only the envelope's was read, so every sealed call signal — and iOS seals them all —
/// left here as `MessageDecrypted`, and each client looked inside the frame itself (iOS
/// `handleFramedSideChannel`, Android `onDecrypted`; without that branch Android lost every call
/// from iOS). The body handed over is the frame's, not the frame. TODO 94.
///
/// Content types 13 and 14 are silent control payloads — no notification. Decrypting them does
/// advance the Double Ratchet chain (receiving_chain_length, possibly last_ratchet_at on a DH
/// step): heartbeats must exercise the real path so session health is accurate, and
/// last_ratchet_at is local-only, never sent to the server.
fn decrypted_actions(
    contact_id: String,
    message_id: String,
    mut plaintext: Vec<u8>,
    content_type: u8,
) -> Vec<Action> {
    match decrypted_kind(&plaintext, content_type) {
        DecryptedKind::FramedCallSignal => vec![Action::CallSignalDecrypted {
            contact_id,
            message_id,
            proto_bytes: take_frame_body(&mut plaintext),
        }],
        DecryptedKind::ControlFrame(content_type) => vec![Action::ControlFrameDecrypted {
            contact_id,
            message_id,
            content_type,
            body: take_frame_body(&mut plaintext),
        }],
        // An identified envelope whose body is the signal itself, unframed.
        DecryptedKind::UnframedCallSignal => vec![Action::CallSignalDecrypted {
            contact_id,
            message_id,
            proto_bytes: plaintext,
        }],
        DecryptedKind::Message { announced } => {
            let mut actions = Vec::new();
            if announced {
                actions.push(Action::NotifyNewMessage {
                    chat_id: contact_id.clone(),
                    preview: preview(&plaintext),
                });
            }
            actions.push(Action::MessageDecrypted {
                contact_id,
                message_id,
                plaintext,
            });
            actions
        }
    }
}

/// What a decrypted payload is, read by reference: the one classification the receive path
/// (`decrypted_actions`) and the notification extension's peek (`peek_envelope`) both apply, so
/// "is this announced" has a single answer. The order is the rule: a framed call signal, then a
/// silent control frame, then a call signal named by its envelope, then a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecryptedKind {
    /// A call signal in a KNST frame; the frame's body is the signal.
    FramedCallSignal,
    /// A silent control frame of this content type; the frame's body is its payload.
    ControlFrame(u8),
    /// A call signal whose envelope names it; the payload is the signal itself.
    UnframedCallSignal,
    /// A message, announced unless its envelope's content type is in the silent set
    /// (`knst::SILENT_CONTROL_TYPES`): the one table, whether the type came framed or not.
    Message { announced: bool },
}

fn decrypted_kind(plaintext: &[u8], content_type: u8) -> DecryptedKind {
    match crate::knst::control_frame(plaintext) {
        Some((framed, _)) if framed == crate::knst::CONTENT_TYPE_CALL_SIGNAL => {
            DecryptedKind::FramedCallSignal
        }
        Some((framed, _)) if crate::knst::is_silent_control(framed) => {
            DecryptedKind::ControlFrame(framed)
        }
        _ if content_type == crate::knst::CONTENT_TYPE_CALL_SIGNAL => {
            DecryptedKind::UnframedCallSignal
        }
        _ => DecryptedKind::Message {
            announced: !crate::knst::is_silent_control(content_type),
        },
    }
}

/// The frame's body, copied out, and the whole decrypted frame wiped. Only the body leaves; the
/// buffer it came from is zeroed rather than merely freed, so the rest of the frame does not stay
/// readable in released memory.
fn take_frame_body(plaintext: &mut Vec<u8>) -> Vec<u8> {
    use zeroize::Zeroize;
    let body = crate::knst::control_frame(plaintext)
        .map(|(_, body)| body.to_vec())
        .unwrap_or_default();
    plaintext.zeroize();
    body
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod pqxdh_v2_tests;
