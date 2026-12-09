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
use crate::history::{HistoryFailure, session::DeviceKeys};
use crate::orchestration::actions::{Action, IncomingEvent, SecureStoreSlot};
use crate::orchestration::clock::{Clock, system_clock};
use crate::orchestration::decryption_error::{DecryptionError, DecryptionErrorHint};
use crate::orchestration::message_router::{IncomingMessage, MessageRouter, RoutingDecision};
use crate::orchestration::session_lifecycle::RatchetKeyOwner;
use crate::orchestration::session_lifecycle::SessionLifecycleManager;
use crate::orchestration::session_machine::{
    Effect as SessionEffect, Event as SessionEvent, SessionMachine,
};
use zeroize::Zeroizing;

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

    pub fn sign_bundle_bytes(&self, data: &[u8]) -> Result<Vec<u8>, String> {
        self.sign_with_device_key(data)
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

    /// Ed25519 over `message` with this device's signing key: device auth, invites.
    pub fn sign_with_device_key(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        self.lifecycle
            .sign_with_device_key(message)
            .map_err(|e| e.to_string())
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

    pub fn set_my_user_id(&mut self, user_id: String) {
        self.lifecycle.set_my_user_id(user_id);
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

    pub fn rotate_spk(&mut self) -> Result<(u32, Vec<u8>, Vec<u8>), String> {
        self.lifecycle
            .rotate_signed_prekey_for_upload()
            .map_err(|e| e.to_string())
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
mod tests {
    use super::*;

    /// An unframed payload whose envelope names a silent control type is not announced — every
    /// type of the silent table, not only 13 and 14, which were the two the rule used to name.
    #[test]
    fn an_unframed_payload_of_any_silent_type_is_not_announced() {
        for content_type in crate::knst::SILENT_CONTROL_TYPES {
            if content_type == crate::knst::CONTENT_TYPE_CALL_SIGNAL {
                continue; // has its own kind
            }
            assert_eq!(
                decrypted_kind(b"body", content_type),
                DecryptedKind::Message { announced: false },
                "{content_type}"
            );
        }
        for content_type in [0u8, 1, 2, 11, 15, 24, 28, 31] {
            assert_eq!(
                decrypted_kind(b"body", content_type),
                DecryptedKind::Message { announced: true },
                "{content_type}"
            );
        }
    }
    use crate::crypto::client_api::ClassicClient;
    use crate::crypto::suites::classic::ClassicSuiteProvider;

    // ── What a decrypted message becomes (TODO 94) ─────────────────────────────

    /// A KNST control frame, as `knst::frame_whole` writes it.
    fn control_frame(content_type: u8, body: &[u8]) -> Vec<u8> {
        crate::knst::frame_whole(body, content_type, &[0x5a; 16]).unwrap()
    }

    const SIGNAL: &[u8] = b"\x0a\x06call-1";
    /// The content type a sealed envelope carries: absent, the generic baseline.
    const SEALED: u8 = 0;

    // ── Decrypted text is wiped, not merely freed ─────────────────────────────

    /// Only the body leaves a control frame; the frame it came from is zeroed. `zeroize` on a
    /// `Vec` writes zeros over its whole capacity and then empties it, so an emptied buffer is
    /// the observable trace of the wipe.
    ///
    /// Mutation: drop `plaintext.zeroize()` in `take_frame_body` — this reddens.
    #[test]
    fn a_frame_body_is_copied_out_and_the_frame_wiped() {
        let mut frame = control_frame(14, b"receipt");
        let body = take_frame_body(&mut frame);
        assert_eq!(body, b"receipt");
        assert!(
            frame.is_empty(),
            "the decrypted frame is wiped once its body is out"
        );
    }

    /// The extension's peek classifies, then wipes: the text has no reader there.
    ///
    /// Mutation: drop `plaintext.zeroize()` in `peek_verdict` — this reddens.
    #[test]
    fn a_peek_wipes_what_it_decrypted() {
        for (mut plaintext, content_type, expected) in [
            (b"hello".to_vec(), SEALED, PeekVerdict::Visible),
            (control_frame(14, b"receipt"), SEALED, PeekVerdict::Control),
            (control_frame(12, SIGNAL), SEALED, PeekVerdict::Control),
            (b"heartbeat".to_vec(), 13, PeekVerdict::Control),
        ] {
            assert_eq!(peek_verdict(&mut plaintext, content_type), expected);
            assert!(
                plaintext.is_empty(),
                "wiped after classification ({expected:?})"
            );
        }
    }

    /// One classification for both paths: what `decrypted_actions` announces is exactly what the
    /// peek calls visible.
    #[test]
    fn the_peek_and_the_receive_path_agree() {
        for (plaintext, content_type) in [
            (b"hello".to_vec(), SEALED),
            (b"typing".to_vec(), 30),
            (control_frame(14, b"receipt"), SEALED),
            (control_frame(12, SIGNAL), SEALED),
            (b"heartbeat".to_vec(), 13),
            (SIGNAL.to_vec(), 12),
        ] {
            let announced =
                decrypted_actions("d".into(), "m".into(), plaintext.clone(), content_type)
                    .iter()
                    .any(|a| matches!(a, Action::NotifyNewMessage { .. }));
            let mut copy = plaintext.clone();
            assert_eq!(
                peek_verdict(&mut copy, content_type) == PeekVerdict::Visible,
                announced,
                "{plaintext:?} / {content_type}"
            );
        }
    }

    /// The defect: a sealed call signal (every one iOS sends) said GENERIC on the envelope and
    /// left as `MessageDecrypted`, with a notification. Mutation: read only `content_type` again
    /// — this reddens.
    #[test]
    fn a_sealed_call_signal_is_named_by_its_frame() {
        let actions =
            decrypted_actions("dev".into(), "m".into(), control_frame(12, SIGNAL), SEALED);
        assert_eq!(
            actions,
            vec![Action::CallSignalDecrypted {
                contact_id: "dev".into(),
                message_id: "m".into(),
                proto_bytes: SIGNAL.to_vec(),
            }],
            "the frame's body alone, and nothing that would notify or reach the transcript"
        );
    }

    /// An identified envelope of type 12 whose body is the signal itself still reads as one.
    #[test]
    fn an_identified_unframed_call_signal_is_still_one() {
        let actions = decrypted_actions("dev".into(), "m".into(), SIGNAL.to_vec(), 12);
        assert_eq!(
            actions,
            vec![Action::CallSignalDecrypted {
                contact_id: "dev".into(),
                message_id: "m".into(),
                proto_bytes: SIGNAL.to_vec(),
            }]
        );
    }

    /// Anything else framed is a message as before — the frame is handed over whole.
    #[test]
    fn a_framed_message_is_still_a_message() {
        let frame = control_frame(1, b"hello");
        let actions = decrypted_actions("dev".into(), "m".into(), frame.clone(), SEALED);
        assert!(matches!(
            actions.first(),
            Some(Action::NotifyNewMessage { .. })
        ));
        assert_eq!(
            actions.last(),
            Some(&Action::MessageDecrypted {
                contact_id: "dev".into(),
                message_id: "m".into(),
                plaintext: frame
            })
        );
    }

    /// Every other silent control frame is named too — a receipt, a card, a profile — with its
    /// body and type, and nothing that notifies or reaches the transcript. Before 0.30 each left
    /// sealed as MessageDecrypted with a NotifyNewMessage. Mutation: drop the branch — this reddens.
    #[test]
    fn a_sealed_control_frame_is_named_by_its_frame() {
        for content_type in [13u8, 14, 25, 26, 27, 29] {
            let actions = decrypted_actions(
                "dev".into(),
                "m".into(),
                control_frame(content_type, b"body"),
                SEALED,
            );
            assert_eq!(
                actions,
                vec![Action::ControlFrameDecrypted {
                    contact_id: "dev".into(),
                    message_id: "m".into(),
                    content_type,
                    body: b"body".to_vec(),
                }],
                "type {content_type}"
            );
        }
    }

    /// A type the table does not call silent stays a message, framed whole: the transcript
    /// pipeline reassembles it.
    #[test]
    fn sender_sync_stays_a_message() {
        let frame = control_frame(23, b"copy");
        let actions = decrypted_actions("dev".into(), "m".into(), frame.clone(), SEALED);
        assert_eq!(
            actions.last(),
            Some(&Action::MessageDecrypted {
                contact_id: "dev".into(),
                message_id: "m".into(),
                plaintext: frame
            })
        );
    }

    /// A chunk of a split message is not a control frame, whatever its byte 5 says.
    #[test]
    fn a_chunk_naming_call_signal_is_not_taken_for_one() {
        let mut frame = control_frame(12, SIGNAL);
        frame[24..26].copy_from_slice(&2u16.to_be_bytes());
        let actions = decrypted_actions("dev".into(), "m".into(), frame, SEALED);
        assert!(
            actions
                .iter()
                .all(|a| !matches!(a, Action::CallSignalDecrypted { .. }))
        );
    }

    fn make_orchestrator(user_id: &str) -> Orchestrator {
        let client = ClassicClient::<ClassicSuiteProvider>::new().unwrap();
        Orchestrator::new(client, user_id.to_string())
    }

    #[test]
    fn test_new_orchestrator() {
        let o = make_orchestrator("alice");
        assert_eq!(o.my_user_id(), "alice");
        assert!(!o.has_active_session("bob"));
        assert_eq!(o.pending_message_count("bob"), 0);
    }

    /// A minimal valid packed wire payload (suite 1) for router tests — the
    /// orchestrator derives msg_num/kem_ct from `data` via the canonical parser.
    fn packed_wire(msg_num: u32, kem_ct: Option<&[u8]>) -> Vec<u8> {
        crate::wire_payload::pack(
            &[7u8; 32], msg_num, 0, 0, 0, 1, kem_ct, None, None,
            &[0u8; 32], // sealed box (never decrypted in these tests)
            0, 0, None,
        )
        .unwrap()
    }

    #[test]
    fn test_message_received_no_session_fetches_bundle() {
        let mut o = make_orchestrator("alice");
        let actions = o.handle_event(IncomingEvent::MessageReceived {
            sender_certificate: None,
            message_id: "msg-001".to_string(),
            from: "bob".to_string(),
            data: packed_wire(0, Some(&[5; 1568])),
            content_type: 0,
            envelope_session: None,
        });
        // A handshake with no session: open from it (no active session → NeedSessionInit).
        let fetches: Vec<_> = actions
            .iter()
            .filter(|a| matches!(a, Action::OpenReceiving { .. }))
            .collect();
        assert!(!fetches.is_empty(), "expected OpenReceiving action");
    }

    /// The message number is read from the payload, so a payload that does not parse is refused
    /// before routing: decrypt uses the same parser, and a routed message that can never open
    /// would start a receiving open or answer with a DECRYPTION_ERROR. Until 2026-09-29 the event
    /// also carried the platform's parse, and a non-zero `msg_num` there routed such a payload.
    ///
    /// Mutation: route on a default message number when the parse fails — both events here
    /// produce routing actions and this reddens.
    #[test]
    fn an_unparseable_payload_is_refused_not_routed() {
        let mut o = make_orchestrator("alice");
        let garbage = vec![0xFFu8; 7];
        for actions in [
            o.handle_event(IncomingEvent::MessageReceived {
                sender_certificate: None,
                message_id: "m-garbage".to_string(),
                from: "bob".to_string(),
                data: garbage.clone(),
                content_type: 0,
                envelope_session: None,
            }),
            o.handle_event(IncomingEvent::HeartbeatReceived {
                contact_id: "bob".to_string(),
                message_id: "hb-garbage".to_string(),
                data: garbage.clone(),
            }),
        ] {
            assert!(
                matches!(
                    actions.as_slice(),
                    [Action::MalformedDropped { .. }, Action::NotifyError { code, .. }]
                        if code == "MALFORMED_WIRE_PAYLOAD"
                ),
                "the drop verdict and its reason, nothing routed: {actions:?}"
            );
        }
    }

    /// A message in a suite this build no longer reads can never open either. The verdict drops
    /// it and names it, so the platform records it and moves past it instead of logging that the
    /// core decided nothing (2026-10-01, a suite-3 message from a device on an old build).
    ///
    /// Mutation: `malformed` returns only the `NotifyError` — this reddens.
    #[test]
    fn a_message_in_a_retired_suite_is_dropped_by_name() {
        let mut o = make_orchestrator("alice");
        let mut suite_3 = crate::wire_payload::pack(
            &[0x11; 32],
            3,
            0,
            0,
            1,
            1,
            None,
            None,
            None,
            &[0x44; 60],
            0,
            0,
            None,
        )
        .unwrap();
        let at = crate::wire_payload::HEADER_SIZE;
        suite_3[at - 2..at].copy_from_slice(&3u16.to_le_bytes());

        let actions = o.handle_event(IncomingEvent::MessageReceived {
            sender_certificate: None,
            message_id: "m-suite-3".to_string(),
            from: "bob".to_string(),
            data: suite_3,
            content_type: 0,
            envelope_session: None,
        });
        assert!(
            actions.iter().any(
                |a| matches!(a, Action::MalformedDropped { message_id } if message_id == "m-suite-3")
            ),
            "{actions:?}"
        );
        assert!(
            !actions.iter().any(|a| matches!(
                a,
                Action::OpenReceiving { .. } | Action::SendDecryptionError { .. }
            )),
            "nothing is opened and nothing is sent: {actions:?}"
        );
    }

    #[test]
    fn forget_contact_state_clears_pending_router_state_before_re_add() {
        let mut o = make_orchestrator("alice");
        let actions = o.handle_event(IncomingEvent::MessageReceived {
            sender_certificate: None,
            message_id: "old-backlog".to_string(),
            from: "bob".to_string(),
            data: packed_wire(0, Some(&[5; 1568])),
            content_type: 0,
            envelope_session: None,
        });
        assert!(
            actions
                .iter()
                .any(|a| matches!(a, Action::OpenReceiving { contact_id } if contact_id == "bob"))
        );
        assert_eq!(o.pending_message_count("bob"), 1);

        o.forget_contact_state("bob");

        assert_eq!(
            o.pending_message_count("bob"),
            0,
            "local delete must remove stale queued msgNum=0 carriers before re-add"
        );
    }

    /// A KEM ciphertext on the wire is the handshake header the core decapsulates itself when
    /// the message opens a session. Nothing hands it to the platform any more — the v1 action
    /// did, and Android fed the ciphertext back in as the shared secret.
    #[test]
    fn a_kem_ciphertext_on_the_wire_is_not_handed_to_the_platform() {
        let mut o = make_orchestrator("alice");
        let kem = [1_u8, 2, 3];
        let actions = o.handle_event(IncomingEvent::MessageReceived {
            sender_certificate: None,
            message_id: "msg-002".to_string(),
            from: "bob".to_string(),
            data: packed_wire(0, Some(&kem)),
            content_type: 0,
            envelope_session: None,
        });
        let printed = format!("{actions:?}");
        assert!(
            !printed.contains("[1, 2, 3]"),
            "no action may carry the ciphertext: {printed}"
        );
    }

    #[test]
    fn test_message_received_malformed_payload_notifies_without_heal() {
        let mut o = make_orchestrator("alice");
        let actions = o.handle_event(IncomingEvent::MessageReceived {
            sender_certificate: None,
            message_id: "msg-003".to_string(),
            from: "bob".to_string(),
            data: vec![0u8; 4], // not a wire payload
            content_type: 0,
            envelope_session: None,
        });
        assert!(
            matches!(
                actions.as_slice(),
                [Action::MalformedDropped { message_id }, Action::NotifyError { code, .. }]
                    if message_id == "msg-003" && code == "MALFORMED_WIRE_PAYLOAD"
            ),
            "expected the drop verdict and its reason, got {actions:?}"
        );
    }

    #[test]
    fn test_app_launched_schedules_timers() {
        let mut o = make_orchestrator("alice");
        let actions = o.handle_event(IncomingEvent::AppLaunched);
        let timers: Vec<_> = actions
            .iter()
            .filter(|a| matches!(a, Action::ScheduleTimer { .. }))
            .collect();
        // GC, plus the PQXDH v2 upgrade sweep.
        assert_eq!(timers.len(), 2);
    }

    #[test]
    fn test_network_reconnected_schedules_gc() {
        let mut o = make_orchestrator("alice");
        let actions = o.handle_event(IncomingEvent::NetworkReconnected);
        assert!(actions.iter().any(
            |a| matches!(a, Action::ScheduleTimer { timer_id, .. } if timer_id == "gc_sweep")
        ));
    }

    #[test]
    fn test_timer_gc_sweep_returns_actions() {
        let mut o = make_orchestrator("alice");
        // gc_sweep on empty state should return empty (no expired records).
        let actions = o.handle_event(IncomingEvent::TimerFired {
            timer_id: "gc_sweep".to_string(),
        });
        // May return prune actions even on empty store; just check no panic.
        let _ = actions;
    }

    #[test]
    fn test_ack_received_produces_mark_delivered() {
        let mut o = make_orchestrator("alice");
        let actions = o.handle_event(IncomingEvent::AckReceived {
            message_id: "msg-xyz".to_string(),
        });
        assert_eq!(actions.len(), 1);
        assert!(
            matches!(&actions[0], Action::MarkMessageDelivered { message_id } if message_id == "msg-xyz")
        );
    }

    /// The init-in-flight lock is released by the completion — for a responder outright, and for
    /// an initiator into the wait for the peer's acknowledgement, which is the confirm gate the
    /// platform used to hold separately.
    #[test]
    fn test_session_init_completed_clears_lock() {
        let mut o = make_orchestrator("alice");
        o.sessions.handle("bob", SessionEvent::WantToOpen);
        let actions = o.handle_event(IncomingEvent::SessionInitCompleted {
            contact_id: "bob".to_string(),
            session_data: vec![], // empty → only releases the Opening phase
        });
        assert_eq!(o.sessions.phase("bob"), crate::orchestration::Phase::Absent);
        // Should include NotifySessionCreated.
        assert!(
            actions
                .iter()
                .any(|a| matches!(a, Action::NotifySessionCreated { .. }))
        );
    }

    fn decryption_error_needed(cid: &str) -> RoutingDecision {
        RoutingDecision::DecryptionErrorNeeded {
            contact_id: cid.to_string(),
            message_id: "unread".to_string(),
            ratchet_key: None,
            writer_certificate: None,
            reason: "AEAD decryption failed".to_string(),
            envelope_session: None,
        }
    }

    /// An unread message with no certificate names no writer to seal an error to, so none is
    /// sent — and the message is not recorded, because the platform may still try it against the
    /// sessions of the sender's other devices, where a recorded message would read as a duplicate.
    ///
    /// Mutation: record it whether or not an error was built — this reddens.
    #[test]
    fn an_unread_message_with_no_error_to_send_is_not_recorded() {
        let mut o = make_orchestrator("alice");
        let actions = o.decision_to_actions(decryption_error_needed("bob"), "");
        assert!(
            !actions.iter().any(|a| matches!(
                a,
                Action::SendDecryptionError { .. } | Action::PersistAck { .. }
            )),
            "{actions:?}"
        );
        assert!(matches!(
            o.ack_is_processed("unread"),
            crate::orchestration::AckCheckResult::NotProcessed
                | crate::orchestration::AckCheckResult::NeedDbCheck
        ));
    }

    /// The platforms restore a session through `import_session_cfe`: it must keep the record's
    /// previous states and a retired top, or a restart undoes both.
    ///
    /// Mutation: import only the top state as current in `import_session_cfe` — this reddens.
    #[test]
    fn the_platform_restore_keeps_previous_states_and_the_retire() {
        use crate::crypto::handshake::x3dh::X3DHPublicKeyBundle;

        let mut o = make_orchestrator("alice");
        let peer = ClassicClient::<ClassicSuiteProvider>::new().unwrap();
        let bundle = peer.get_registration_bundle().unwrap();
        let identity = peer.key_manager().identity_public_key().unwrap().clone();
        let device = crate::device_id::derive_device_id(&bundle.identity_public);
        let x3dh = X3DHPublicKeyBundle {
            identity_public: bundle.identity_public.clone(),
            signed_prekey_public: bundle.signed_prekey_public.clone(),
            signature: bundle.signature.clone(),
            verifying_key: bundle.verifying_key.clone(),
            suite_id: bundle.suite_id,
            one_time_prekey_public: None,
            one_time_prekey_id: None,
            spk_uploaded_at: 0,
            spk_rotation_epoch: 0,
            kyber_spk_uploaded_at: 0,
            kyber_spk_rotation_epoch: 0,
        };
        o.lifecycle
            .client
            .init_session(&device, &x3dh, &identity, 0)
            .unwrap();
        assert!(o.lifecycle.retire_current(&device));
        let saved = o.export_session_cfe(&device).unwrap();

        // A fresh core under the same local user stands in for the restart; the orchestrator
        // state (with the envelope book) loads first, as on the platform.
        let mut restored = make_orchestrator("alice");
        restored
            .import_orchestrator_state_cfe(&o.export_orchestrator_state_cfe().unwrap())
            .unwrap();
        let id = restored.import_session_cfe(&device, &saved).unwrap();

        assert!(id.is_empty(), "a retired top is not a current state");
        assert!(!restored.lifecycle.has_active_session(&device));
        assert_eq!(restored.lifecycle.previous_state_count(&device), 1);
    }

    /// A refused decrypt says why, beside the decryption error it produced.
    #[test]
    fn a_refused_decrypt_reports_its_cause() {
        let mut o = make_orchestrator("alice");
        let actions = o.decision_to_actions(decryption_error_needed("bob"), "");
        assert!(
            actions.iter().any(|a| matches!(
                a,
                Action::NotifyError { code, message }
                    if code == DECRYPT_FAILED && message == "AEAD decryption failed"
            )),
            "the error lost the ratchet's reason: {actions:?}"
        );
    }

    // ── The init lock says what it did ────────────────────────────────────────

    #[test]
    fn test_message_arriving_during_init_is_reported_queued_not_dropped() {
        // Also formerly `vec![]`. The message is in `pending_queues` and drained by
        // SessionInitCompleted — iOS logged "holding the cursor for redelivery" over a message
        // the core was holding perfectly well.
        let mut o = make_orchestrator("alice");
        o.sessions.handle("bob", SessionEvent::WantToOpen);

        let actions = o.decision_to_actions(
            RoutingDecision::NeedSessionInit {
                contact_id: "bob".to_string(),
                queued_count: 2,
            },
            "",
        );

        assert!(matches!(
            actions.as_slice(),
            [Action::MessageQueuedPendingInit { contact_id, queued_count }]
                if contact_id == "bob" && *queued_count == 2
        ));
    }
}

/// PQXDH v2 as the orchestrator carries it out, end to end: two orchestrators, the wire format in
/// between, the responder's Kyber keys held by its own core.
#[cfg(test)]
mod pqxdh_v2_tests {
    use super::*;
    use crate::crypto::keys::KeyManager;
    use crate::crypto::kyber_prekey_auth::{PqAuthentication, PqHandshake};
    use crate::crypto::provider::CryptoProvider;
    use crate::crypto::sealed_sender::SenderCertificate;
    use crate::crypto::sealed_sender::test_support::TestServer;

    /// A device with core-owned Kyber keys: hybrid identity, a committed SPK, one-time keys.
    fn device(name: &str) -> Orchestrator {
        let mut o = Orchestrator::new(
            ClassicClient::<ClassicSuiteProvider>::new().unwrap(),
            name.to_string(),
        );
        o.lifecycle
            .client
            .key_manager_mut()
            .ensure_hybrid_signature_key()
            .unwrap();
        o.begin_kyber_spk_rotation().unwrap();
        assert!(o.commit_kyber_spk_rotation());
        o
    }

    /// What the key service serves for `peer`: its X3DH bundle and the PQ half, one-time key
    /// included when asked for.
    fn bundle_of(
        peer: &mut Orchestrator,
        with_otpk: bool,
    ) -> (
        crate::crypto::handshake::x3dh::X3DHPublicKeyBundle,
        KyberBundleKeys,
    ) {
        let x3dh = peer.get_registration_bundle_fields().unwrap();
        let km = peer.lifecycle.client.key_manager();
        let hybrid = km.hybrid_signature_public_key().unwrap();
        let bind = KeyManager::<ClassicSuiteProvider>::build_hybrid_identity_bind_message(&hybrid);
        let binding = ClassicSuiteProvider::sign(km.signing_secret_key().unwrap(), &bind).unwrap();
        let spk = peer.current_kyber_spk_upload().unwrap().unwrap();
        let otpk = with_otpk.then(|| peer.generate_kyber_one_time_prekeys(1).unwrap().remove(0));
        let kyber = KyberBundleKeys {
            pre_key_id: Some(spk.key_id),
            pre_key_public: Some(spk.public_key),
            pre_key_created_at: Some(spk.created_at),
            pre_key_signature: Some(spk.signature),
            pre_key_hybrid_signature: Some(spk.hybrid_signature),
            one_time_prekey_id: otpk.as_ref().map(|k| k.key_id),
            one_time_prekey_public: otpk.as_ref().map(|k| k.public_key.clone()),
            one_time_prekey_created_at: otpk.as_ref().map(|k| k.created_at),
            one_time_prekey_signature: otpk.as_ref().map(|k| k.signature.clone()),
            one_time_prekey_hybrid_signature: otpk.as_ref().map(|k| k.hybrid_signature.clone()),
            hybrid_identity_key: Some(hybrid),
            hybrid_identity_signature: Some(binding),
        };
        (x3dh, kyber)
    }

    /// The responder's init against the initiator's identity key, filed under `as_id`. These tests
    /// are about the handshake, not the certificate that names the key — that is
    /// `open_receiving_tests` — so they hand the key over directly and keep their readable ids.
    fn respond(
        responder: &mut Orchestrator,
        initiator: &Orchestrator,
        as_id: &str,
        wire: &[u8],
    ) -> Result<Vec<u8>, String> {
        let identity = initiator
            .get_registration_bundle_fields()
            .unwrap()
            .identity_public;
        let first = IncomingFirstMessage::from_wire_payload(wire)?;
        responder.init_receiving_with_identity(as_id, &identity, &first)
    }

    fn open(alice: &mut Orchestrator, bob: &mut Orchestrator, with_otpk: bool) {
        let (x3dh, kyber) = bundle_of(bob, with_otpk);
        alice
            .init_session_with_bundle("bob", x3dh, kyber, false)
            .unwrap();
    }

    // ── The initiator proves its KEM identity key (decisions/responder-authenticates-initiator-by-kem.md)

    /// `wire` repacked without the answer to the KEM identity key — what a carrier that rebuilds
    /// a message from components delivers.
    fn without_answer(wire: &[u8]) -> Vec<u8> {
        let d = crate::wire_payload::unpack(wire).unwrap();
        crate::wire_payload::pack(
            &d.dh_public_key,
            d.message_number,
            d.one_time_prekey_id,
            d.kyber_otpk_id,
            d.previous_chain_length,
            d.suite_id,
            d.kem_ciphertext.as_deref(),
            d.kem_identity.as_deref(),
            None,
            &d.sealed_box,
            d.pq_message_epoch,
            0,
            d.pq_ratchet_field,
        )
        .unwrap()
    }

    /// A hybrid key other than the one `device` holds — and with it another KEM identity key.
    fn another_hybrid_key() -> Vec<u8> {
        use crate::crypto::suites::hybrid::HybridSuiteProvider;
        HybridSuiteProvider::generate_signature_keys()
            .unwrap()
            .0
            .as_ref()
            .to_vec()
    }

    #[test]
    fn the_responder_knows_the_initiator_once_it_reads_the_answer() {
        let (mut alice, mut bob) = (device("alice"), device("bob"));
        open(&mut alice, &mut bob, false);
        let msg0 = alice.encrypt_bytes_for("bob", b"first").unwrap();
        let first = crate::wire_payload::unpack(&msg0).unwrap();
        assert_eq!(
            first.kem_identity,
            Some(
                alice
                    .lifecycle
                    .client
                    .key_manager()
                    .kem_identity_public()
                    .unwrap()
            ),
            "the first flight names the initiator's KEM identity key"
        );
        respond(&mut bob, &alice, "alice", &msg0).unwrap();
        assert_eq!(
            bob.get_session_health("alice").unwrap().pq_authentication,
            PqAuthentication::Received,
            "not proven by the first flight"
        );

        let reply = bob.encrypt_bytes_for("alice", b"reply").unwrap();
        let answer = crate::wire_payload::unpack(&reply).unwrap();
        assert_eq!(
            answer.identity_proof_ciphertext.map(|c| c.len()),
            Some(1568)
        );
        assert_eq!(alice.decrypt_bytes_for("bob", &reply).unwrap(), b"reply");

        let proof = alice.encrypt_bytes_for("bob", b"proof").unwrap();
        assert_eq!(bob.decrypt_bytes_for("alice", &proof).unwrap(), b"proof");
        assert_eq!(
            bob.get_session_health("alice").unwrap().pq_authentication,
            PqAuthentication::ReceivedProven
        );
        let after = bob.encrypt_bytes_for("alice", b"after").unwrap();
        assert_eq!(
            crate::wire_payload::unpack(&after)
                .unwrap()
                .identity_proof_ciphertext,
            None,
            "the answer stops once the initiator proved itself"
        );
        assert_eq!(alice.decrypt_bytes_for("bob", &after).unwrap(), b"after");
    }

    /// The point of it: a sender holding everything but the KEM identity key — the X25519 key and
    /// a session that opened — cannot read the reply.
    #[test]
    fn an_initiator_without_the_kem_identity_key_cannot_read_the_answer() {
        let (mut alice, mut bob) = (device("alice"), device("bob"));
        let original = crate::crypto::SecretBytes::new(another_hybrid_key());
        alice
            .import_hybrid_signature_private_key(original.expose().to_vec())
            .unwrap();
        open(&mut alice, &mut bob, false);
        let msg0 = alice.encrypt_bytes_for("bob", b"first").unwrap();
        respond(&mut bob, &alice, "alice", &msg0).unwrap();
        let reply = bob.encrypt_bytes_for("alice", b"reply").unwrap();

        alice
            .import_hybrid_signature_private_key(another_hybrid_key())
            .unwrap();
        assert!(alice.decrypt_bytes_for("bob", &reply).is_err());
        assert_eq!(
            bob.get_session_health("alice").unwrap().pq_authentication,
            PqAuthentication::Received
        );
        alice
            .import_hybrid_signature_private_key(original.expose().to_vec())
            .unwrap();
        assert_eq!(
            alice.decrypt_bytes_for("bob", &reply).unwrap(),
            b"reply",
            "a refusal must not consume the reply"
        );
    }

    /// The answer must reach the core with the message: without it the reply does not read, and
    /// nothing is lost — the same reply with it still does.
    #[test]
    fn a_reply_that_lost_its_answer_does_not_read() {
        let (mut alice, mut bob) = (device("alice"), device("bob"));
        open(&mut alice, &mut bob, false);
        let msg0 = alice.encrypt_bytes_for("bob", b"first").unwrap();
        respond(&mut bob, &alice, "alice", &msg0).unwrap();
        let reply = bob.encrypt_bytes_for("alice", b"reply").unwrap();

        let err = alice
            .decrypt_bytes_for("bob", &without_answer(&reply))
            .unwrap_err();
        assert!(err.contains("KEM identity answer missing"), "{err}");
        assert_eq!(alice.decrypt_bytes_for("bob", &reply).unwrap(), b"reply");
    }

    #[test]
    fn a_first_flight_that_names_no_kem_identity_key_is_refused() {
        let (mut alice, mut bob) = (device("alice"), device("bob"));
        open(&mut alice, &mut bob, false);
        let out = alice.encrypt_message_for("bob", b"old").unwrap();
        let mut header = out.header.clone().unwrap();
        header.kem_identity.clear();
        let stripped = OutgoingEncrypted {
            header: Some(header),
            ..out
        }
        .pack()
        .unwrap();
        let err = respond(&mut bob, &alice, "alice", &stripped).unwrap_err();
        assert!(err.starts_with("KEM_IDENTITY_REQUIRED"), "{err}");
        assert!(!bob.lifecycle.has_active_session("alice"));
    }

    /// Swapped in transit, the key is not pinned: it is bound into the root key, so the first
    /// message stops decrypting.
    #[test]
    fn a_kem_identity_key_swapped_in_transit_fails_the_first_message() {
        let (mut alice, mut bob) = (device("alice"), device("bob"));
        open(&mut alice, &mut bob, false);
        let out = alice.encrypt_message_for("bob", b"first").unwrap();
        let mut header = out.header.clone().unwrap();
        let mut mallory = device("mallory");
        header.kem_identity = mallory
            .lifecycle
            .client
            .key_manager_mut()
            .kem_identity_public()
            .unwrap();
        let swapped = OutgoingEncrypted {
            header: Some(header),
            ..out
        }
        .pack()
        .unwrap();
        assert!(respond(&mut bob, &alice, "alice", &swapped).is_err());
        assert!(bob.lifecycle.pinned_kem_identity("alice").is_none());
    }

    /// Once pinned, a device that names another KEM identity key does not open a state — the case
    /// where the X25519 key and the certificate are an adversary's to present, and this key is not.
    #[test]
    fn a_changed_kem_identity_key_is_refused_and_the_held_session_kept() {
        let (mut alice, mut bob) = (device("alice"), device("bob"));
        open(&mut alice, &mut bob, false);
        let msg0 = alice.encrypt_bytes_for("bob", b"first").unwrap();
        respond(&mut bob, &alice, "alice", &msg0).unwrap();
        let held = bob.lifecycle.active_session_id("alice");

        alice
            .lifecycle
            .client
            .key_manager_mut()
            .set_hybrid_signature_private(another_hybrid_key())
            .unwrap();
        alice.lifecycle.client.remove_session("bob");
        open(&mut alice, &mut bob, false);
        let renewal = alice.encrypt_bytes_for("bob", b"renewal").unwrap();
        let err = respond(&mut bob, &alice, "alice", &renewal).unwrap_err();
        assert!(err.starts_with("KEM_IDENTITY_CHANGED"), "{err}");
        assert_eq!(bob.lifecycle.active_session_id("alice"), held);
    }

    /// Both halves of the proof live in the session record: an initiator that restarts before the
    /// reply, and a responder that restarts before the proof, still complete it.
    #[test]
    fn the_proof_survives_a_restart_on_both_sides() {
        let (mut alice, mut bob) = (device("alice"), device("bob"));
        open(&mut alice, &mut bob, false);
        let msg0 = alice.encrypt_bytes_for("bob", b"first").unwrap();
        respond(&mut bob, &alice, "alice", &msg0).unwrap();

        let restart = |o: &mut Orchestrator, peer: &str| {
            let bytes = o.lifecycle.export_session_bytes_for(peer).unwrap();
            o.lifecycle.client.remove_session(peer);
            o.lifecycle.import_session_bytes(peer, &bytes).unwrap();
        };
        restart(&mut alice, "bob");
        restart(&mut bob, "alice");

        let reply = bob.encrypt_bytes_for("alice", b"reply").unwrap();
        assert!(
            crate::wire_payload::unpack(&reply)
                .unwrap()
                .identity_proof_ciphertext
                .is_some()
        );
        assert_eq!(alice.decrypt_bytes_for("bob", &reply).unwrap(), b"reply");
        restart(&mut alice, "bob");
        let proof = alice.encrypt_bytes_for("bob", b"proof").unwrap();
        assert_eq!(bob.decrypt_bytes_for("alice", &proof).unwrap(), b"proof");
        assert_eq!(
            bob.get_session_health("alice").unwrap().pq_authentication,
            PqAuthentication::ReceivedProven
        );
    }

    /// The pin is part of the orchestrator state the platform persists.
    #[test]
    fn the_kem_identity_pin_survives_a_restart() {
        let (mut alice, mut bob) = (device("alice"), device("bob"));
        open(&mut alice, &mut bob, false);
        let msg0 = alice.encrypt_bytes_for("bob", b"first").unwrap();
        respond(&mut bob, &alice, "alice", &msg0).unwrap();
        let pinned = *bob.lifecycle.pinned_kem_identity("alice").unwrap();

        let state = bob
            .lifecycle
            .export_orchestrator_state_cfe(&Default::default())
            .unwrap();
        let mut restarted = device("bob");
        restarted
            .lifecycle
            .import_orchestrator_state_cfe(&state)
            .unwrap();
        assert_eq!(
            restarted.lifecycle.pinned_kem_identity("alice"),
            Some(&pinned)
        );
    }

    /// The key derives from the hybrid key the private-key record already carries, so a restore
    /// from that record names the same key — no new storage to lose.
    #[test]
    fn the_kem_identity_key_is_restored_with_the_private_keys() {
        let alice = device("alice");
        let client = &alice.lifecycle.client;
        let restored = ClassicClient::<ClassicSuiteProvider>::from_private_keys_cfe(
            client.to_private_keys_cfe().unwrap(),
        )
        .unwrap();
        assert_eq!(
            restored.key_manager().kem_identity_public().unwrap(),
            client.key_manager().kem_identity_public().unwrap()
        );
    }

    #[test]
    fn a_session_is_post_quantum_from_the_first_message() {
        let (mut alice, mut bob) = (device("alice"), device("bob"));
        open(&mut alice, &mut bob, true);
        let otpks_before = bob.kyber_one_time_prekey_count();

        let msg0 = alice.encrypt_bytes_for("bob", b"first").unwrap();
        let wire = crate::wire_payload::unpack(&msg0).unwrap();
        assert!(wire.pqxdh_v2, "the first flight carries the v2 flag");
        assert_eq!(
            wire.suite_id,
            crate::crypto::SuiteID::PQ_RATCHET.as_u16(),
            "suite 3, bit stripped"
        );
        assert_eq!(wire.kem_ciphertext.as_ref().map(Vec::len), Some(1568));
        assert!(
            wire.kyber_otpk_id >= crate::crypto::kyber_prekeys::KYBER_OTPK_ID_START,
            "the one-time key"
        );

        // Keep the handshake header valid but fail authentication of the first message.
        let mut bad_message = msg0.clone();
        *bad_message.last_mut().unwrap() ^= 1;
        assert!(respond(&mut bob, &alice, "alice", &bad_message).is_err());
        assert!(
            bob.lifecycle.pinned_kem_identity("alice").is_none(),
            "a failed open does not pin the initiator's KEM identity"
        );
        assert_eq!(bob.kyber_one_time_prekey_count(), otpks_before);
        assert!(
            bob.take_kyber_prekeys_to_persist().is_none(),
            "a failed open has no burn to persist"
        );

        let plaintext = respond(&mut bob, &alice, "alice", &msg0).unwrap();
        assert_eq!(plaintext, b"first");
        let identity = wire.kem_identity.as_deref().unwrap();
        let fingerprint = crate::orchestration::pq_prekey_plan::kem_identity_fingerprint(identity);
        assert_eq!(
            bob.lifecycle.pinned_kem_identity("alice"),
            Some(&fingerprint),
            "the successful open pins the KEM identity from the first flight"
        );
        assert_eq!(
            bob.kyber_one_time_prekey_count(),
            otpks_before - 1,
            "the one-time key is burned"
        );
        assert!(
            bob.take_kyber_prekeys_to_persist().is_some(),
            "and the burn must be persisted"
        );
        assert!(bob.take_kyber_prekeys_to_persist().is_none(), "once");

        let a = alice.get_session_health("bob").unwrap();
        let b = bob.get_session_health("alice").unwrap();
        assert_eq!(
            (a.pq_handshake, a.pq_authentication),
            (PqHandshake::InitialV2, PqAuthentication::Authenticated)
        );
        assert_eq!(
            (b.pq_handshake, b.pq_authentication),
            (PqHandshake::InitialV2, PqAuthentication::Received)
        );
        assert!(a.is_pq_strengthened && b.is_pq_strengthened);
    }

    /// The whole first flight repeats the header, so the responder can open the session from
    /// whichever message reaches it first; the peer's first answer ends it.
    #[test]
    fn the_first_flight_repeats_the_header_until_the_peer_answers() {
        let (mut alice, mut bob) = (device("alice"), device("bob"));
        open(&mut alice, &mut bob, false);
        let lost = alice.encrypt_bytes_for("bob", b"lost").unwrap();
        let wire0 = crate::wire_payload::unpack(&lost).unwrap();
        let msg1 = alice.encrypt_bytes_for("bob", b"second").unwrap();
        let wire1 = crate::wire_payload::unpack(&msg1).unwrap();
        assert!(wire1.pqxdh_v2 && wire1.kem_ciphertext.is_some());
        assert!(wire0.pqxdh_v2 && wire0.kem_identity.is_some());
        assert_eq!(
            wire1.kyber_otpk_id, wire0.kyber_otpk_id,
            "same Kyber prekey throughout the first flight"
        );
        assert_eq!(wire1.kem_ciphertext, wire0.kem_ciphertext);
        assert_eq!(wire1.kem_identity, wire0.kem_identity);
        assert_eq!(
            wire1.message_number,
            wire0.message_number + 1,
            "one ratchet step per send"
        );
        assert!(
            wire1.kyber_otpk_id < crate::crypto::kyber_prekeys::KYBER_OTPK_ID_START,
            "no one-time key: the SPK"
        );

        let plaintext = respond(&mut bob, &alice, "alice", &msg1).unwrap();
        assert_eq!(plaintext, b"second", "opened from the second message");

        let err = bob
            .encrypt_bytes_for("bob-to-alice-unused", b"x")
            .unwrap_err();
        assert_eq!(err, "No session with contact: bob-to-alice-unused");
        let reply = bob.encrypt_bytes_for("alice", b"reply").unwrap();
        assert!(
            !crate::wire_payload::unpack(&reply).unwrap().pqxdh_v2,
            "the responder sends no header"
        );
        let decrypted = alice.lifecycle.decrypt_wire_payload("bob", &reply).unwrap();
        assert_eq!(decrypted.plaintext, b"reply");

        let after = alice.encrypt_bytes_for("bob", b"after").unwrap();
        let wire = crate::wire_payload::unpack(&after).unwrap();
        assert!(
            !wire.pqxdh_v2 && wire.kem_ciphertext.is_none(),
            "answered: no header"
        );
        assert_eq!(
            bob.lifecycle
                .decrypt_wire_payload("alice", &after)
                .unwrap()
                .plaintext,
            b"after"
        );
    }

    /// The first message's key depends on the ML-KEM secret: a different ciphertext (a different
    /// secret, by implicit rejection) cannot open it.
    #[test]
    fn the_first_message_cannot_be_opened_without_the_kem_secret() {
        let (mut alice, mut bob) = (device("alice"), device("bob"));
        open(&mut alice, &mut bob, false);
        let mut msg0 = alice.encrypt_bytes_for("bob", b"secret").unwrap();
        // The ciphertext starts right after the 52-byte header.
        msg0[crate::wire_payload::HEADER_SIZE + 10] ^= 0x01;
        assert!(respond(&mut bob, &alice, "alice", &msg0).is_err());
        assert!(
            bob.get_session_health("alice").is_none(),
            "no session left behind"
        );
    }

    #[test]
    fn a_session_is_refused_before_anything_is_created() {
        let (mut alice, mut bob) = (device("alice"), device("bob"));
        let (x3dh, mut kyber) = bundle_of(&mut bob, false);
        kyber.pre_key_hybrid_signature = None;
        let err = alice
            .init_session_with_bundle("bob", x3dh.clone(), kyber, false)
            .unwrap_err();
        assert!(
            err.to_string()
                .starts_with("PQ_REQUIRED: HybridSignatureMissing"),
            "{err}"
        );
        assert!(alice.get_session_health("bob").is_none());

        let err = alice
            .init_session_with_bundle("bob", x3dh, KyberBundleKeys::default(), false)
            .unwrap_err();
        assert!(
            err.to_string()
                .starts_with("PQ_REQUIRED: HybridIdentityMissing"),
            "{err}"
        );
        assert!(alice.get_session_health("bob").is_none());
    }

    /// The hybrid identity key is pinned on first use and survives a restart; a bundle with
    /// another one — properly bound by Ed25519, which is what a quantum adversary could forge — is
    /// refused.
    #[test]
    fn a_changed_hybrid_identity_is_refused_across_a_restart() {
        let (mut alice, mut bob) = (device("alice"), device("bob"));
        open(&mut alice, &mut bob, false);
        let state = alice.export_orchestrator_state_cfe().unwrap();

        let mut restarted = device("alice");
        restarted.import_orchestrator_state_cfe(&state).unwrap();

        let (x3dh, mut kyber) = bundle_of(&mut bob, false);
        // Bob's Ed25519 key binds a hybrid key that is not his.
        let (_, foreign) =
            crate::crypto::suites::hybrid::HybridSuiteProvider::generate_signature_keys().unwrap();
        let km = bob.lifecycle.client.key_manager();
        let bind = KeyManager::<ClassicSuiteProvider>::build_hybrid_identity_bind_message(&foreign);
        kyber.hybrid_identity_signature =
            Some(ClassicSuiteProvider::sign(km.signing_secret_key().unwrap(), &bind).unwrap());
        kyber.hybrid_identity_key = Some(foreign);
        let err = restarted
            .init_session_with_bundle("bob", x3dh, kyber, false)
            .unwrap_err();
        assert!(
            err.to_string()
                .starts_with("PQ_REQUIRED: HybridIdentityChanged"),
            "{err}"
        );
    }

    #[test]
    fn a_burned_one_time_key_cannot_open_a_second_session() {
        let (mut alice, mut bob) = (device("alice"), device("bob"));
        open(&mut alice, &mut bob, true);
        let msg0 = alice.encrypt_bytes_for("bob", b"once").unwrap();
        let key_id = crate::wire_payload::unpack(&msg0).unwrap().kyber_otpk_id;
        assert_eq!(respond(&mut bob, &alice, "alice", &msg0).unwrap(), b"once");
        bob.lifecycle.client.remove_session("alice");
        let err = respond(&mut bob, &alice, "alice", &msg0).unwrap_err();
        assert_eq!(
            err,
            format!("PQXDH_KEY_UNAVAILABLE: Kyber prekey {key_id} is not held")
        );
    }

    /// A first message without the v2 handshake — what a pre-cutover build sends — is refused.
    #[test]
    fn a_first_message_without_the_handshake_is_refused() {
        let (mut alice, mut bob) = (device("alice"), device("bob"));
        open(&mut alice, &mut bob, false);
        let out = alice.encrypt_message_for("bob", b"old").unwrap();
        let stripped = OutgoingEncrypted {
            header: None,
            ..out
        }
        .pack()
        .unwrap();
        let err = respond(&mut bob, &alice, "alice", &stripped).unwrap_err();
        assert!(err.starts_with("PQXDH_REQUIRED"), "{err}");
    }

    /// A KEM ciphertext on the wire without the PQXDH v2 flag is not a v2 handshake either: the
    /// flag is what says the ciphertext is one. The wire refuses a KEM identity key without the
    /// flag, so the message carries none. Mutation: `||` → `&&` in `responder_kem`.
    #[test]
    fn a_kem_ciphertext_without_the_v2_flag_is_refused() {
        let (mut alice, mut bob) = (device("alice"), device("bob"));
        open(&mut alice, &mut bob, false);
        let d =
            crate::wire_payload::unpack(&alice.encrypt_bytes_for("bob", b"x").unwrap()).unwrap();
        assert!(d.kem_ciphertext.is_some());
        let mut wire = crate::wire_payload::pack(
            &d.dh_public_key,
            d.message_number,
            d.one_time_prekey_id,
            d.kyber_otpk_id,
            d.previous_chain_length,
            d.suite_id,
            d.kem_ciphertext.as_deref(),
            None,
            None,
            &d.sealed_box,
            d.pq_message_epoch,
            d.pq_key_index,
            d.pq_ratchet_field,
        )
        .unwrap();
        let at = crate::wire_payload::HEADER_SIZE - 2;
        let suite =
            u16::from_le_bytes([wire[at], wire[at + 1]]) & !crate::wire_payload::PQXDH_V2_FLAG;
        wire[at..at + 2].copy_from_slice(&suite.to_le_bytes());
        let err = respond(&mut bob, &alice, "alice", &wire).unwrap_err();
        assert!(err.starts_with("PQXDH_REQUIRED"), "{err}");
    }

    /// A sealed box shorter than its nonce is refused, on the first message and on a later one,
    /// and nothing reads past it. Mutation: `<` → `==` in either length check (a box of 5 bytes
    /// then slices 12).
    #[test]
    fn a_sealed_box_shorter_than_its_nonce_is_refused() {
        let (mut alice, mut bob) = (device("alice"), device("bob"));
        open(&mut alice, &mut bob, false);
        let shortened = |wire: &[u8]| {
            let d = crate::wire_payload::unpack(wire).unwrap();
            crate::wire_payload::pack_message(
                d.ad_version,
                &d.dh_public_key,
                d.message_number,
                d.one_time_prekey_id,
                d.kyber_otpk_id,
                d.previous_chain_length,
                d.suite_id,
                d.kem_ciphertext.as_deref(),
                d.kem_identity.as_deref(),
                d.identity_proof_ciphertext.as_deref(),
                &d.sealed_box[..5],
                d.pq_message_epoch,
                d.pq_key_index,
                d.pq_ratchet_field,
            )
            .unwrap()
        };
        let first = alice.encrypt_bytes_for("bob", b"first").unwrap();
        let err = respond(&mut bob, &alice, "alice", &shortened(&first)).unwrap_err();
        assert!(err.contains("sealed_box too short"), "{err}");

        respond(&mut bob, &alice, "alice", &first).unwrap();
        let reply = bob.encrypt_bytes_for("alice", b"reply").unwrap();
        let err = alice
            .decrypt_bytes_for("bob", &shortened(&reply))
            .unwrap_err();
        assert!(err.contains("sealed_box too short"), "{err}");
        assert_eq!(alice.decrypt_bytes_for("bob", &reply).unwrap(), b"reply");
    }

    /// A session still in its first flights — the initiator before the answer, the responder
    /// before the initiator's proof — is refused without their key: the initiator could not seal
    /// the later ones and the responder could not open them. Each side meets one of the two
    /// conditions, never both.
    ///
    /// Mutation: `||` → `&&` in the ratchet's `needs_first_flight_key` — this reddens.
    #[test]
    fn a_session_in_its_first_flights_without_their_key_is_refused() {
        use crate::crypto::kyber_prekey_auth::PqAuthentication;
        let (mut alice, mut bob) = (device("alice"), device("bob"));
        open(&mut alice, &mut bob, false);
        let msg0 = alice.encrypt_bytes_for("bob", b"first").unwrap();
        respond(&mut bob, &alice, "alice", &msg0).unwrap();

        for (o, peer, initiator) in [(&mut alice, "bob", true), (&mut bob, "alice", false)] {
            let ratchet = o
                .lifecycle
                .client
                .get_session(peer)
                .unwrap()
                .messaging_session();
            assert_eq!(ratchet.prekey_header().is_some(), initiator);
            assert_eq!(
                ratchet.pq_authentication() == PqAuthentication::Received,
                !initiator
            );
            let bytes = o.lifecycle.export_session_bytes_for(peer).unwrap();
            let session_id = o.lifecycle.active_session_id(peer).unwrap();
            o.lifecycle.client.remove_session(peer);
            o.lifecycle
                .client
                .envelopes_mut()
                .clear_first_flight(&session_id);

            let err = o.lifecycle.import_session_bytes(peer, &bytes).unwrap_err();
            assert!(
                err.starts_with(crate::orchestration::session_lifecycle::SESSION_PREDATES_ENVELOPE)
                    && err.contains("first flights"),
                "{peer}: {err}"
            );
        }
    }

    /// The header lives in the session record: an initiator that restarts between opening the
    /// session and sending still sends it.
    #[test]
    fn the_header_survives_a_session_restore() {
        let (mut alice, mut bob) = (device("alice"), device("bob"));
        open(&mut alice, &mut bob, false);
        let saved = alice.lifecycle.export_session_bytes_for("bob").unwrap();
        alice.lifecycle.client.remove_session("bob");
        alice.lifecycle.import_session_bytes("bob", &saved).unwrap();
        let msg0 = alice.encrypt_bytes_for("bob", b"after restart").unwrap();
        assert!(crate::wire_payload::unpack(&msg0).unwrap().pqxdh_v2);
        let plaintext = respond(&mut bob, &alice, "alice", &msg0).unwrap();
        assert_eq!(plaintext, b"after restart");
        assert_eq!(
            alice.get_session_health("bob").unwrap().pq_handshake,
            PqHandshake::InitialV2
        );
    }

    // ── Upgrading sessions opened before the cutover (design §6) ─────────────────────────────

    /// A session as a pre-cutover build left it: classical X3DH, no ML-KEM ever applied.
    fn classical(me: &mut Orchestrator, peer: &mut Orchestrator, contact_id: &str) {
        let (x3dh, _) = bundle_of(peer, false);
        let identity =
            ClassicSuiteProvider::kem_public_key_from_bytes(x3dh.identity_public.clone());
        me.lifecycle
            .client
            .init_session_with_pq(contact_id, &x3dh, &identity, 0, false, None)
            .unwrap();
        assert_eq!(
            me.get_session_health(contact_id).unwrap().pq_handshake,
            PqHandshake::None
        );
    }

    #[test]
    fn diagnostics_report_only_the_active_session() {
        use crate::crypto::SuiteID;
        use crate::crypto::messaging::double_ratchet::DoubleRatchetSession;

        let (mut alice, mut bob, mut carol) = (device("alice"), device("bob"), device("carol"));
        assert_eq!(alice.get_session_suite_id("bob"), 0);
        assert!(alice.get_session_health("bob").is_none());

        // New sessions use the PQ ratchet even when their handshake is classical. Restore
        // a fixture tagged with the older suite to exercise reporting different suite IDs.
        classical(&mut alice, &mut carol, "carol");
        let mut legacy = alice
            .lifecycle
            .client
            .get_session("carol")
            .unwrap()
            .messaging_session()
            .to_serializable();
        legacy.suite_id = SuiteID::CLASSIC.as_u16();
        let legacy = DoubleRatchetSession::from_serializable(legacy).unwrap();
        alice.lifecycle.client.import_session("carol", legacy);

        open(&mut alice, &mut bob, false);
        let sent_before = alice.get_session_health("bob").unwrap().messages_sent;
        let wire = alice.encrypt_bytes_for("bob", b"hello").unwrap();
        assert_eq!(respond(&mut bob, &alice, "alice", &wire).unwrap(), b"hello");
        assert_eq!(
            alice.get_session_suite_id("carol"),
            SuiteID::CLASSIC.as_u16()
        );
        assert_eq!(
            alice.get_session_suite_id("bob"),
            SuiteID::PQ_RATCHET.as_u16()
        );
        let health = alice.get_session_health("bob").unwrap();
        assert_eq!(
            health.session_id,
            bob.get_session_health("alice").unwrap().session_id
        );
        assert_eq!(health.messages_sent, sent_before + 1);

        // The retired ratchet is still held for late messages but not reported as current.
        assert!(alice.lifecycle.retire_current("bob"));
        assert_eq!(alice.get_session_suite_id("bob"), 0);
        assert!(alice.get_session_health("bob").is_none());
        assert_eq!(
            alice.get_session_suite_id("carol"),
            SuiteID::CLASSIC.as_u16()
        );
    }

    /// A session whose v1 deferred contribution did land, as its record reads after the upgrade.
    fn deferred_v1(me: &mut Orchestrator, peer: &mut Orchestrator, contact_id: &str) {
        use crate::crypto::messaging::double_ratchet::{DoubleRatchetSession, SerializableSession};
        classical(me, peer, contact_id);
        let record = me
            .lifecycle
            .client
            .get_session(contact_id)
            .unwrap()
            .messaging_session()
            .to_serializable();
        let mut json = serde_json::to_value(&record).unwrap();
        json["pq_handshake"] = serde_json::json!(PqHandshake::DeferredV1.as_u8());
        let record: SerializableSession = serde_json::from_value(json).unwrap();
        let session = DoubleRatchetSession::from_serializable(record).unwrap();
        me.lifecycle.client.remove_session(contact_id);
        me.lifecycle.client.import_session(contact_id, session);
        assert_eq!(
            me.get_session_health(contact_id).unwrap().pq_handshake,
            PqHandshake::DeferredV1
        );
    }

    fn sweep(o: &mut Orchestrator) -> Vec<Action> {
        o.handle_event(IncomingEvent::TimerFired {
            timer_id: "pq_upgrade_sweep".to_string(),
        })
    }

    fn opened(actions: &[Action]) -> Vec<String> {
        actions
            .iter()
            .filter_map(|a| match a {
                Action::OpenSession { contact_id } => Some(contact_id.clone()),
                _ => None,
            })
            .collect()
    }

    fn rearmed(actions: &[Action]) -> bool {
        actions.iter().any(|a| {
            matches!(a, Action::ScheduleTimer { timer_id, delay_ms }
                if timer_id == "pq_upgrade_sweep" && *delay_ms == PQ_UPGRADE_BATCH_INTERVAL_MS)
        })
    }

    /// Mutation: let `pq_upgrade_candidates` return sessions that are not classical — this
    /// reddens (the deferred and already-upgraded ones would be reopened).
    #[test]
    fn the_upgrade_sweep_reopens_only_classical_sessions() {
        let (mut zed, mut bob) = (device("zed"), device("bob"));
        classical(&mut zed, &mut bob, "amy");
        classical(&mut zed, &mut bob, "bob");
        deferred_v1(&mut zed, &mut bob, "cat");
        let (x3dh, kyber) = bundle_of(&mut bob, false);
        zed.init_session_with_bundle("dan", x3dh, kyber, false)
            .unwrap();
        // "zed" < "zzz": until 2026-09-27 only the higher id reopened. Both do now — the two new
        // states cross like any two openings and the record keeps both.
        classical(&mut zed, &mut bob, "zzz");

        let launched = zed.handle_event(IncomingEvent::AppLaunched);
        assert!(
            launched
                .iter()
                .any(|a| matches!(a, Action::ScheduleTimer { timer_id, delay_ms }
            if timer_id == "pq_upgrade_sweep" && *delay_ms == PQ_UPGRADE_SWEEP_DELAY_MS))
        );

        let first = sweep(&mut zed);
        assert_eq!(opened(&first), ["amy", "bob", "zzz"]);
        assert!(!rearmed(&first));
        // The ask is the machine's too: a second open of the same ratchet waits.
        assert!(
            zed.sessions
                .handle("bob", SessionEvent::WantToOpen)
                .eq(&SessionEffect::WaitForOpen)
        );
        // Once per launch, even while the sessions are still classical.
        assert!(opened(&sweep(&mut zed)).is_empty());
    }

    /// The next launch asks again for a session that is still classical — the peer may have
    /// updated since — and not for one the upgrade already replaced.
    #[test]
    fn a_new_launch_asks_again_for_what_is_still_classical() {
        let (mut zed, mut bob) = (device("zed"), device("bob"));
        classical(&mut zed, &mut bob, "amy");
        classical(&mut zed, &mut bob, "bob");
        assert_eq!(opened(&sweep(&mut zed)), ["amy", "bob"]);
        let (x3dh, kyber) = bundle_of(&mut bob, false);
        zed.reopen_session_with_bundle("bob", x3dh, kyber, false)
            .unwrap();

        let mut relaunched = device("zed");
        // The envelope book loads with the orchestrator state before any session. Only the book
        // is carried here: the state's open locks would make the sweep this test is about skip
        // devices still marked as opening.
        *relaunched.lifecycle.client.envelopes_mut() = zed.lifecycle.client.envelopes().clone();
        for contact_id in ["amy", "bob"] {
            let saved = zed.lifecycle.export_session_bytes_for(contact_id).unwrap();
            relaunched
                .lifecycle
                .import_session_bytes(contact_id, &saved)
                .unwrap();
        }
        assert_eq!(opened(&sweep(&mut relaunched)), ["amy"]);
    }

    /// Two full batches: the second sweep takes exactly one batch and asks for no third.
    /// Mutation: rearm when the candidates are `>=` a batch.
    #[test]
    fn the_upgrade_sweep_goes_in_batches() {
        let (mut zed, mut bob) = (device("zed"), device("bob"));
        let contacts: Vec<String> = (0..PQ_UPGRADE_BATCH * 2)
            .map(|i| format!("c{i:02}"))
            .collect();
        for contact_id in &contacts {
            classical(&mut zed, &mut bob, contact_id);
        }
        let first = sweep(&mut zed);
        assert_eq!(opened(&first), contacts[..PQ_UPGRADE_BATCH]);
        assert!(rearmed(&first));
        let second = sweep(&mut zed);
        assert_eq!(opened(&second), contacts[PQ_UPGRADE_BATCH..]);
        assert!(!rearmed(&second));
    }

    /// The case the upgrade meets while the peer is still on an old build: its bundle has no
    /// Kyber-1024 key. The working session must survive the refusal.
    ///
    /// Mutation: drop `put_back_session` from `SessionLifecycleManager::reopen_with`.
    #[test]
    fn a_refused_reopen_keeps_the_session_held() {
        let (mut zed, mut bob) = (device("zed"), device("bob"));
        classical(&mut zed, &mut bob, "bob");
        let before = zed.lifecycle.active_session_id("bob").unwrap();

        let (x3dh, _) = bundle_of(&mut bob, false);
        let err = zed
            .reopen_session_with_bundle("bob", x3dh, KyberBundleKeys::default(), false)
            .unwrap_err();
        assert!(err.to_string().starts_with("PQ_REQUIRED"), "{err}");
        assert_eq!(zed.lifecycle.active_session_id("bob").unwrap(), before);
        assert_eq!(
            zed.get_session_health("bob").unwrap().pq_handshake,
            PqHandshake::None
        );
        zed.encrypt_bytes_for("bob", b"still here").unwrap();

        // The PQ bundle now passes planning, but X3DH must still reject the SPK signature.
        let (mut x3dh, kyber) = bundle_of(&mut bob, false);
        x3dh.signature[0] ^= 1;
        let err = zed
            .reopen_session_with_bundle("bob", x3dh, kyber, false)
            .unwrap_err();
        assert!(
            err.to_string()
                .starts_with("Invalid signed prekey signature:"),
            "{err}"
        );
        assert_eq!(zed.lifecycle.active_session_id("bob").unwrap(), before);
        assert_eq!(zed.lifecycle.previous_state_count("bob"), 0);
        assert!(zed.lifecycle.pinned_hybrid_identity("bob").is_none());
    }

    #[test]
    fn an_accepted_reopen_is_v2_and_the_peer_opens_it() {
        let (mut zed, mut bob) = (device("zed"), device("bob"));
        classical(&mut zed, &mut bob, "bob");
        let before = zed.lifecycle.active_session_id("bob").unwrap();

        let (x3dh, kyber) = bundle_of(&mut bob, true);
        zed.reopen_session_with_bundle("bob", x3dh, kyber, false)
            .unwrap();
        assert_ne!(zed.lifecycle.active_session_id("bob").unwrap(), before);
        assert_eq!(
            zed.get_session_health("bob").unwrap().pq_handshake,
            PqHandshake::InitialV2
        );
        assert!(zed.pq_upgrade_candidates().is_empty());

        let msg0 = zed.encrypt_bytes_for("bob", b"upgraded").unwrap();
        let plaintext = respond(&mut bob, &zed, "zed", &msg0).unwrap();
        assert_eq!(plaintext, b"upgraded");
        assert_eq!(
            bob.get_session_health("zed").unwrap().pq_handshake,
            PqHandshake::InitialV2
        );
    }

    // ── The answer to OpenSession is an event ─────────────────────────────────

    fn answer_open(
        o: &mut Orchestrator,
        contact_id: &str,
        bundle: Result<SessionBundle, String>,
    ) -> Vec<Action> {
        o.handle_event(IncomingEvent::SessionBundleFetched {
            contact_id: contact_id.to_string(),
            bundle: Box::new(bundle),
        })
    }

    fn still_opening(o: &mut Orchestrator, contact_id: &str) -> bool {
        matches!(
            o.sessions.phase(contact_id),
            crate::orchestration::session_machine::Phase::Opening { .. }
        )
    }

    fn saves_the_record(actions: &[Action], contact_id: &str) -> bool {
        actions.iter().any(|a| {
            matches!(a, Action::SaveToSecureStore { slot: SecureStoreSlot::Session { contact_id: c }, .. }
                if c == contact_id)
        })
    }

    /// The upgrade asks, the platform answers with the bundle, and the core settles all of it:
    /// the record is saved, the open is over, the session is v2. Until 2026-09-28 the platform
    /// called `reopen_session`, which returns an id and nothing else — Android never saved the
    /// record, neither platform drained what waited, and `Opening` held for its full 30 s.
    ///
    /// Mutations that redden it: drop `OpenFinished` from `handle_session_bundle_fetched`; answer
    /// the success with no actions.
    #[test]
    fn an_answered_open_session_saves_the_record_and_ends_the_opening() {
        let (mut zed, mut bob) = (device("zed"), device("bob"));
        classical(&mut zed, &mut bob, "bob");
        assert_eq!(opened(&sweep(&mut zed)), ["bob"]);
        assert!(still_opening(&mut zed, "bob"));

        let (x3dh, kyber) = bundle_of(&mut bob, true);
        let answer = answer_open(
            &mut zed,
            "bob",
            Ok(SessionBundle {
                x3dh,
                kyber,
                stale_age_secs: None,
            }),
        );

        assert!(saves_the_record(&answer, "bob"), "{answer:?}");
        assert!(answer.iter().any(
            |a| matches!(a, Action::NotifySessionCreated { contact_id } if contact_id == "bob")
        ));
        assert!(!still_opening(&mut zed, "bob"));
        assert_eq!(
            zed.get_session_health("bob").unwrap().pq_handshake,
            PqHandshake::InitialV2
        );
        assert_eq!(zed.lifecycle.previous_state_count("bob"), 1);
    }

    /// A peer still on an old build: its bundle has no Kyber-1024 key. The held session stays,
    /// the open is over now rather than at its time-out, and the reason carries the core's prefix
    /// so a platform can say "the peer has not updated" rather than "broken".
    #[test]
    fn a_refused_open_session_keeps_the_session_and_ends_the_opening() {
        let (mut zed, mut bob) = (device("zed"), device("bob"));
        classical(&mut zed, &mut bob, "bob");
        let before = zed.lifecycle.active_session_id("bob").unwrap();
        sweep(&mut zed);

        let (x3dh, _) = bundle_of(&mut bob, false);
        let answer = answer_open(
            &mut zed,
            "bob",
            Ok(SessionBundle {
                x3dh,
                kyber: KyberBundleKeys::default(),
                stale_age_secs: None,
            }),
        );

        assert!(
            answer
                .iter()
                .any(|a| matches!(a, Action::NotifyError { code, message }
            if code == "OPEN_SESSION_REFUSED" && message.contains("PQ_REQUIRED"))),
            "{answer:?}"
        );
        assert!(!saves_the_record(&answer, "bob"));
        assert!(!still_opening(&mut zed, "bob"));
        assert_eq!(zed.lifecycle.active_session_id("bob").unwrap(), before);
    }

    /// A bundle refused at the FFI boundary (stale, malformed) and a bundle that could not be
    /// fetched at all end the open the same way: at once, with the held session untouched.
    ///
    /// Mutation: make `SessionBundleUnavailable` a no-op — the phase outlives the answer, and
    /// this reddens.
    #[test]
    fn an_open_session_without_a_usable_bundle_ends_at_once() {
        let (mut zed, mut bob) = (device("zed"), device("bob"));
        classical(&mut zed, &mut bob, "bob");
        let before = zed.lifecycle.active_session_id("bob").unwrap();

        sweep(&mut zed);
        let refused = answer_open(&mut zed, "bob", Err("PeerSpkStale".to_string()));
        assert!(refused.iter().any(
            |a| matches!(a, Action::NotifyError { code, .. } if code == "OPEN_SESSION_REFUSED")
        ));
        assert!(!still_opening(&mut zed, "bob"));

        assert_eq!(
            zed.sessions.handle("bob", SessionEvent::WantToOpen),
            SessionEffect::Open
        );
        let unavailable = zed.handle_event(IncomingEvent::SessionBundleUnavailable {
            contact_id: "bob".to_string(),
        });
        assert!(unavailable.is_empty(), "{unavailable:?}");
        assert!(!still_opening(&mut zed, "bob"));
        assert_eq!(zed.lifecycle.active_session_id("bob").unwrap(), before);
    }

    /// The peer's own new state crosses our upgrade: its message carries a header nothing held
    /// reads, and it waits behind our `Opening`. The answer to `OpenSession` drains it — it asks
    /// for the receiving open, and the message is read. Until 2026-09-28 nothing drained this
    /// queue after a reopen: the message sat until a reconnect or a restart.
    ///
    /// Mutation: drop the drain from `after_session_opened` — this reddens.
    #[test]
    fn what_waited_behind_the_open_is_read_once_it_is_answered() {
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut alice);
        bob.set_trusted_server_keys(vec![server.verifying_key()]);
        converged(&mut bob, &bob_id, &mut alice, &alice_id, &server);

        // What the upgrade sweep does for a device: the machine's ask, then `OpenSession`.
        assert_eq!(
            alice.sessions.handle(&bob_id, SessionEvent::WantToOpen),
            SessionEffect::Open
        );

        let (x3dh, kyber) = bundle_of(&mut alice, true);
        bob.reopen_session_with_bundle(&alice_id, x3dh, kyber, false)
            .unwrap();
        let crossing = bob.encrypt_bytes_for(&alice_id, b"crossing").unwrap();
        let waited = receive(&mut alice, &bob, &bob_id, &server, "crossing", crossing);
        assert!(
            waited
                .iter()
                .any(|a| matches!(a, Action::MessageQueuedPendingInit { .. })),
            "{waited:?}"
        );
        assert!(decrypted(&waited).is_empty());

        let (x3dh, kyber) = bundle_of(&mut bob, true);
        let mut answer = answer_open(
            &mut alice,
            &bob_id,
            Ok(SessionBundle {
                x3dh,
                kyber,
                stale_age_secs: None,
            }),
        );
        assert!(
            answer.iter().any(
                |a| matches!(a, Action::OpenReceiving { contact_id } if *contact_id == bob_id)
            ),
            "{answer:?}"
        );
        answer.extend(alice.open_receiving(&bob_id).actions);
        assert_eq!(
            decrypted(&answer),
            vec![("crossing".to_string(), b"crossing".to_vec())]
        );
    }

    // ── A first send asks the machine to open ────────────────────────────────

    fn need(o: &mut Orchestrator, contact_id: &str) -> Vec<Action> {
        o.handle_event(IncomingEvent::SessionNeeded {
            contact_id: contact_id.to_string(),
        })
    }

    fn fresh(
        x3dh: crate::crypto::handshake::x3dh::X3DHPublicKeyBundle,
        kyber: KyberBundleKeys,
    ) -> SessionBundle {
        SessionBundle {
            x3dh,
            kyber,
            stale_age_secs: None,
        }
    }

    /// A bundle whose signed prekey was uploaded `age_secs` ago, as the FFI boundary hands it on:
    /// the age set, and the X3DH half old enough that the inner gate refuses it unless the open
    /// is allowed to be stale.
    fn stale(peer: &mut Orchestrator, age_secs: u64) -> SessionBundle {
        let (mut x3dh, kyber) = bundle_of(peer, true);
        x3dh.spk_uploaded_at = crate::utils::time::now() - age_secs;
        SessionBundle {
            x3dh,
            kyber,
            stale_age_secs: Some(age_secs),
        }
    }

    fn at_risk(actions: &[Action], contact_id: &str) -> bool {
        actions
            .iter()
            .any(|a| matches!(a, Action::SessionOpenedAtRisk { contact_id: c } if c == contact_id))
    }

    fn refused(actions: &[Action]) -> bool {
        actions.iter().any(
            |a| matches!(a, Action::NotifyError { code, .. } if code == "OPEN_SESSION_REFUSED"),
        )
    }

    /// Two first sends to one device (Android, 2026-11-12): the first is told to open, the second
    /// to wait for it. Once the open is answered the session is held, the next send is told so,
    /// and nothing asks for a second bundle — a second would spend another of the peer's one-time
    /// prekeys and, before this, failed in `init_session` with "Session already exists".
    ///
    /// Mutations that redden it: answer `OpenSession` to every `SessionNeeded`; drop the held
    /// check from `handle_session_needed`.
    #[test]
    fn two_first_sends_open_one_session() {
        let (mut zed, mut bob) = (device("zed"), device("bob"));

        assert_eq!(opened(&need(&mut zed, "bob")), ["bob"]);
        let second = need(&mut zed, "bob");
        assert!(
            matches!(second.as_slice(), [Action::OpenInFlight { contact_id }] if contact_id == "bob"),
            "{second:?}"
        );

        let (x3dh, kyber) = bundle_of(&mut bob, true);
        let answer = answer_open(&mut zed, "bob", Ok(fresh(x3dh, kyber)));
        assert!(saves_the_record(&answer, "bob"), "{answer:?}");
        assert!(!at_risk(&answer, "bob"));
        assert!(zed.lifecycle.has_active_session("bob"));
        assert_eq!(zed.lifecycle.previous_state_count("bob"), 0);

        let after = need(&mut zed, "bob");
        assert!(
            matches!(after.as_slice(), [Action::SessionHeld { contact_id }] if contact_id == "bob"),
            "{after:?}"
        );
    }

    /// A first open whose bundle could not be fetched ends at once, so the next send opens rather
    /// than waiting out the TTL behind an open that is over.
    #[test]
    fn a_first_open_without_a_bundle_lets_the_next_send_open() {
        let mut zed = device("zed");
        assert_eq!(opened(&need(&mut zed, "bob")), ["bob"]);
        zed.handle_event(IncomingEvent::SessionBundleUnavailable {
            contact_id: "bob".to_string(),
        });
        assert_eq!(opened(&need(&mut zed, "bob")), ["bob"]);
    }

    /// The app died while it fetched a bundle; the restored state still says `Opening`. A send
    /// after the restart opens: nothing is running that open any more, and a send told to wait
    /// would wait for nothing until the TTL.
    ///
    /// Mutation: restore openings as this run's own — this reddens.
    #[test]
    fn a_send_after_a_restart_is_not_held_by_the_dead_open() {
        let mut zed = device("zed");
        need(&mut zed, "bob");
        let state = zed.export_orchestrator_state_cfe().unwrap();

        let mut restarted = device("zed");
        restarted.import_orchestrator_state_cfe(&state).unwrap();
        assert!(still_opening(&mut restarted, "bob"));
        assert_eq!(opened(&need(&mut restarted, "bob")), ["bob"]);
    }

    /// No session held, and the peer has been away for longer than a rotation takes to reach the
    /// key server: the first open goes at risk rather than not at all, and says so. Before 0.77.0
    /// the app made this call itself, around `init_session_allowing_stale`.
    ///
    /// Mutations that redden it: open strictly whatever the age; drop `SessionOpenedAtRisk`.
    #[test]
    fn a_first_open_from_a_long_stale_bundle_opens_at_risk() {
        use crate::crypto::client_api::SPK_MAX_AGE_SECS;
        use crate::orchestration::stale_spk_plan::SPK_ROTATION_GRACE_SECS;
        let (mut zed, mut bob) = (device("zed"), device("bob"));
        need(&mut zed, "bob");

        let bundle = stale(&mut bob, SPK_MAX_AGE_SECS + SPK_ROTATION_GRACE_SECS + 3600);
        let answer = answer_open(&mut zed, "bob", Ok(bundle));

        assert!(at_risk(&answer, "bob"), "{answer:?}");
        assert!(saves_the_record(&answer, "bob"));
        assert!(zed.lifecycle.has_active_session("bob"));
        assert!(!still_opening(&mut zed, "bob"));
    }

    /// Just past the limit the peer may have rotated already: the open is refused, so the next
    /// send fetches again, and the refusal ends the open.
    ///
    /// Mutation: open at risk from the limit itself (skip `plan_stale_spk`) — this reddens.
    #[test]
    fn a_first_open_from_a_just_stale_bundle_is_refused() {
        use crate::crypto::client_api::SPK_MAX_AGE_SECS;
        let (mut zed, mut bob) = (device("zed"), device("bob"));
        need(&mut zed, "bob");

        let bundle = stale(&mut bob, SPK_MAX_AGE_SECS + 60);
        let answer = answer_open(&mut zed, "bob", Ok(bundle));

        assert!(refused(&answer), "{answer:?}");
        assert!(!at_risk(&answer, "bob"));
        assert!(!zed.lifecycle.has_active_session("bob"));
        assert!(!still_opening(&mut zed, "bob"));
    }

    /// A session held: a stale bundle never replaces it, however long the peer has been away —
    /// the held one still works, and the reopen is the upgrade's, not a send's.
    ///
    /// Mutation: drop the held check from `opens_stale_bundle` — this reddens.
    #[test]
    fn a_stale_bundle_never_replaces_a_held_session() {
        use crate::crypto::client_api::SPK_MAX_AGE_SECS;
        use crate::orchestration::stale_spk_plan::SPK_ROTATION_GRACE_SECS;
        let (mut zed, mut bob) = (device("zed"), device("bob"));
        classical(&mut zed, &mut bob, "bob");
        let before = zed.lifecycle.active_session_id("bob").unwrap();
        sweep(&mut zed);

        let bundle = stale(&mut bob, SPK_MAX_AGE_SECS + SPK_ROTATION_GRACE_SECS + 3600);
        let answer = answer_open(&mut zed, "bob", Ok(bundle));

        assert!(refused(&answer), "{answer:?}");
        assert!(!at_risk(&answer, "bob"));
        assert_eq!(zed.lifecycle.active_session_id("bob").unwrap(), before);
    }

    // ── open_receiving: the walk is the core's ─────────────────────────────────

    /// A device named the way the seam names it: by the id its identity key derives to. The AD
    /// binds a pair of device ids, so a session opened under the derived id only reads messages
    /// encrypted between derived ids.
    fn named_device() -> (Orchestrator, String) {
        let mut o = device("pending");
        let id = crate::device_id::derive_device_id(
            &o.get_registration_bundle_fields().unwrap().identity_public,
        );
        o.set_my_user_id(id.clone());
        (o, id)
    }

    /// Alice and Bob, each named by the device id its identity key derives to. Until 2026-09-27
    /// this fixed Bob as the lower id, the RESPONDER of any heal; nothing is ranked any more.
    fn named_pair() -> ((Orchestrator, String), (Orchestrator, String)) {
        (named_device(), named_device())
    }

    fn deliver(bob: &mut Orchestrator, from: &str, id: &str, wire: Vec<u8>, ct: u8) -> Vec<Action> {
        bob.handle_event(IncomingEvent::MessageReceived {
            sender_certificate: None,
            message_id: id.to_string(),
            from: from.to_string(),
            data: wire,
            content_type: ct,
            envelope_session: None,
        })
    }

    fn decrypted(actions: &[Action]) -> Vec<(String, Vec<u8>)> {
        actions
            .iter()
            .filter_map(|a| match a {
                Action::MessageDecrypted {
                    message_id,
                    plaintext,
                    ..
                } => Some((message_id.clone(), plaintext.clone())),
                _ => None,
            })
            .collect()
    }

    /// The server that signs sender certificates in these tests, trusted by `bob`.
    fn trusting_server(bob: &mut Orchestrator) -> TestServer {
        let server = TestServer::new();
        bob.set_trusted_server_keys(vec![server.verifying_key()]);
        server
    }

    fn now_secs() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    /// `sender`'s certificate as `server` would issue it now.
    fn certificate(server: &TestServer, sender: &Orchestrator) -> SenderCertificate {
        let identity = sender
            .get_registration_bundle_fields()
            .unwrap()
            .identity_public;
        server.certify(&identity, now_secs())
    }

    /// A message as a sealed delivery reaches the core: filed under `from`, with its certificate.
    fn deliver_sealed(
        bob: &mut Orchestrator,
        from: &str,
        certificate: SenderCertificate,
        id: &str,
        wire: Vec<u8>,
    ) -> Vec<Action> {
        bob.handle_event(IncomingEvent::MessageReceived {
            sender_certificate: Some(Box::new(certificate)),
            message_id: id.to_string(),
            from: from.to_string(),
            data: wire,
            content_type: 0,
            envelope_session: None,
        })
    }

    /// First contact: the message waits in the core's queue, and the core opens the session from
    /// the key its certificate names — no bundle — answers the opener like a live decrypt, and
    /// drains what queued behind it.
    ///
    /// Mutation: skip `after_session_opened` in `receiving_opened` — the second message is not
    /// drained and this reddens.
    #[test]
    fn a_first_contact_opens_from_the_certificate_alone() {
        let (mut alice, alice_id) = named_device();
        let (mut bob, bob_id) = named_device();
        let server = trusting_server(&mut bob);
        let (x3dh, kyber) = bundle_of(&mut bob, true);
        alice
            .init_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        let msg0 = alice.encrypt_bytes_for(&bob_id, b"first").unwrap();
        let msg1 = alice.encrypt_bytes_for(&bob_id, b"second").unwrap();

        let cert = certificate(&server, &alice);
        let queued = deliver_sealed(&mut bob, &alice_id, cert.clone(), "m0", msg0);
        assert!(
            queued.iter().any(
                |a| matches!(a, Action::OpenReceiving { contact_id } if *contact_id == alice_id)
            ),
            "{queued:?}"
        );
        deliver_sealed(&mut bob, &alice_id, cert, "m1", msg1);

        let opened = bob.open_receiving(&alice_id);

        assert_eq!(opened.opened_device.as_deref(), Some(alice_id.as_str()));
        assert_eq!(opened.opener_message_id.as_deref(), Some("m0"));
        assert_eq!(
            decrypted(&opened.actions),
            vec![
                ("m0".to_string(), b"first".to_vec()),
                ("m1".to_string(), b"second".to_vec())
            ]
        );
        assert!(opened.actions.iter().any(|a| matches!(
            a,
            Action::SaveToSecureStore {
                slot: SecureStoreSlot::Session { .. },
                ..
            }
        )));
        assert!(bob.router.pending_messages(&alice_id).is_empty());
        assert_eq!(
            bob.get_session_health(&alice_id).unwrap().pq_handshake,
            PqHandshake::InitialV2
        );
    }

    /// An unsealed message names no key the server vouched for: it cannot open, and the queue goes.
    #[test]
    fn a_message_without_a_certificate_does_not_open() {
        let (mut alice, alice_id) = named_device();
        let (mut bob, bob_id) = named_device();
        trusting_server(&mut bob);
        let (x3dh, kyber) = bundle_of(&mut bob, false);
        alice
            .init_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        deliver(
            &mut bob,
            &alice_id,
            "m0",
            alice.encrypt_bytes_for(&bob_id, b"hi").unwrap(),
            0,
        );

        let opened = bob.open_receiving(&alice_id);
        assert!(opened.opened_device.is_none());
        assert_eq!(opened.tried_message_ids, vec!["m0".to_string()]);
        assert!(
            opened
                .last_error
                .as_deref()
                .is_some_and(|e| e.starts_with("SENDER_CERTIFICATE_MISSING")),
            "{:?}",
            opened.last_error
        );
        assert!(!bob.lifecycle.client.has_session(&alice_id));
        assert!(bob.router.pending_messages(&alice_id).is_empty());
    }

    /// Anyone who knows Bob's public identity key can seal an envelope to him. A certificate the
    /// server did not sign would let them open a session as any account; it opens nothing.
    ///
    /// Mutation: open from `sender_certificate.identity_key` without `identity_for_opening` —
    /// this reddens.
    #[test]
    fn a_certificate_the_server_did_not_sign_does_not_open() {
        let (mut alice, alice_id) = named_device();
        let (mut bob, bob_id) = named_device();
        trusting_server(&mut bob);
        let forger = TestServer::new();
        let (x3dh, kyber) = bundle_of(&mut bob, false);
        alice
            .init_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        let forged = certificate(&forger, &alice);
        deliver_sealed(
            &mut bob,
            &alice_id,
            forged,
            "m0",
            alice.encrypt_bytes_for(&bob_id, b"hi").unwrap(),
        );

        let opened = bob.open_receiving(&alice_id);
        assert!(opened.opened_device.is_none());
        assert_eq!(
            opened.last_error.as_deref(),
            Some("SENDER_CERTIFICATE_REFUSED: BadSignature")
        );
        assert!(!bob.lifecycle.client.has_session(&alice_id));
    }

    /// The certificate is sound, but the platform filed the message under another device. The
    /// session would be filed under a device the key does not name; nothing opens.
    #[test]
    fn a_message_filed_under_another_device_does_not_open() {
        let (mut alice, _) = named_device();
        let (_, sibling_id) = named_device();
        let (mut bob, bob_id) = named_device();
        let server = trusting_server(&mut bob);
        let (x3dh, kyber) = bundle_of(&mut bob, false);
        alice
            .init_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        let cert = certificate(&server, &alice);
        deliver_sealed(
            &mut bob,
            &sibling_id,
            cert,
            "m0",
            alice.encrypt_bytes_for(&bob_id, b"hi").unwrap(),
        );

        let opened = bob.open_receiving(&sibling_id);
        assert!(opened.opened_device.is_none());
        assert!(
            opened
                .last_error
                .as_deref()
                .is_some_and(|e| e.starts_with("SENDER_DEVICE_MISMATCH")),
            "{:?}",
            opened.last_error
        );
        assert!(!bob.lifecycle.client.has_session(&sibling_id));
    }

    /// Before the platform has handed over a server key nothing can be checked, and that is not a
    /// failure: the queue stays, and the same open succeeds once the key is there.
    ///
    /// Mutation: fall through to the drop when `awaiting_server_key` — this reddens.
    #[test]
    fn a_certificate_waits_for_the_server_key() {
        let (mut alice, alice_id) = named_device();
        let (mut bob, bob_id) = named_device();
        let server = TestServer::new();
        let (x3dh, kyber) = bundle_of(&mut bob, false);
        alice
            .init_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        let cert = certificate(&server, &alice);
        deliver_sealed(
            &mut bob,
            &alice_id,
            cert,
            "m0",
            alice.encrypt_bytes_for(&bob_id, b"hi").unwrap(),
        );

        let early = bob.open_receiving(&alice_id);
        assert!(early.awaiting_server_key);
        assert!(early.tried_message_ids.is_empty() && early.dropped_message_ids.is_empty());
        assert_eq!(bob.router.pending_messages(&alice_id).len(), 1);

        bob.set_trusted_server_keys(vec![server.verifying_key()]);
        let opened = bob.open_receiving(&alice_id);
        assert_eq!(opened.opened_device.as_deref(), Some(alice_id.as_str()));
        assert_eq!(
            decrypted(&opened.actions),
            vec![("m0".to_string(), b"hi".to_vec())]
        );
    }

    /// The heal: the session held is replaced by the one the carrier opens, and the old one is
    /// archived rather than lost.
    #[test]
    fn a_new_handshake_over_a_held_session_opens_beside_it() {
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut bob);
        let (x3dh, kyber) = bundle_of(&mut bob, false);
        alice
            .init_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        let msg0 = alice.encrypt_bytes_for(&bob_id, b"first").unwrap();
        respond(&mut bob, &alice, &alice_id, &msg0).unwrap();
        let before = bob.get_session_health(&alice_id).unwrap().session_id;

        // Alice lost her session and re-initialises with the same identity.
        alice.remove_session_by_contact(&bob_id);
        let (x3dh, kyber) = bundle_of(&mut bob, false);
        alice
            .init_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        let reinit = alice.encrypt_bytes_for(&bob_id, b"again").unwrap();
        let routed = deliver_sealed(
            &mut bob,
            &alice_id,
            certificate(&server, &alice),
            "m-reinit",
            reinit,
        );
        assert!(
            routed.iter().any(
                |a| matches!(a, Action::OpenReceiving { contact_id } if *contact_id == alice_id)
            ),
            "no state decrypts it and it carries the header: it opens, it does not tear down"
        );

        let opened = bob.open_receiving(&alice_id);
        assert_eq!(opened.opened_device.as_deref(), Some(alice_id.as_str()));
        assert_eq!(
            decrypted(&opened.actions),
            vec![("m-reinit".to_string(), b"again".to_vec())]
        );
        assert_ne!(
            bob.get_session_health(&alice_id).unwrap().session_id,
            before
        );
        assert_eq!(bob.lifecycle.previous_state_count(&alice_id), 1);
    }

    // ── Sessions renew by sending (decisions/sessions-renew-by-sending.md) ────

    /// Deliver `wire` sealed and, when the core asks for it, run the receiving open — what the
    /// platform does with `OpenReceiving`. Everything decrypted on the way, in order.
    fn receive(
        to: &mut Orchestrator,
        from: &Orchestrator,
        from_id: &str,
        server: &TestServer,
        id: &str,
        wire: Vec<u8>,
    ) -> Vec<Action> {
        let mut actions = deliver_sealed(to, from_id, certificate(server, from), id, wire);
        if actions
            .iter()
            .any(|a| matches!(a, Action::OpenReceiving { .. }))
        {
            actions.extend(to.open_receiving(from_id).actions);
        }
        actions
    }

    /// Whether the answer tells the peer a message could not be read — what a converging exchange
    /// never needs.
    fn reports_unreadable(actions: &[Action]) -> bool {
        actions
            .iter()
            .any(|a| matches!(a, Action::SendDecryptionError { .. }))
    }

    /// Both sides open at once, each by sending — the crossing the tie-break and the SRI confirm
    /// window existed for. Each opens the other's state beside its own, and the first message
    /// either side reads on the other's settles both records on one state. No teardown, no
    /// message lost.
    ///
    /// Mutation: drop the previous-state loop from `decrypt_ratchet_message` — Bob cannot read
    /// Alice's answer on his own state, and this reddens.
    #[test]
    fn two_sides_opening_at_once_converge_on_one_state() {
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = TestServer::new();
        alice.set_trusted_server_keys(vec![server.verifying_key()]);
        bob.set_trusted_server_keys(vec![server.verifying_key()]);

        let (x3dh, kyber) = bundle_of(&mut bob, true);
        alice
            .init_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        let (x3dh, kyber) = bundle_of(&mut alice, true);
        bob.init_session_with_bundle(&alice_id, x3dh, kyber, false)
            .unwrap();
        let a0 = alice.encrypt_bytes_for(&bob_id, b"a0").unwrap();
        let b0 = bob.encrypt_bytes_for(&alice_id, b"b0").unwrap();

        let at_bob = receive(&mut bob, &alice, &alice_id, &server, "a0", a0);
        let at_alice = receive(&mut alice, &bob, &bob_id, &server, "b0", b0);
        assert_eq!(decrypted(&at_bob), vec![("a0".to_string(), b"a0".to_vec())]);
        assert_eq!(
            decrypted(&at_alice),
            vec![("b0".to_string(), b"b0".to_vec())]
        );
        assert_eq!(bob.lifecycle.previous_state_count(&alice_id), 1);
        assert_eq!(alice.lifecycle.previous_state_count(&bob_id), 1);

        // Alice answers on the state Bob opened; Bob holds it as a previous one.
        let a1 = alice.encrypt_bytes_for(&bob_id, b"a1").unwrap();
        let at_bob = receive(&mut bob, &alice, &alice_id, &server, "a1", a1);
        assert_eq!(decrypted(&at_bob), vec![("a1".to_string(), b"a1".to_vec())]);
        let b1 = bob.encrypt_bytes_for(&alice_id, b"b1").unwrap();
        let at_alice = receive(&mut alice, &bob, &bob_id, &server, "b1", b1);
        assert_eq!(
            decrypted(&at_alice),
            vec![("b1".to_string(), b"b1".to_vec())]
        );

        assert_eq!(
            alice.get_session_health(&bob_id).unwrap().session_id,
            bob.get_session_health(&alice_id).unwrap().session_id,
            "both records settled on one state"
        );
        for actions in [&at_bob, &at_alice] {
            assert!(!reports_unreadable(actions), "{actions:?}");
        }
    }

    /// The first message is lost; the second carries the same header and opens the session.
    /// Until 2026-09-27 only message 0 could open, and a lost one cost the pair a reset.
    ///
    /// Mutation: restore `message_number != 0 → MidRatchet` in `receiving_init_kind` — this
    /// reddens.
    #[test]
    fn a_lost_first_message_costs_nothing() {
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut bob);
        let (x3dh, kyber) = bundle_of(&mut bob, true);
        alice
            .init_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        let _lost = alice.encrypt_bytes_for(&bob_id, b"m0").unwrap();
        let m1 = alice.encrypt_bytes_for(&bob_id, b"m1").unwrap();
        let m2 = alice.encrypt_bytes_for(&bob_id, b"m2").unwrap();

        let first = receive(&mut bob, &alice, &alice_id, &server, "m1", m1);
        assert_eq!(decrypted(&first), vec![("m1".to_string(), b"m1".to_vec())]);
        let next = receive(&mut bob, &alice, &alice_id, &server, "m2", m2);
        assert_eq!(decrypted(&next), vec![("m2".to_string(), b"m2".to_vec())]);
        assert!(!reports_unreadable(&first) && !reports_unreadable(&next));
    }

    // ── A decryption error instead of END_SESSION (variant B) ─────────────────

    /// Alice and Bob hold one state, both directions used (Alice's header is gone).
    fn converged(
        alice: &mut Orchestrator,
        alice_id: &str,
        bob: &mut Orchestrator,
        bob_id: &str,
        server: &TestServer,
    ) {
        let (x3dh, kyber) = bundle_of(bob, true);
        alice
            .init_session_with_bundle(bob_id, x3dh, kyber, false)
            .unwrap();
        let m0 = alice.encrypt_bytes_for(bob_id, b"hello").unwrap();
        receive(bob, alice, alice_id, server, "m0", m0);
        let reply = bob.encrypt_bytes_for(alice_id, b"hi").unwrap();
        alice.decrypt_bytes_for(bob_id, &reply).unwrap();
    }

    fn error_payload(actions: &[Action], about: &str) -> Vec<u8> {
        actions
            .iter()
            .find_map(|a| match a {
                Action::SendDecryptionError {
                    message_id,
                    payload,
                    ..
                } if message_id == about => Some(payload.clone()),
                _ => None,
            })
            .unwrap_or_else(|| panic!("no decryption error about {about}: {actions:?}"))
    }

    // ── Session envelope (decisions/sealed-envelope-keyed-by-the-session.md) ──────────────

    fn deliver_envelope(
        reader: &mut Orchestrator,
        message_id: &str,
        envelope: &[u8],
    ) -> (
        crate::crypto::sealed_sender::book::OpenedEnvelope,
        Vec<Action>,
    ) {
        let opened = reader
            .open_envelope(envelope)
            .expect("the reader finds the writer by the envelope's tag");
        let actions = reader.handle_event(IncomingEvent::MessageReceived {
            message_id: message_id.to_string(),
            from: opened.device.clone(),
            data: opened.body.clone(),
            content_type: 0,
            sender_certificate: None,
            envelope_session: Some(opened.session_id.clone()),
        });
        (opened, actions)
    }

    // ── First flight sealed whole (decisions/first-flight-sealed-whole.md) ───────────────

    /// FF-1: until the peer answers, the initiator's messages are sealed whole under the
    /// handshake's hybrid key — its KEM identity key is not readable outside. The second one opens
    /// after the first has burned the one-time Kyber prekey it names, and the key is dropped on
    /// both sides once the first flights are over.
    ///
    /// Mutation: skip filing the key in `finish_responder_open` — this reddens.
    #[test]
    fn first_flights_are_sealed_whole_and_the_later_ones_open_after_the_prekey_burns() {
        use crate::crypto::sealed_sender::first_flight::{ciphertext_hash, handshake_of_wire};
        use crate::orchestration::clock::MockClock;

        let (mut alice, alice_id) = named_device();
        let bob_clock = Arc::new(MockClock::new(u64::try_from(now_secs()).unwrap() * 1_000));
        let (mut bob, bob_id) = clocked_device(bob_clock.clone());
        let server = trusting_server(&mut bob);
        let (x3dh, kyber) = bundle_of(&mut bob, true);
        let bob_identity = x3dh.identity_public.clone();
        alice
            .init_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        let m0 = alice.encrypt_bytes_for(&bob_id, b"hello").unwrap();
        let m1 = alice.encrypt_bytes_for(&bob_id, b"again").unwrap();
        let s0 = alice
            .seal_first_flight(&bob_id, &bob_identity, &m0, b"certificate")
            .unwrap()
            .unwrap();
        let s1 = alice
            .seal_first_flight(&bob_id, &bob_identity, &m1, b"certificate")
            .unwrap()
            .unwrap();
        let kem_identity = alice
            .lifecycle
            .client
            .key_manager()
            .kem_identity_public()
            .unwrap();
        assert!(
            !s0.windows(32).any(|w| w == &kem_identity[..32]),
            "the initiator's KEM identity key is readable outside the box"
        );
        assert!(
            alice
                .seal_first_flight(&alice_id, &bob_identity, &m0, b"c")
                .is_err(),
            "a key that does not derive to the device is refused"
        );

        let held_otpks = bob.kyber_one_time_prekey_count();
        let o0 = bob.open_first_flight(&s0).unwrap();
        assert_eq!(o0.certificate, b"certificate");
        assert_eq!(o0.wire_payload, m0);
        assert_eq!(
            bob.kyber_one_time_prekey_count(),
            held_otpks,
            "opening the box does not burn the prekey"
        );
        bob_clock.advance_ms(2_000);
        let actions = receive(&mut bob, &alice, &alice_id, &server, "m0", o0.wire_payload);
        assert!(!reports_unreadable(&actions), "{actions:?}");
        let responder_session = bob.lifecycle.active_session_id(&alice_id).unwrap();
        let filed = bob
            .lifecycle
            .client
            .envelopes()
            .first_flight_of_session(&responder_session)
            .unwrap();
        assert_eq!(
            filed.handshake_at,
            bob_clock.now_secs(),
            "the responder files the key at session acceptance, not at box open"
        );
        assert_eq!(
            filed.ciphertext_hash,
            handshake_of_wire(&m0).unwrap().ciphertext_hash()
        );
        assert_eq!(
            bob.kyber_one_time_prekey_count() + 1,
            held_otpks,
            "accepting the first message burns the named prekey"
        );

        let o1 = bob
            .open_first_flight(&s1)
            .expect("a later first flight opens after its one-time prekey was burned");
        assert_eq!(o1.wire_payload, m1);
        let actions = receive(&mut bob, &alice, &alice_id, &server, "m1", o1.wire_payload);
        assert!(!reports_unreadable(&actions), "{actions:?}");

        // Bob still needs the first-flight key to receive, but his answer is a ratchet envelope.
        let reply = bob.encrypt_bytes_for(&alice_id, b"hi").unwrap();
        let envelope = bob
            .seal_envelope(&alice_id, &reply)
            .expect("retaining the receive key must not block the responder's envelope");
        let opened = alice.open_envelope(&envelope).unwrap();
        assert_eq!(opened.body, reply);
        assert_eq!(
            alice.decrypt_bytes_for(&bob_id, &opened.body).unwrap(),
            b"hi"
        );
        let m2 = alice.encrypt_bytes_for(&bob_id, b"proved").unwrap();
        assert!(handshake_of_wire(&m2).is_none());
        assert_eq!(
            alice.seal_first_flight(&bob_id, &bob_identity, &m2, b"c"),
            Ok(None),
            "a message that is not a first flight goes another way"
        );
        assert!(alice.seal_envelope(&bob_id, &m2).is_some());
        let hash = ciphertext_hash(handshake_of_wire(&m0).unwrap().kem_ciphertext);
        assert!(
            alice
                .lifecycle
                .client
                .envelopes()
                .first_flight_by_handshake(&hash)
                .is_none()
        );
        assert!(
            bob.lifecycle
                .client
                .envelopes()
                .first_flight_by_handshake(&hash)
                .is_some()
        );

        // Alice's message on the answered chain proves her: Bob's are over too.
        bob.decrypt_bytes_for(&alice_id, &m2).unwrap();
        assert!(
            bob.lifecycle
                .client
                .envelopes()
                .first_flight_by_handshake(&hash)
                .is_none()
        );
    }

    #[test]
    fn sealing_a_first_flight_requires_the_current_handshake() {
        let ((mut alice, _), (mut bob, bob_id)) = named_pair();
        let (x3dh, kyber) = bundle_of(&mut bob, false);
        let identity = x3dh.identity_public.clone();
        alice
            .init_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        let old = alice.encrypt_bytes_for(&bob_id, b"old state").unwrap();
        assert!(
            alice
                .seal_first_flight(&bob_id, &identity, &old, b"certificate")
                .unwrap()
                .is_some()
        );

        let (x3dh, kyber) = bundle_of(&mut bob, false);
        alice
            .reopen_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        let current = alice.encrypt_bytes_for(&bob_id, b"current state").unwrap();
        let result = alice.seal_first_flight(&bob_id, &identity, &old, b"certificate");
        assert_eq!(
            result.err().as_deref(),
            Some("FIRST_FLIGHT_OTHER_HANDSHAKE: the payload was written on another state")
        );
        let sealed = alice
            .seal_first_flight(&bob_id, &identity, &current, b"certificate")
            .unwrap()
            .unwrap();
        assert_eq!(
            bob.open_first_flight(&sealed).unwrap().wire_payload,
            current
        );
    }

    /// A device on a clock the test moves, named by its key.
    fn clocked_device(
        clock: Arc<crate::orchestration::clock::MockClock>,
    ) -> (Orchestrator, String) {
        let mut o = Orchestrator::new_with_clock(
            ClassicClient::<ClassicSuiteProvider>::new().unwrap(),
            "pending".to_string(),
            clock,
        );
        o.lifecycle
            .client
            .key_manager_mut()
            .ensure_hybrid_signature_key()
            .unwrap();
        o.begin_kyber_spk_rotation().unwrap();
        assert!(o.commit_kyber_spk_rotation());
        let id = crate::device_id::derive_device_id(
            &o.get_registration_bundle_fields().unwrap().identity_public,
        );
        o.set_my_user_id(id.clone());
        (o, id)
    }

    /// An unanswered handshake past `MAX_UNANSWERED_HANDSHAKE_AGE_SECS` is not written on: its
    /// first flights could outlive the prekey they are sealed to. The platform's pre-send question
    /// retires it, and a new state is opened as for any missing session.
    ///
    /// Mutation: drop the `retire_stale_handshake` call in `has_session_for_sending` — this
    /// reddens.
    #[test]
    fn an_unanswered_handshake_past_its_age_is_not_written_on() {
        use crate::crypto::keys::MAX_UNANSWERED_HANDSHAKE_AGE_SECS;
        let clock = Arc::new(crate::orchestration::clock::MockClock::new(1_000_000));
        let (mut alice, _) = clocked_device(clock.clone());
        let (mut bob, bob_id) = named_device();
        let (x3dh, kyber) = bundle_of(&mut bob, true);
        alice
            .init_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();

        clock.advance_ms((MAX_UNANSWERED_HANDSHAKE_AGE_SECS - 1) * 1000);
        assert!(
            alice.has_session_for_sending(&bob_id),
            "one second short of the limit"
        );

        clock.advance_ms(1000);
        assert!(
            !alice.has_session_for_sending(&bob_id),
            "written on past its age"
        );
        assert!(
            alice.lifecycle.previous_state_count(&bob_id) >= 1,
            "kept to read a late answer"
        );

        // The sweep does the same without being asked.
        let (x3dh, kyber) = bundle_of(&mut bob, true);
        alice
            .init_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        clock.advance_ms(MAX_UNANSWERED_HANDSHAKE_AGE_SECS * 1000);
        let actions = alice.handle_event(IncomingEvent::TimerFired {
            timer_id: "gc_sweep".to_string(),
        });
        assert!(!alice.has_active_session(&bob_id));
        let retired = alice.lifecycle.export_session_bytes_for(&bob_id).unwrap();
        assert!(
            actions.iter().any(|a| matches!(
                a,
                Action::SaveToSecureStore { slot: SecureStoreSlot::Session { contact_id }, data }
                    if contact_id == &bob_id && data.as_ref() == retired.as_slice()
            )),
            "the sweep must save the record after retirement"
        );
    }

    /// An answered session has no handshake to age: it is never retired for it.
    #[test]
    fn an_answered_session_is_never_retired_for_its_age() {
        let clock = Arc::new(crate::orchestration::clock::MockClock::new(1_000_000));
        let (mut alice, alice_id) = clocked_device(clock.clone());
        let (mut bob, bob_id) = named_device();
        let server = trusting_server(&mut bob);
        converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);
        clock.advance_ms(365 * 24 * 3600 * 1000);
        assert!(alice.has_session_for_sending(&bob_id));
    }

    /// A first flight whose handshake this device cannot reconstruct — a Kyber prekey no longer
    /// held, and no earlier first flight filed its key — does not open, and names no one.
    #[test]
    fn a_first_flight_to_a_prekey_not_held_does_not_open() {
        let ((mut alice, _), (mut bob, bob_id)) = named_pair();
        let (x3dh, kyber) = bundle_of(&mut bob, true);
        let bob_identity = x3dh.identity_public.clone();
        let otpk = kyber.one_time_prekey_id.unwrap();
        alice
            .init_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        let m0 = alice.encrypt_bytes_for(&bob_id, b"hello").unwrap();
        let s0 = alice
            .seal_first_flight(&bob_id, &bob_identity, &m0, b"c")
            .unwrap()
            .unwrap();
        assert!(bob.lifecycle.consume_kyber_one_time_prekey(otpk));
        let err = bob.open_first_flight(&s0).unwrap_err();
        assert!(err.starts_with("FIRST_FLIGHT_KEY_UNAVAILABLE"), "{err}");
    }

    /// Once both sides hold the state, a message goes in an envelope with no certificate: the tag
    /// names the writer and the body is the wire payload.
    #[test]
    fn an_established_session_writes_envelopes_the_reader_finds_by_tag() {
        use crate::crypto::sealed_sender::envelope::EnvelopeKind;
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut bob);
        converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);

        let wire = alice.encrypt_bytes_for(&bob_id, b"m1").unwrap();
        let envelope = alice
            .seal_envelope(&bob_id, &wire)
            .expect("an established session seals envelopes");
        let (opened, actions) = deliver_envelope(&mut bob, "m1", &envelope);
        assert_eq!(opened.device, alice_id);
        assert_eq!(opened.kind, EnvelopeKind::Ratchet);
        assert!(!opened.retired);
        assert_eq!(
            decrypted(&actions),
            vec![("m1".to_string(), b"m1".to_vec())]
        );
        assert!(
            alice.open_envelope(&envelope).is_none(),
            "not the writer's own to open"
        );
    }

    // ── The notification extension's peek (decisions/notification-extension-reads-only.md) ──

    /// A `SealedInner` carrying `envelope`, as the server returns it.
    fn sealed_inner_with(field: u32, bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        crate::history::wire::write_varint(u64::from(field) << 3 | 2, &mut out);
        crate::history::wire::write_varint(bytes.len() as u64, &mut out);
        out.extend_from_slice(bytes);
        out
    }

    fn sealed_envelope(envelope: &[u8]) -> Vec<u8> {
        sealed_inner_with(21, envelope)
    }

    /// The sender certificate's protobuf, as the server would have issued it. The reader is
    /// `decode_sender_certificate`; this is the test's writer.
    fn encode_cert(cert: &SenderCertificate) -> Vec<u8> {
        fn bytes_field(out: &mut Vec<u8>, number: u32, bytes: &[u8]) {
            crate::history::wire::write_varint(u64::from(number) << 3 | 2, out);
            crate::history::wire::write_varint(bytes.len() as u64, out);
            out.extend_from_slice(bytes);
        }
        fn varint_field(out: &mut Vec<u8>, number: u32, value: u64) {
            crate::history::wire::write_varint(u64::from(number) << 3, out);
            crate::history::wire::write_varint(value, out);
        }
        let mut out = Vec::new();
        bytes_field(&mut out, 1, cert.user_id.as_bytes());
        bytes_field(&mut out, 2, cert.domain.as_bytes());
        bytes_field(&mut out, 3, &cert.identity_key);
        bytes_field(&mut out, 4, cert.device_id.as_bytes());
        varint_field(&mut out, 5, cert.issued_at as u64);
        varint_field(&mut out, 6, cert.expires_at as u64);
        bytes_field(&mut out, 7, &cert.signature);
        if !cert.server_kid.is_empty() {
            bytes_field(&mut out, 8, &cert.server_kid);
        }
        if !cert.server_signature_hybrid.is_empty() {
            bytes_field(&mut out, 9, &cert.server_signature_hybrid);
        }
        out
    }

    /// `open_sealed` returns the route `sealed_route` chose and its answer, for every route the
    /// platform used to branch on by hand. Garbage names no writer and is refused.
    ///
    /// Mutation: route a first flight to the certificate path — the trust and payload redden.
    #[test]
    fn open_sealed_names_the_writer_on_every_route() {
        use crate::crypto::sealed_sender::CertificateVerdict;

        // Session envelope: the writer is the device whose pair matched.
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut bob);
        converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);
        let wire = alice.encrypt_bytes_for(&bob_id, b"hello").unwrap();
        let envelope = alice.seal_envelope(&bob_id, &wire).unwrap();
        match bob.open_sealed(&sealed_envelope(&envelope)).unwrap() {
            SealedOpen::SessionEnvelope {
                writer_device,
                body,
                kind,
                retired,
                ..
            } => {
                assert_eq!(writer_device, alice_id);
                assert_eq!(body, wire);
                assert_eq!(
                    kind,
                    crate::crypto::sealed_sender::envelope::EnvelopeKind::Ratchet
                );
                assert!(!retired);
            }
            other => panic!("expected a session envelope, got {other:?}"),
        }

        // First flight: the certificate inside names the writer.
        let ((mut a2, a2_id), (mut b2, b2_id)) = named_pair();
        let server2 = trusting_server(&mut b2);
        let (x3dh, kyber) = bundle_of(&mut b2, true);
        let b2_identity = x3dh.identity_public.clone();
        a2.init_session_with_bundle(&b2_id, x3dh, kyber, false)
            .unwrap();
        let m0 = a2.encrypt_bytes_for(&b2_id, b"first").unwrap();
        let cert = certificate(&server2, &a2);
        let cert_bytes = encode_cert(&cert);
        let sealed = a2
            .seal_first_flight(&b2_id, &b2_identity, &m0, &cert_bytes)
            .unwrap()
            .unwrap();
        match b2.open_sealed(&sealed_inner_with(22, &sealed)).unwrap() {
            SealedOpen::FirstFlight {
                writer_account,
                writer_device,
                certificate,
                trust,
                first_flight_payload,
                content_type,
            } => {
                assert_eq!(writer_account, "account");
                assert_eq!(writer_device, a2_id);
                assert_eq!(certificate, cert);
                assert_eq!(trust, CertificateVerdict::Vouched);
                assert_eq!(first_flight_payload, m0);
                assert_eq!(content_type, 0);
            }
            other => panic!("expected a first flight, got {other:?}"),
        }

        // Sender certificate sealed to this device: the wire payload travels beside it.
        let ((a3, a3_id), (mut b3, _b3_id)) = named_pair();
        let server3 = trusting_server(&mut b3);
        let b3_identity = b3.get_registration_bundle_fields().unwrap().identity_public;
        let cert = certificate(&server3, &a3);
        let sealed_cert =
            crate::crypto::sealed_sender::seal_to_x25519_public(&encode_cert(&cert), &b3_identity)
                .unwrap();
        let inner = [
            sealed_inner_with(3, &sealed_cert),
            sealed_inner_with(4, b"body"),
        ]
        .concat();
        match b3.open_sealed(&inner).unwrap() {
            SealedOpen::CertSealed {
                writer_account,
                writer_device,
                certificate,
                trust,
                content_type,
                encrypted_payload,
            } => {
                assert_eq!(writer_account, "account");
                assert_eq!(writer_device, a3_id);
                assert_eq!(certificate, cert);
                assert_eq!(trust, CertificateVerdict::Vouched);
                assert_eq!(content_type, 0);
                assert_eq!(encrypted_payload, b"body");
            }
            other => panic!("expected a sealed certificate, got {other:?}"),
        }

        // Nothing naming a writer is refused, as is garbage.
        assert!(b3.open_sealed(&[]).is_err());
        assert!(b3.open_sealed(&[0xff, 0xff]).is_err());
    }

    /// What the extension builds from the Keychain: the key record and the orchestrator state.
    fn peek_of(reader: &Orchestrator, reader_id: &str) -> Orchestrator {
        Orchestrator::for_peek(
            &reader.export_private_keys_cfe().unwrap(),
            reader_id.to_string(),
            Some(&reader.export_orchestrator_state_cfe().unwrap()),
        )
        .unwrap()
    }

    /// The stored session states of `reader`, as the Keychain hands them over.
    fn stored_sessions(reader: &Orchestrator) -> impl FnMut(&str) -> Option<Vec<u8>> + '_ {
        |device| reader.lifecycle.export_session_bytes_for(device).ok()
    }

    /// The extension's three answers on an established session: a message the app announces is
    /// `Visible`, a receipt is `Control`, and after the peek the app opens both itself, on its own
    /// state, as if the peek never happened.
    ///
    /// Mutation: make `peek_envelope` return `Visible` for any decrypt — the receipt reddens.
    #[test]
    fn a_peek_tells_a_message_from_a_receipt_and_leaves_both_to_the_app() {
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut bob);
        converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);

        let text = alice.encrypt_bytes_for(&bob_id, b"hello").unwrap();
        let text = alice.seal_envelope(&bob_id, &text).unwrap();
        let receipt_frame = crate::knst::frame_whole(b"receipt", 14, &[0x5a; 16]).unwrap();
        let receipt = alice.encrypt_bytes_for(&bob_id, &receipt_frame).unwrap();
        let receipt = alice.seal_envelope(&bob_id, &receipt).unwrap();

        let mut peek = peek_of(&bob, &bob_id);
        let mut sessions = stored_sessions(&bob);
        assert_eq!(
            peek.peek_sealed("t", &sealed_envelope(&text), &mut sessions),
            PeekVerdict::Visible
        );
        assert_eq!(
            peek.peek_sealed("r", &sealed_envelope(&receipt), &mut sessions),
            PeekVerdict::Control
        );
        drop(sessions);

        let (_, actions) = deliver_envelope(&mut bob, "t", &text);
        assert_eq!(
            decrypted(&actions),
            vec![("t".to_string(), b"hello".to_vec())]
        );
        let (_, actions) = deliver_envelope(&mut bob, "r", &receipt);
        assert!(
            actions.iter().any(|a| matches!(
                a,
                Action::ControlFrameDecrypted { message_id, content_type: 14, .. } if message_id == "r"
            )),
            "the app still reads the receipt after the peek: {actions:?}"
        );
    }

    /// What the app already processed is not news: its key is spent in the state the app saved,
    /// and the router calls the copy a duplicate.
    ///
    /// Mutation: map `RoutingDecision::Duplicate` to `Unreadable` — this reddens.
    #[test]
    fn a_peek_ignores_what_the_app_already_read() {
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut bob);
        converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);

        let wire = alice.encrypt_bytes_for(&bob_id, b"read").unwrap();
        let envelope = alice.seal_envelope(&bob_id, &wire).unwrap();
        let (_, actions) = deliver_envelope(&mut bob, "read", &envelope);
        assert_eq!(decrypted(&actions).len(), 1);

        let mut peek = peek_of(&bob, &bob_id);
        assert_eq!(
            peek.peek_sealed(
                "read",
                &sealed_envelope(&envelope),
                &mut stored_sessions(&bob)
            ),
            PeekVerdict::AlreadyHandled
        );
    }

    /// A DECRYPTION_ERROR comes back in an envelope like any message; it is the protocol talking
    /// to itself, never something to announce.
    #[test]
    fn a_decryption_error_is_control() {
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut bob);
        converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);
        bob.forget_contact_state(&alice_id);

        let lost = alice.encrypt_bytes_for(&bob_id, b"lost").unwrap();
        let envelope = alice.seal_envelope(&bob_id, &lost).unwrap();
        let (_, actions) = deliver_envelope(&mut bob, "lost", &envelope);
        let reply = actions
            .iter()
            .find_map(|a| match a {
                Action::SendDecryptionError { payload, .. } => Some(payload.clone()),
                _ => None,
            })
            .expect("the reader answers along the pair");

        let mut peek = peek_of(&alice, &alice_id);
        assert_eq!(
            peek.peek_sealed(
                "err",
                &sealed_envelope(&reply),
                &mut stored_sessions(&alice)
            ),
            PeekVerdict::Control
        );
    }

    /// Every doubt shows the alert: no stored state for the writer, a route a peek does not take,
    /// a delivery that is not a `SealedInner` at all, an envelope no pair here matches.
    #[test]
    fn whatever_a_peek_cannot_read_is_unreadable() {
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut bob);
        converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);
        let wire = alice.encrypt_bytes_for(&bob_id, b"m").unwrap();
        let envelope = alice.seal_envelope(&bob_id, &wire).unwrap();

        let mut peek = peek_of(&bob, &bob_id);
        assert_eq!(
            peek.peek_sealed("m", &sealed_envelope(&envelope), &mut |_| None),
            PeekVerdict::Unreadable,
            "no stored state for the writer"
        );
        let mut peek = peek_of(&bob, &bob_id);
        let mut sessions = stored_sessions(&bob);
        assert_eq!(
            peek.peek_sealed("ff", &sealed_inner_with(22, b"first flight"), &mut sessions),
            PeekVerdict::Unreadable,
            "a first flight is not peeked"
        );
        assert_eq!(
            peek.peek_sealed("junk", &[0xff, 0xff], &mut sessions),
            PeekVerdict::Unreadable
        );
        let mut stranger = peek_of(&alice, &alice_id);
        assert_eq!(
            stranger.peek_sealed(
                "m",
                &sealed_envelope(&envelope),
                &mut stored_sessions(&alice)
            ),
            PeekVerdict::Unreadable,
            "the writer's own envelope matches no pair on its side"
        );
    }

    /// The object the extension holds, over the bytes the Keychain holds: the key record, the
    /// orchestrator state (the envelope book) and the session states, fetched by device
    /// through the callback.
    ///
    /// Mutation: drop `orchestrator_state` in `NotificationPeek::new` — the receipt and the text
    /// both read `Unreadable` (no envelope book to find the writer in).
    #[cfg(any(feature = "ios", feature = "mac", feature = "android"))]
    #[test]
    fn the_extension_peeks_through_the_ffi_object() {
        struct Stored(std::collections::HashMap<String, Vec<u8>>);
        impl crate::PeekSessionSource for Stored {
            fn session(&self, device_id: String) -> Option<Vec<u8>> {
                self.0.get(&device_id).cloned()
            }
        }

        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut bob);
        converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);
        let receipt_frame = crate::knst::frame_whole(b"receipt", 14, &[0x5a; 16]).unwrap();
        let receipt = alice.encrypt_bytes_for(&bob_id, &receipt_frame).unwrap();
        let receipt = alice.seal_envelope(&bob_id, &receipt).unwrap();
        let text = alice.encrypt_bytes_for(&bob_id, b"hi").unwrap();
        let text = alice.seal_envelope(&bob_id, &text).unwrap();

        let peek = crate::NotificationPeek::new(
            bob.export_private_keys_cfe().unwrap(),
            bob_id.clone(),
            Some(bob.export_orchestrator_state_cfe().unwrap()),
        )
        .unwrap();
        let stored = || {
            Box::new(Stored(
                [(
                    alice_id.clone(),
                    bob.lifecycle.export_session_bytes_for(&alice_id).unwrap(),
                )]
                .into(),
            ))
        };
        assert_eq!(
            peek.peek("r".into(), sealed_envelope(&receipt), stored()),
            PeekVerdict::Control
        );
        assert_eq!(
            peek.peek("t".into(), sealed_envelope(&text), stored()),
            PeekVerdict::Visible
        );
        assert!(
            crate::NotificationPeek::new(b"not a key record".to_vec(), bob_id, None).is_err(),
            "a key record that does not decode builds nothing"
        );
    }

    /// Several deliveries from one session are peeked in server order on one instance, whose
    /// ratchet advances in memory as the app's will.
    #[test]
    fn a_peek_reads_a_run_of_messages_in_order() {
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut bob);
        converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);
        let envelopes: Vec<Vec<u8>> = (0..3)
            .map(|i| {
                let wire = alice
                    .encrypt_bytes_for(&bob_id, format!("m{i}").as_bytes())
                    .unwrap();
                alice.seal_envelope(&bob_id, &wire).unwrap()
            })
            .collect();

        let mut peek = peek_of(&bob, &bob_id);
        let mut sessions = stored_sessions(&bob);
        for (i, envelope) in envelopes.iter().enumerate() {
            assert_eq!(
                peek.peek_sealed(&format!("m{i}"), &sealed_envelope(envelope), &mut sessions),
                PeekVerdict::Visible,
                "message {i}"
            );
        }
    }

    /// Until the peer answers, the handshake header rides on every message and the peer has no
    /// session to find a tag in: the first flight goes with a certificate.
    ///
    /// Mutation: drop the first-flight check in `Client::seal_session_envelope` — this reddens.
    #[test]
    fn the_first_flight_is_not_an_envelope() {
        let ((mut alice, _), (mut bob, bob_id)) = named_pair();
        let (x3dh, kyber) = bundle_of(&mut bob, true);
        alice
            .init_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        let m0 = alice.encrypt_bytes_for(&bob_id, b"hello").unwrap();
        assert!(alice.seal_envelope(&bob_id, &m0).is_none());
    }

    #[test]
    fn local_removal_drops_the_ratchet_but_retires_its_envelope_pair() {
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut bob);
        converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);
        let session_id = bob.lifecycle.active_session_id(&alice_id).unwrap();
        let previous_count = bob.lifecycle.previous_state_count(&alice_id);
        let wire = alice.encrypt_bytes_for(&bob_id, b"late").unwrap();
        let envelope = alice.seal_envelope(&bob_id, &wire).unwrap();
        assert!(!bob.open_envelope(&envelope).unwrap().retired);
        let reply = bob.encrypt_bytes_for(&alice_id, b"reply").unwrap();
        assert!(bob.seal_envelope(&alice_id, &reply).is_some());

        assert!(bob.remove_session_by_contact(&alice_id));
        assert!(
            bob.seal_envelope(&alice_id, &reply).is_none(),
            "a retained pair cannot seal a ratchet body without its current session"
        );
        assert!(bob.get_session_health(&alice_id).is_none());
        assert_eq!(
            bob.lifecycle.previous_state_count(&alice_id),
            previous_count,
            "local removal does not archive the ratchet"
        );
        assert!(!bob.remove_session_by_contact(&alice_id));

        let opened = bob
            .open_envelope(&envelope)
            .expect("the pair still names its writer");
        assert!(opened.retired, "the pair outlives the ratchet as retired");
        assert_eq!(opened.device, alice_id);
        assert_eq!(opened.session_id, session_id);
        assert_eq!(opened.body, wire);
    }

    /// A reset is local and sends nothing, so the writer goes on writing on the state the reader
    /// dropped. The pair outlives the ratchet: the reader still names the writer and answers it
    /// along the same pair, and the writer retires the state and resends.
    ///
    /// Mutation: make `EnvelopeBook::retire_device_except` remove the pairs — this reddens.
    #[test]
    fn a_reader_that_reset_still_answers_an_envelope_along_its_pair() {
        use crate::crypto::sealed_sender::envelope::EnvelopeKind;
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut bob);
        converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);
        bob.forget_contact_state(&alice_id);
        let writer_session = alice.lifecycle.active_session_id(&bob_id).unwrap();
        let (x3dh, kyber) = bundle_of(&mut alice, false);
        bob.init_session_with_bundle(&alice_id, x3dh, kyber, false)
            .unwrap();
        let new_reader_session = bob.lifecycle.active_session_id(&alice_id).unwrap();

        let lost = alice.encrypt_bytes_for(&bob_id, b"lost").unwrap();
        let envelope = alice.seal_envelope(&bob_id, &lost).unwrap();
        let (opened, actions) = deliver_envelope(&mut bob, "lost", &envelope);
        assert!(opened.retired);
        assert_ne!(
            opened.session_id, new_reader_session,
            "the current reader state is not the original pair"
        );
        let (reply, enveloped) = actions
            .iter()
            .find_map(|a| match a {
                Action::SendDecryptionError {
                    message_id,
                    payload,
                    enveloped,
                    ..
                } if message_id == "lost" => Some((payload.clone(), *enveloped)),
                _ => None,
            })
            .unwrap_or_else(|| panic!("no decryption error: {actions:?}"));
        assert!(
            enveloped,
            "the answer goes back along the pair, not to an identity key"
        );

        let back = alice
            .open_envelope(&reply)
            .expect("the writer finds the answer by tag");
        assert_eq!(back.kind, EnvelopeKind::DecryptionError);
        assert_eq!(back.device, bob_id);
        assert_eq!(
            back.session_id, writer_session,
            "the error must return on the original pair"
        );
        let answer = alice.handle_event(IncomingEvent::DecryptionErrorReceived {
            contact_id: back.device,
            payload: back.body,
            opened: true,
        });
        assert!(
            answer
                .iter()
                .any(|a| matches!(a, Action::SessionRetired { .. })),
            "{answer:?}"
        );
        assert!(
            answer.iter().any(
                |a| matches!(a, Action::ResendMessage { message_id, .. } if message_id == "lost")
            ),
            "{answer:?}"
        );
    }

    /// A message no held state reads is answered only to a writer the server vouches for — the
    /// check the failed-open path already made. Until 2026-09-28 this path sealed the error to
    /// whatever key the certificate named (construct-protocol `DE-1`): an envelope with a
    /// certificate no trusted server signed, or one naming another device's key, still drew an
    /// error, to a device the sender chose.
    ///
    /// Unanswered is also unrecorded, so the same message with an honest certificate is still
    /// answered — a refusal here is not a way to suppress the real writer's error.
    ///
    /// Mutation: seal to `writer_certificate.identity_key` without `vouched_writer` — this reddens.
    #[test]
    fn an_unread_message_is_answered_only_to_a_writer_the_server_vouches_for() {
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut bob);
        converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);
        bob.forget_contact_state(&alice_id);

        // Signed by a server Bob does not trust.
        let stranger = TestServer::new();
        let lost = alice.encrypt_bytes_for(&bob_id, b"lost").unwrap();
        let unsigned = deliver_sealed(
            &mut bob,
            &alice_id,
            certificate(&stranger, &alice),
            "lost",
            lost.clone(),
        );
        assert!(!reports_unreadable(&unsigned), "{unsigned:?}");

        // Signed by the trusted server, but for someone else's key, filed under Alice's device.
        let ((mallory, _), _) = named_pair();
        let misfiled = deliver_sealed(
            &mut bob,
            &alice_id,
            certificate(&server, &mallory),
            "lost",
            lost.clone(),
        );
        assert!(!reports_unreadable(&misfiled), "{misfiled:?}");

        // Neither was recorded: Alice's own certificate still gets her the error.
        let honest = receive(&mut bob, &alice, &alice_id, &server, "lost", lost);
        error_payload(&honest, "lost");
    }

    /// Bob lost the state; Alice's next message cannot be read. Bob tells her, by the key she
    /// wrote with; she retires the state and resends, and the resend opens a new one Bob reads.
    /// What END_SESSION did, with the state named instead of guessed.
    ///
    /// Mutation: skip `retire_current` in `handle_decryption_error_received` — the resend goes out
    /// on the state Bob cannot read, and this reddens.
    #[test]
    fn an_unread_message_retires_the_writers_state_and_the_resend_opens_a_new_one() {
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut bob);
        converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);

        bob.forget_contact_state(&alice_id);
        let lost = alice.encrypt_bytes_for(&bob_id, b"lost").unwrap();
        let answer = receive(&mut bob, &alice, &alice_id, &server, "lost", lost);
        let payload = error_payload(&answer, "lost");

        let retired = alice.handle_event(IncomingEvent::DecryptionErrorReceived {
            contact_id: bob_id.clone(),
            payload,
            opened: false,
        });
        assert!(retired.iter().any(|a| matches!(
            a,
            Action::SessionRetired { contact_id, without_one_time_prekey: false } if *contact_id == bob_id
        )), "{retired:?}");
        assert!(
            retired.iter().any(|a| matches!(
                a,
                Action::ResendMessage { message_id, .. } if message_id == "lost"
            )),
            "{retired:?}"
        );
        assert!(!alice.has_active_session(&bob_id));

        // What the platform does with `ResendMessage` and no session: open by sending.
        if !alice.has_active_session(&bob_id) {
            let (x3dh, kyber) = bundle_of(&mut bob, true);
            alice
                .init_session_with_bundle(&bob_id, x3dh, kyber, false)
                .unwrap();
        }
        let again = alice.encrypt_bytes_for(&bob_id, b"lost").unwrap();
        let got = receive(&mut bob, &alice, &alice_id, &server, "lost-again", again);
        assert_eq!(
            decrypted(&got),
            vec![("lost-again".to_string(), b"lost".to_vec())]
        );
        assert!(!reports_unreadable(&got));
    }

    /// The same error twice, or an error about a state already replaced, retires nothing: the key
    /// is no longer the current state's. And the message is resent once. This is what the 30 s
    /// END_SESSION window, the retry budget and the stale-by-timestamp check stood in for.
    ///
    /// Mutation: retire on `RatchetKeyOwner::Previous` too — this reddens.
    #[test]
    fn a_stale_error_retires_nothing_and_resends_nothing_twice() {
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut bob);
        converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);

        bob.forget_contact_state(&alice_id);
        let lost = alice.encrypt_bytes_for(&bob_id, b"lost").unwrap();
        let answer = receive(&mut bob, &alice, &alice_id, &server, "lost", lost);
        let payload = error_payload(&answer, "lost");
        alice.handle_event(IncomingEvent::DecryptionErrorReceived {
            contact_id: bob_id.clone(),
            payload: payload.clone(),
            opened: false,
        });
        let (x3dh, kyber) = bundle_of(&mut bob, true);
        alice
            .init_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        let fresh = alice.lifecycle.active_session_id(&bob_id);

        let again = alice.handle_event(IncomingEvent::DecryptionErrorReceived {
            contact_id: bob_id.clone(),
            payload,
            opened: false,
        });
        assert!(again.is_empty(), "a stale error acted: {again:?}");
        assert_eq!(alice.lifecycle.active_session_id(&bob_id), fresh);
    }

    /// An error naming a key that is none of ours — forged, or about a state long pruned — does
    /// nothing at all.
    #[test]
    fn an_error_about_no_state_of_ours_does_nothing() {
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut bob);
        converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);

        let identity = alice
            .get_registration_bundle_fields()
            .unwrap()
            .identity_public;
        let forged = crate::orchestration::decryption_error::DecryptionError {
            ratchet_key: vec![5; 32],
            message_id: "anything".to_string(),
            hint: DecryptionErrorHint::None,
        }
        .seal(&identity)
        .unwrap();
        let answer = alice.handle_event(IncomingEvent::DecryptionErrorReceived {
            contact_id: bob_id.clone(),
            payload: forged,
            opened: false,
        });
        assert!(answer.is_empty(), "{answer:?}");
        assert!(alice.has_active_session(&bob_id));
    }

    // ── Who can make a writer retire ──────────────────────────────────────────────
    //
    // An error about a message that came with a certificate arrives in an X25519 box sealed to
    // the writer's identity key: anyone can seal one, and the box names no sender — the device it
    // is filed under is the platform's. What it can make the writer do rests on the ratchet key it
    // names, looked up among the states held with that one device: only the reader of the unread
    // message's header has that key.

    /// The sending key of `o`'s current state with `peer` — what a genuine error about a message
    /// written on it names. A test reads it here; outside, only the reader of the header has it.
    fn sending_key(o: &Orchestrator, peer: &str) -> Vec<u8> {
        o.lifecycle
            .client
            .get_session(peer)
            .expect("a current state")
            .messaging_session()
            .sending_ratchet_key()
            .to_vec()
    }

    /// A decryption error as anyone can make one: sealed to `to`'s public identity key.
    fn boxed_error(
        to: &Orchestrator,
        ratchet_key: Vec<u8>,
        message_id: &str,
        hint: DecryptionErrorHint,
    ) -> Vec<u8> {
        let identity = to.get_registration_bundle_fields().unwrap().identity_public;
        crate::orchestration::decryption_error::DecryptionError {
            ratchet_key,
            message_id: message_id.to_string(),
            hint,
        }
        .seal(&identity)
        .unwrap()
    }

    fn boxed(o: &mut Orchestrator, contact_id: &str, payload: Vec<u8>) -> Vec<Action> {
        o.handle_event(IncomingEvent::DecryptionErrorReceived {
            contact_id: contact_id.to_string(),
            payload,
            opened: false,
        })
    }

    /// How many retires and resends `actions` ask for.
    fn reactions(actions: &[Action]) -> (usize, usize) {
        let retired = actions
            .iter()
            .filter(|a| matches!(a, Action::SessionRetired { .. }))
            .count();
        let resent = actions
            .iter()
            .filter(|a| matches!(a, Action::ResendMessage { .. }))
            .count();
        (retired, resent)
    }

    /// Alice converged with `peer` too, so she holds a state with it beside the one with Bob.
    fn second_peer(alice: &mut Orchestrator, alice_id: &str) -> (Orchestrator, String) {
        let (mut peer, peer_id) = named_device();
        let server = trusting_server(&mut peer);
        converged(alice, alice_id, &mut peer, &peer_id, &server);
        (peer, peer_id)
    }

    #[test]
    fn a_decryption_error_in_the_certificate_domain_is_rejected() {
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut bob);
        converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);
        let held = alice.lifecycle.active_session_id(&bob_id);
        let identity = alice
            .get_registration_bundle_fields()
            .unwrap()
            .identity_public;
        let error = DecryptionError {
            ratchet_key: sending_key(&alice, &bob_id),
            message_id: "lost".to_string(),
            hint: DecryptionErrorHint::None,
        };
        let wrong_domain = crate::crypto::sealed_sender::seal_to_x25519_public(
            &error.encode().unwrap(),
            &identity,
        )
        .unwrap();
        let actions = boxed(&mut alice, &bob_id, wrong_domain);
        assert!(
            matches!(
                actions.as_slice(),
                [Action::NotifyError { code, message }]
                    if code == "DECRYPTION_ERROR_UNREADABLE"
                        && message.starts_with("DECRYPTION_ERROR: open failed:")
                        && message.ends_with(&format!("(from {bob_id})"))
            ),
            "wrong-domain box must report an open failure without retire or resend: {actions:?}"
        );
        assert_eq!(alice.lifecycle.active_session_id(&bob_id), held);
    }

    /// The right ratchet key, filed under another device — one Alice also holds a state with, or
    /// one she holds nothing with — retires nothing and resends nothing: the key is looked up among
    /// the states with the device the error is filed under, not among all of hers. The same box
    /// filed under Bob does retire, so the box is not what was refused.
    ///
    /// Mutation: `ratchet_key_owner` matching the key against every device's current state
    /// instead of `contact_id`'s — this reddens.
    #[test]
    fn a_boxed_error_with_the_right_key_filed_under_another_device_does_nothing() {
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut bob);
        converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);
        let (_mallory, mallory_id) = second_peer(&mut alice, &alice_id);
        let (_, stranger_id) = named_device();
        let with_bob = alice.lifecycle.active_session_id(&bob_id);
        let with_mallory = alice.lifecycle.active_session_id(&mallory_id);
        let key = sending_key(&alice, &bob_id);

        for from in [&mallory_id, &stranger_id] {
            let forged = boxed_error(&alice, key.clone(), "m0", DecryptionErrorHint::None);
            let answer = boxed(&mut alice, from, forged);
            assert!(answer.is_empty(), "filed under {from}: {answer:?}");
        }
        assert_eq!(alice.lifecycle.active_session_id(&bob_id), with_bob);
        assert_eq!(alice.lifecycle.active_session_id(&mallory_id), with_mallory);
        assert_eq!(sending_key(&alice, &bob_id), key);
        assert_eq!(alice.lifecycle.previous_state_count(&bob_id), 0);
        assert_eq!(alice.lifecycle.previous_state_count(&mallory_id), 0);

        let genuine = boxed_error(&alice, key, "m0", DecryptionErrorHint::None);
        assert_eq!(reactions(&boxed(&mut alice, &bob_id, genuine)), (1, 1));
    }

    /// A ratchet key that is none of Alice's — whatever the hint asks — changes nothing: the
    /// current state stays, so the next send opens no handshake and spends none of Bob's one-time
    /// prekeys, and nothing is resent. The keys tried are ones a forger has: zeros, any bytes, and
    /// Alice's public identity key.
    ///
    /// Mutation: `ratchet_key_owner` answering `Current` for any key while a current state is
    /// held — this reddens.
    #[test]
    fn a_made_up_ratchet_key_retires_nothing_and_opens_nothing() {
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut bob);
        converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);
        let with_bob = alice.lifecycle.active_session_id(&bob_id);
        let key = sending_key(&alice, &bob_id);
        let identity = alice
            .get_registration_bundle_fields()
            .unwrap()
            .identity_public;

        for (n, made_up) in [vec![0; 32], vec![5; 32], identity].into_iter().enumerate() {
            for hint in [
                DecryptionErrorHint::None,
                DecryptionErrorHint::PrekeyUnavailable,
            ] {
                let forged = boxed_error(&alice, made_up.clone(), &format!("m{n}"), hint);
                let answer = boxed(&mut alice, &bob_id, forged);
                assert!(answer.is_empty(), "key {n}, {hint:?}: {answer:?}");
            }
        }
        assert_eq!(alice.lifecycle.active_session_id(&bob_id), with_bob);
        assert_eq!(sending_key(&alice, &bob_id), key);
        assert_eq!(alice.lifecycle.previous_state_count(&bob_id), 0);
        assert!(
            alice.has_session_for_sending(&bob_id),
            "the next send would open a new handshake"
        );
    }

    /// A genuine error replayed after it has done its work — while no state is current, and again
    /// once a new state is current and in use — retires nothing more and is not resent again.
    ///
    /// Mutation: drop the `resent_after_error` guard (resend on every error naming a key of ours)
    /// — this reddens.
    #[test]
    fn a_replayed_error_retires_nothing_more_and_resends_nothing_more() {
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut bob);
        converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);
        bob.forget_contact_state(&alice_id);
        let lost = alice.encrypt_bytes_for(&bob_id, b"lost").unwrap();
        let answer = receive(&mut bob, &alice, &alice_id, &server, "lost", lost);
        let payload = error_payload(&answer, "lost");

        assert_eq!(
            reactions(&boxed(&mut alice, &bob_id, payload.clone())),
            (1, 1)
        );
        let previous = alice.lifecycle.previous_state_count(&bob_id);

        let replay = boxed(&mut alice, &bob_id, payload.clone());
        assert!(replay.is_empty(), "with no current state: {replay:?}");
        assert!(!alice.has_active_session(&bob_id));
        assert_eq!(alice.lifecycle.previous_state_count(&bob_id), previous);

        let (x3dh, kyber) = bundle_of(&mut bob, true);
        alice
            .init_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        let again = alice.encrypt_bytes_for(&bob_id, b"lost").unwrap();
        receive(&mut bob, &alice, &alice_id, &server, "lost-again", again);
        let reply = bob.encrypt_bytes_for(&alice_id, b"got it").unwrap();
        alice.decrypt_bytes_for(&bob_id, &reply).unwrap();
        let fresh = alice.lifecycle.active_session_id(&bob_id);
        let key = sending_key(&alice, &bob_id);
        let previous = alice.lifecycle.previous_state_count(&bob_id);

        let late = boxed(&mut alice, &bob_id, payload);
        assert!(late.is_empty(), "with a new state in use: {late:?}");
        assert_eq!(alice.lifecycle.active_session_id(&bob_id), fresh);
        assert_eq!(sending_key(&alice, &bob_id), key);
        assert_eq!(alice.lifecycle.previous_state_count(&bob_id), previous);
    }

    /// The same genuine error many times over, before the platform has acted on any of it, draws
    /// one retire and one resend in all.
    ///
    /// Mutation: retire on `RatchetKeyOwner::Previous` as on `Current` — this reddens; so does
    /// dropping the `resent_after_error` guard.
    #[test]
    fn a_burst_of_one_error_draws_one_retire_and_one_resend() {
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut bob);
        converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);
        bob.forget_contact_state(&alice_id);
        let lost = alice.encrypt_bytes_for(&bob_id, b"lost").unwrap();
        let answer = receive(&mut bob, &alice, &alice_id, &server, "lost", lost);
        let payload = error_payload(&answer, "lost");

        let all: Vec<Action> = (0..8)
            .flat_map(|_| boxed(&mut alice, &bob_id, payload.clone()))
            .collect();
        assert_eq!(reactions(&all), (1, 1), "{all:?}");
        assert_eq!(alice.lifecycle.previous_state_count(&bob_id), 1);
    }

    /// An error in a session envelope is filed under the device whose pair opened it. Mallory,
    /// who holds a pair with Alice, sends one quoting Alice's key with Bob: it opens as Mallory's,
    /// and does nothing. One sealed on a pair Alice does not hold does not open at all.
    ///
    /// Mutation: `ratchet_key_owner` matching the key against every device's current state
    /// instead of `contact_id`'s — this reddens.
    #[test]
    fn an_enveloped_error_names_the_pair_it_came_by_not_the_state_it_quotes() {
        use crate::crypto::sealed_sender::envelope::EnvelopeKind;
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut bob);
        converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);
        let (mut mallory, mallory_id) = second_peer(&mut alice, &alice_id);
        let with_bob = alice.lifecycle.active_session_id(&bob_id);
        let with_mallory = alice.lifecycle.active_session_id(&mallory_id);
        let key = sending_key(&alice, &bob_id);
        let error = crate::orchestration::decryption_error::DecryptionError {
            ratchet_key: key.clone(),
            message_id: "m0".to_string(),
            hint: DecryptionErrorHint::None,
        }
        .encode()
        .unwrap();

        let on_mallorys_pair = mallory.lifecycle.active_session_id(&alice_id).unwrap();
        let envelope = mallory
            .lifecycle
            .client
            .envelopes()
            .seal_reply(&on_mallorys_pair, &error)
            .unwrap();
        let opened = alice
            .open_envelope(&envelope)
            .expect("Alice holds the pair");
        assert_eq!(opened.kind, EnvelopeKind::DecryptionError);
        assert_eq!(opened.device, mallory_id);
        let answer = alice.handle_event(IncomingEvent::DecryptionErrorReceived {
            contact_id: opened.device,
            payload: opened.body,
            opened: true,
        });
        assert!(answer.is_empty(), "{answer:?}");
        assert_eq!(alice.lifecycle.active_session_id(&bob_id), with_bob);
        assert_eq!(alice.lifecycle.active_session_id(&mallory_id), with_mallory);
        assert_eq!(sending_key(&alice, &bob_id), key);

        let (mut carol, carol_id) = named_device();
        let server_c = trusting_server(&mut carol);
        converged(&mut mallory, &mallory_id, &mut carol, &carol_id, &server_c);
        let not_alices = mallory.lifecycle.active_session_id(&carol_id).unwrap();
        let stray = mallory
            .lifecycle
            .client
            .envelopes()
            .seal_reply(&not_alices, &error)
            .unwrap();
        assert!(alice.open_envelope(&stray).is_none());
    }

    /// One error per unread message: a redelivery is a duplicate by then.
    ///
    /// Mutation: drop the `mark_processed` in the `DecryptionErrorNeeded` arm — this reddens.
    #[test]
    fn a_redelivered_unread_message_sends_no_second_error() {
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut bob);
        converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);

        bob.forget_contact_state(&alice_id);
        let lost = alice.encrypt_bytes_for(&bob_id, b"lost").unwrap();
        let first = receive(&mut bob, &alice, &alice_id, &server, "lost", lost.clone());
        assert!(reports_unreadable(&first));
        let second = receive(&mut bob, &alice, &alice_id, &server, "lost", lost);
        assert!(!reports_unreadable(&second), "{second:?}");
    }

    /// A handshake Bob cannot open because the one-time Kyber key it names is gone: the error
    /// says so, and Alice's next open goes without a one-time prekey. What END_SESSION's
    /// `OTPK_UNREPRODUCIBLE` reason carried, now inside the sealed error.
    ///
    /// Mutation: always send `DecryptionErrorHint::None` from `open_receiving` — this reddens.
    #[test]
    fn a_handshake_whose_prekey_is_gone_asks_for_an_open_without_one() {
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut bob);
        let (x3dh, kyber) = bundle_of(&mut bob, true);
        let burned = kyber
            .one_time_prekey_id
            .expect("the bundle carries a one-time key");
        alice
            .init_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        assert!(bob.lifecycle.consume_kyber_one_time_prekey(burned));

        let m0 = alice.encrypt_bytes_for(&bob_id, b"hello").unwrap();
        let answer = receive(&mut bob, &alice, &alice_id, &server, "m0", m0);
        let payload = error_payload(&answer, "m0");

        let retired = alice.handle_event(IncomingEvent::DecryptionErrorReceived {
            contact_id: bob_id.clone(),
            payload,
            opened: false,
        });
        assert!(
            retired.iter().any(|a| matches!(
                a,
                Action::SessionRetired {
                    without_one_time_prekey: true,
                    ..
                }
            )),
            "{retired:?}"
        );
    }

    /// The open that follows honours the hint itself (todo/253). The bundle Alice opens from still
    /// names the one-time key Bob no longer holds — the server does not know it is gone — and the
    /// open goes on Bob's signed prekeys, so Bob reads it. The open after that uses one-time keys
    /// again.
    ///
    /// Mutation: keep the bundle's one-time keys in `init_session_with_bundle` — Bob cannot open
    /// and this reddens. Mutation: never clear the mark — the last assertion reddens.
    #[test]
    fn the_open_after_the_hint_goes_without_the_missing_prekey() {
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut bob);
        let (x3dh, kyber) = bundle_of(&mut bob, true);
        let burned = kyber
            .one_time_prekey_id
            .expect("the bundle carries a one-time key");
        alice
            .init_session_with_bundle(&bob_id, x3dh.clone(), kyber.clone(), false)
            .unwrap();
        assert!(bob.lifecycle.consume_kyber_one_time_prekey(burned));
        let m0 = alice.encrypt_bytes_for(&bob_id, b"hello").unwrap();
        let answer = receive(&mut bob, &alice, &alice_id, &server, "m0", m0);
        alice.handle_event(IncomingEvent::DecryptionErrorReceived {
            contact_id: bob_id.clone(),
            payload: error_payload(&answer, "m0"),
            opened: false,
        });
        assert!(alice.opens_without_one_time_prekey(&bob_id));

        alice
            .reopen_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        let n0 = alice.encrypt_bytes_for(&bob_id, b"again").unwrap();
        receive(&mut bob, &alice, &alice_id, &server, "n0", n0);

        assert!(
            bob.lifecycle.client.has_session(&alice_id),
            "Bob opened from the second handshake"
        );
        assert!(
            !alice.opens_without_one_time_prekey(&bob_id),
            "the mark goes with the open that honoured it"
        );
    }

    /// The same for the classical one-time prekey, which the iOS copy of this hint was the only one
    /// to drop. Mutation: keep the bundle's classical one-time key — this reddens.
    #[test]
    fn the_open_after_the_hint_goes_without_the_missing_classical_prekey() {
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut bob);
        let (mut x3dh, kyber) = bundle_of(&mut bob, false);
        let (id, public) = bob
            .lifecycle
            .client
            .key_manager_mut()
            .generate_one_time_prekeys(1)
            .unwrap()
            .remove(0);
        x3dh.one_time_prekey_id = Some(id);
        x3dh.one_time_prekey_public = Some(ClassicSuiteProvider::kem_public_key_from_bytes(public));
        alice
            .init_session_with_bundle(&bob_id, x3dh.clone(), kyber.clone(), false)
            .unwrap();
        assert_ne!(id, 0, "the bundle contains a one-time prekey");
        assert_eq!(
            alice.lifecycle.client.take_pending_otpk_id(&bob_id),
            0,
            "the header owns the prekey ID; no pending copy is left"
        );
        bob.lifecycle
            .client
            .key_manager_mut()
            .consume_one_time_prekey(id)
            .expect("Bob held it");
        let m0 = alice.encrypt_bytes_for(&bob_id, b"hello").unwrap();
        assert_eq!(
            crate::wire_payload::unpack(&m0).unwrap().one_time_prekey_id,
            id
        );
        let answer = receive(&mut bob, &alice, &alice_id, &server, "m0", m0);
        alice.handle_event(IncomingEvent::DecryptionErrorReceived {
            contact_id: bob_id.clone(),
            payload: error_payload(&answer, "m0"),
            opened: false,
        });
        assert!(
            alice.opens_without_one_time_prekey(&bob_id),
            "Bob said the prekey is gone"
        );

        alice
            .reopen_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        let n0 = alice.encrypt_bytes_for(&bob_id, b"again").unwrap();
        receive(&mut bob, &alice, &alice_id, &server, "n0", n0);

        assert!(
            bob.lifecycle.client.has_session(&alice_id),
            "Bob opened from the second handshake"
        );
    }

    /// Alice reopens over the session they hold. What she sent on the old state before the reopen
    /// still decrypts, and the new state's second message, arriving before its first, opens it;
    /// the first then decrypts on its skipped key. On the stand (2026-09-27) the second got an
    /// END_SESSION.
    ///
    /// Mutation: drop the held session instead of retiring it in `reopen_with` — the message
    /// on the old state, delivered after, reddens this.
    #[test]
    fn a_new_state_opens_from_any_of_its_messages_and_the_old_one_still_reads() {
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut bob);
        let (x3dh, kyber) = bundle_of(&mut bob, true);
        alice
            .init_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        let m0 = alice.encrypt_bytes_for(&bob_id, b"hello").unwrap();
        receive(&mut bob, &alice, &alice_id, &server, "m0", m0);
        let reply = bob.encrypt_bytes_for(&alice_id, b"hi").unwrap();
        alice.decrypt_bytes_for(&bob_id, &reply).unwrap();

        let late_on_old = alice.encrypt_bytes_for(&bob_id, b"late").unwrap();
        let (x3dh, kyber) = bundle_of(&mut bob, true);
        alice
            .reopen_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        let n0 = alice.encrypt_bytes_for(&bob_id, b"n0").unwrap();
        let n1 = alice.encrypt_bytes_for(&bob_id, b"n1").unwrap();

        let opened = receive(&mut bob, &alice, &alice_id, &server, "n1", n1);
        assert_eq!(decrypted(&opened), vec![("n1".to_string(), b"n1".to_vec())]);
        let earlier = receive(&mut bob, &alice, &alice_id, &server, "n0", n0);
        assert_eq!(
            decrypted(&earlier),
            vec![("n0".to_string(), b"n0".to_vec())]
        );
        let old = receive(&mut bob, &alice, &alice_id, &server, "late", late_on_old);
        assert_eq!(
            decrypted(&old),
            vec![("late".to_string(), b"late".to_vec())]
        );
        for actions in [&opened, &earlier, &old] {
            assert!(!reports_unreadable(actions), "{actions:?}");
        }
    }

    /// A sibling's copy opens outside the queue (`receiving_from_certificate`), and a state held
    /// with that sibling is kept as a previous one, not dropped — what it still has in flight
    /// decrypts.
    ///
    /// Mutation: drop the `retire` in `reopen_with` — the late message reddens.
    #[test]
    fn a_siblings_new_state_opened_outside_the_queue_keeps_the_old_one() {
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut bob);
        let (x3dh, kyber) = bundle_of(&mut bob, true);
        alice
            .init_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        let m0 = alice.encrypt_bytes_for(&bob_id, b"m0").unwrap();
        bob.receiving_from_certificate(&certificate(&server, &alice), &m0)
            .unwrap();
        let late = alice.encrypt_bytes_for(&bob_id, b"late").unwrap();

        let (x3dh, kyber) = bundle_of(&mut bob, true);
        alice
            .reopen_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        let n0 = alice.encrypt_bytes_for(&bob_id, b"n0").unwrap();
        let (_, plaintext) = bob
            .receiving_from_certificate(&certificate(&server, &alice), &n0)
            .unwrap();
        assert_eq!(plaintext, b"n0");
        assert_eq!(bob.lifecycle.previous_state_count(&alice_id), 1);
        assert_eq!(bob.decrypt_bytes_for(&alice_id, &late).unwrap(), b"late");
    }

    #[test]
    fn a_refused_sibling_reopen_keeps_the_session_current() {
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut bob);
        let cert = certificate(&server, &alice);
        let (x3dh, kyber) = bundle_of(&mut bob, false);
        alice
            .init_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        let first = alice.encrypt_bytes_for(&bob_id, b"first").unwrap();
        bob.receiving_from_certificate(&cert, &first).unwrap();
        let held = bob.lifecycle.active_session_id(&alice_id).unwrap();
        let late = alice.encrypt_bytes_for(&bob_id, b"late").unwrap();

        let (mut x3dh, kyber) = bundle_of(&mut bob, true);
        let (id, public) = bob.generate_otpks(1).unwrap().remove(0);
        x3dh.one_time_prekey_id = Some(id);
        x3dh.one_time_prekey_public = Some(public);
        let (classic_count, kyber_count) = (bob.otpk_count(), bob.kyber_one_time_prekey_count());
        alice
            .reopen_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        let reinit = alice.encrypt_bytes_for(&bob_id, b"again").unwrap();
        let mut damaged = reinit.clone();
        *damaged.last_mut().unwrap() ^= 1;
        bob.receiving_from_certificate(&cert, &damaged).unwrap_err();

        assert_eq!(
            bob.lifecycle.active_session_id(&alice_id).as_ref(),
            Some(&held)
        );
        assert_eq!(bob.lifecycle.previous_state_count(&alice_id), 0);
        assert_eq!(
            (bob.otpk_count(), bob.kyber_one_time_prekey_count()),
            (classic_count, kyber_count)
        );
        assert_eq!(bob.decrypt_bytes_for(&alice_id, &late).unwrap(), b"late");

        let (_, plaintext) = bob.receiving_from_certificate(&cert, &reinit).unwrap();
        assert_eq!(plaintext, b"again");
        assert_eq!(
            (bob.otpk_count(), bob.kyber_one_time_prekey_count()),
            (classic_count - 1, kyber_count - 1)
        );
        assert_ne!(
            bob.lifecycle.active_session_id(&alice_id).as_ref(),
            Some(&held)
        );
        assert_eq!(bob.lifecycle.previous_state_count(&alice_id), 1);
    }

    /// A handshake that does not open leaves the session Bob holds exactly as it was; the queue
    /// goes, and the platform is told which carriers were tried.
    ///
    /// Mutation: drop the `put_back_session` on a failed attempt — this reddens.
    #[test]
    fn an_attempt_that_opens_nothing_keeps_the_session_it_found() {
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut bob);
        let (x3dh, kyber) = bundle_of(&mut bob, false);
        alice
            .init_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        let msg0 = alice.encrypt_bytes_for(&bob_id, b"first").unwrap();
        respond(&mut bob, &alice, &alice_id, &msg0).unwrap();
        let before = bob.get_session_health(&alice_id).unwrap().session_id;

        // Alice reopens; her handshake arrives damaged in the KEM ciphertext, so no state decrypts
        // it and it cannot open a new one either.
        let (x3dh, kyber) = bundle_of(&mut bob, false);
        alice
            .reopen_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        let mut reinit = alice.encrypt_bytes_for(&bob_id, b"again").unwrap();
        reinit[crate::wire_payload::HEADER_SIZE + 10] ^= 0x01;
        deliver_sealed(
            &mut bob,
            &alice_id,
            certificate(&server, &alice),
            "m-reinit",
            reinit,
        );
        assert_eq!(bob.router.pending_messages(&alice_id).len(), 1);

        let opened = bob.open_receiving(&alice_id);
        assert!(opened.opened_device.is_none());
        assert_eq!(opened.tried_message_ids, vec!["m-reinit".to_string()]);
        assert_eq!(
            bob.get_session_health(&alice_id).unwrap().session_id,
            before,
            "the held session is untouched"
        );
        assert_eq!(bob.lifecycle.previous_state_count(&alice_id), 0);
        assert!(bob.router.pending_messages(&alice_id).is_empty());
    }

    /// The first message coming round again — the platform replaying it, or a stream replayed
    /// below its cursor — is a duplicate: its key is spent. Read as a failure it would open a new
    /// state from its own header or tear the session down.
    ///
    /// Mutation: drop the `MESSAGE_KEY_CONSUMED` arm from the router — this reddens.
    #[test]
    fn the_first_message_coming_round_again_is_a_duplicate() {
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut bob);
        let (x3dh, kyber) = bundle_of(&mut bob, true);
        alice
            .init_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        let m0 = alice.encrypt_bytes_for(&bob_id, b"first").unwrap();
        let m1 = alice.encrypt_bytes_for(&bob_id, b"second").unwrap();
        receive(&mut bob, &alice, &alice_id, &server, "m0", m0.clone());
        let session = bob.lifecycle.active_session_id(&alice_id).unwrap();

        let again = receive(&mut bob, &alice, &alice_id, &server, "m0-copy", m0);
        assert!(
            again.iter().any(
                |a| matches!(a, Action::DuplicateDropped { message_id } if message_id == "m0-copy")
            ),
            "{again:?}"
        );
        assert!(!reports_unreadable(&again));
        assert!(
            !again
                .iter()
                .any(|a| matches!(a, Action::OpenReceiving { .. })),
            "{again:?}"
        );
        assert_eq!(bob.lifecycle.active_session_id(&alice_id).unwrap(), session);

        let next = receive(&mut bob, &alice, &alice_id, &server, "m1", m1);
        assert_eq!(
            decrypted(&next),
            vec![("m1".to_string(), b"second".to_vec())]
        );
    }

    /// The peer's own init counts as in flight only while it is fresh — an unopenable handshake
    /// must stop answering "in flight" (2026-09-04 18:08).
    #[test]
    fn a_queued_handshake_is_in_flight_only_while_fresh() {
        let clock = Arc::new(crate::orchestration::clock::MockClock::new(1_000));
        let (mut alice, alice_id) = named_device();
        let mut bob = Orchestrator::new_with_clock(
            ClassicClient::<ClassicSuiteProvider>::new().unwrap(),
            "pending".to_string(),
            clock.clone(),
        );
        bob.lifecycle
            .client
            .key_manager_mut()
            .ensure_hybrid_signature_key()
            .unwrap();
        bob.begin_kyber_spk_rotation().unwrap();
        assert!(bob.commit_kyber_spk_rotation());
        let bob_id = crate::device_id::derive_device_id(
            &bob.get_registration_bundle_fields()
                .unwrap()
                .identity_public,
        );
        bob.set_my_user_id(bob_id.clone());
        let (x3dh, kyber) = bundle_of(&mut bob, false);
        alice
            .init_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        deliver(
            &mut bob,
            &alice_id,
            "m0",
            alice.encrypt_bytes_for(&bob_id, b"hi").unwrap(),
            0,
        );

        assert!(bob.peer_handshake_held(std::slice::from_ref(&alice_id)));
        assert!(!bob.peer_handshake_held(&["someone-else".to_string()]));
        clock.set_ms(1_000 + crate::orchestration::message_router::PEER_INIT_FRESH_MS + 1);
        assert!(
            !bob.peer_handshake_held(&[alice_id]),
            "stale is not in flight"
        );
    }

    /// A redelivery of a message that waits is not a second carrier.
    #[test]
    fn a_redelivered_first_message_queues_once() {
        let (mut alice, alice_id) = named_device();
        let (mut bob, bob_id) = named_device();
        let (x3dh, kyber) = bundle_of(&mut bob, false);
        alice
            .init_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        let msg0 = alice.encrypt_bytes_for(&bob_id, b"first").unwrap();
        deliver(&mut bob, &alice_id, "m0", msg0.clone(), 0);
        deliver(&mut bob, &alice_id, "m0", msg0, 0);
        assert_eq!(bob.router.pending_messages(&alice_id).len(), 1);
    }

    // ── SPK rotation epoch, per device (TODO 176) ───────────────────────────────────

    /// A bundle whose SPK rotation epoch goes back behind what this device admitted from the
    /// same peer device is a replay and opens nothing; equal or higher opens, 0 claims nothing,
    /// and another device of the peer is counted on its own.
    ///
    /// Mutation: drop the `spk_epoch_regression` check at the top of `init_session_with_bundle`
    /// — the epoch-4 reopen succeeds.
    #[test]
    fn a_bundle_whose_spk_epoch_went_backwards_is_refused_per_device() {
        let (mut alice, _) = named_device();
        let (mut bob, bob_id) = named_device();
        let (mut carol, carol_id) = named_device();
        let bundle = |peer: &mut Orchestrator, epoch: u32| {
            let (mut x3dh, kyber) = bundle_of(peer, true);
            x3dh.spk_rotation_epoch = epoch;
            (x3dh, kyber)
        };

        let (x3dh, kyber) = bundle(&mut bob, 5);
        alice
            .init_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        assert_eq!(alice.lifecycle.known_spk_epoch(&bob_id), Some(5));

        let (x3dh, kyber) = bundle(&mut bob, 4);
        let err = alice
            .reopen_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap_err();
        assert!(
            err.to_string()
                .starts_with(crate::orchestration::SPK_EPOCH_REGRESSED),
            "{err}"
        );
        assert!(alice.has_active_session(&bob_id), "the held session stays");
        assert_eq!(
            alice.spk_epoch_regression(&bob_id, 4),
            Some(crate::orchestration::SpkEpochRegressed {
                received: 4,
                known: 5
            })
        );

        for epoch in [5, 0, 7] {
            let (x3dh, kyber) = bundle(&mut bob, epoch);
            alice
                .reopen_session_with_bundle(&bob_id, x3dh, kyber, false)
                .unwrap_or_else(|e| panic!("epoch {epoch}: {e}"));
        }
        assert_eq!(
            alice.lifecycle.known_spk_epoch(&bob_id),
            Some(7),
            "0 lowers nothing"
        );

        let (x3dh, kyber) = bundle(&mut carol, 1);
        alice
            .init_session_with_bundle(&carol_id, x3dh, kyber, false)
            .expect("another device of the peer has its own counter");
    }

    /// The counter is state about the peer device: it survives a restart and a session reset,
    /// and leaves with the contact.
    ///
    /// Mutation: drop `spk_epochs` from the orchestrator-state export — the restarted device
    /// admits epoch 4.
    #[test]
    fn the_known_spk_epoch_survives_a_restart_and_a_reset_and_leaves_with_the_contact() {
        let (mut alice, _) = named_device();
        let (mut bob, bob_id) = named_device();
        let (mut x3dh, kyber) = bundle_of(&mut bob, true);
        x3dh.spk_rotation_epoch = 5;
        alice
            .init_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();

        let state = alice.export_orchestrator_state_cfe().unwrap();
        let (mut restarted, _) = named_device();
        restarted.import_orchestrator_state_cfe(&state).unwrap();
        assert_eq!(restarted.lifecycle.known_spk_epoch(&bob_id), Some(5));

        assert!(alice.remove_session_by_contact(&bob_id));
        assert!(
            alice.spk_epoch_regression(&bob_id, 4).is_some(),
            "a reset keeps it"
        );

        alice.forget_contact_state(&bob_id);
        assert_eq!(alice.lifecycle.known_spk_epoch(&bob_id), None);
        assert!(alice.spk_epoch_regression(&bob_id, 4).is_none());
    }

    // ── The surface the platforms call (TODO 302, tier 2) ─────────────────────
    //
    // Thin over the key manager and the lifecycle, and called only through UniFFI, so nothing in
    // the core went through them: a wrapper that returned nothing passed every test.

    fn sends(actions: &[Action]) -> Vec<(&str, &str, &[u8], u8)> {
        actions
            .iter()
            .filter_map(|a| match a {
                Action::SendEncryptedMessage {
                    to,
                    payload,
                    message_id,
                    content_type,
                } => Some((
                    to.as_str(),
                    message_id.as_str(),
                    payload.as_slice(),
                    *content_type,
                )),
                _ => None,
            })
            .collect()
    }

    /// The send path of every client: the advanced state is saved, then the message goes, and it
    /// reads on the other side. Mutation: `handle_outgoing_message` or `save_then_send` answers
    /// with nothing, or the save goes after the send.
    #[test]
    fn an_outgoing_message_is_saved_then_sent_and_reads() {
        let (mut alice, mut bob) = (device("alice"), device("bob"));
        open(&mut alice, &mut bob, false);
        let actions = alice.handle_event(IncomingEvent::OutgoingMessage {
            contact_id: "bob".to_string(),
            message_id: "m1".to_string(),
            plaintext: b"hello".to_vec(),
            content_type: 0,
        });
        assert_eq!(actions.len(), 2, "{actions:?}");
        assert!(
            saves_the_record(&actions[..1], "bob"),
            "the save comes first"
        );
        let Action::SaveToSecureStore { data, .. } = &actions[0] else {
            unreachable!()
        };
        assert_eq!(
            data.expose(),
            alice.export_session_cfe("bob").unwrap().as_slice()
        );
        let sent = sends(&actions);
        assert_eq!(sent.len(), 1);
        let (to, id, payload, ct) = sent[0];
        assert_eq!((to, id, ct), ("bob", "m1", 0));
        assert_eq!(
            respond(&mut bob, &alice, "alice", payload).unwrap(),
            b"hello"
        );
    }

    /// A call signal goes the same way, named as one. Mutation: `handle_outgoing_call_signal`
    /// answers with nothing.
    #[test]
    fn an_outgoing_call_signal_is_saved_then_sent_as_a_call_signal() {
        let (mut alice, mut bob) = (device("alice"), device("bob"));
        open(&mut alice, &mut bob, false);
        let actions = alice.handle_event(IncomingEvent::OutgoingCallSignal {
            contact_id: "bob".to_string(),
            message_id: "c1".to_string(),
            proto_bytes: vec![1, 2, 3],
        });
        assert_eq!(actions.len(), 2, "{actions:?}");
        assert!(saves_the_record(&actions[..1], "bob"));
        let sent = sends(&actions);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].3, crate::knst::CONTENT_TYPE_CALL_SIGNAL);
        assert_eq!(
            respond(&mut bob, &alice, "alice", sent[0].2).unwrap(),
            vec![1, 2, 3]
        );
    }

    /// After a restart a message the cache does not know waits for the platform's store. Not
    /// there: it is read, and the coordination state is saved, since the ack is in it. There: it
    /// is a duplicate, and nothing is saved. Mutation: `handle_ack_db_result` answers with
    /// nothing; `decision_mutates_coordination_state` answers always or never;
    /// `orchestrator_state_action` builds no save.
    #[test]
    fn after_a_restart_the_platforms_ack_store_decides() {
        let (mut alice, mut bob) = (device("alice"), device("bob"));
        open(&mut alice, &mut bob, false);
        let first = alice.encrypt_bytes_for("bob", b"first").unwrap();
        respond(&mut bob, &alice, "alice", &first).unwrap();
        let blob = bob.export_orchestrator_state_cfe().unwrap();
        bob.import_orchestrator_state_cfe(&blob).unwrap();

        let saves_state = |actions: &[Action]| {
            actions.iter().any(|a| {
                matches!(
                    a,
                    Action::SaveToSecureStore {
                        slot: SecureStoreSlot::OrchestratorState,
                        ..
                    }
                )
            })
        };
        for (id, text) in [("m2", &b"second"[..]), ("m3", &b"third"[..])] {
            let wire = alice.encrypt_bytes_for("bob", text).unwrap();
            let asked = deliver(&mut bob, "alice", id, wire, 0);
            assert!(
                matches!(&asked[..], [Action::CheckAckInDb { message_id }] if message_id == id),
                "{asked:?}"
            );
        }
        let read = bob.handle_event(IncomingEvent::AckDbResult {
            message_id: "m2".to_string(),
            is_processed: false,
        });
        assert_eq!(
            decrypted(&read),
            vec![("m2".to_string(), b"second".to_vec())]
        );
        assert!(saves_state(&read), "{read:?}");
        assert!(
            matches!(read.first(), Some(Action::PersistAck { message_id, .. }) if message_id == "m2"),
            "the resumed read persists its ACK before the other effects: {read:?}"
        );
        assert!(matches!(
            bob.ack_is_processed("m2"),
            crate::orchestration::AckCheckResult::InCache
        ));
        // The platform's view of the counts is the lifecycle's. Mutation: `reorder_stats`
        // returns the default.
        assert!(bob.reorder_stats().decrypted > 0);

        let dup = bob.handle_event(IncomingEvent::AckDbResult {
            message_id: "m3".to_string(),
            is_processed: true,
        });
        assert!(
            dup.iter().any(
                |a| matches!(a, Action::DuplicateDropped { message_id } if message_id == "m3")
            )
        );
        assert!(!saves_state(&dup), "{dup:?}");
        assert!(
            !dup.iter().any(|a| matches!(a, Action::PersistAck { .. })),
            "a durable duplicate must not be persisted again: {dup:?}"
        );
    }

    /// Retiring saves the record, which now holds the retired state; with no current state there
    /// is nothing to save. Mutation: `retire_session` answers with nothing.
    #[test]
    fn retiring_a_session_saves_its_record() {
        let (mut alice, mut bob) = (device("alice"), device("bob"));
        open(&mut alice, &mut bob, false);
        let actions = alice.retire_session("bob");
        assert_eq!(actions.len(), 1);
        assert!(saves_the_record(&actions, "bob"));
        let Action::SaveToSecureStore { data, .. } = &actions[0] else {
            unreachable!()
        };
        assert_eq!(
            data.expose(),
            alice.export_session_cfe("bob").unwrap().as_slice()
        );
        assert!(alice.retire_session("nobody").is_empty());
    }

    /// The ack the platform persists, once. Mutation: `ack_mark_processed` answers with nothing.
    #[test]
    fn a_processed_message_is_persisted_once() {
        let mut o = device("alice");
        let first = o.ack_mark_processed("m1");
        assert!(
            matches!(&first[..], [Action::PersistAck { message_id, .. }] if message_id == "m1")
        );
        assert!(o.ack_mark_processed("m1").is_empty());
    }

    /// The one-time prekeys come back after a restart as they were: the same keys and the same
    /// next id, so a first message that names one still opens. Mutation: `export_otpks_cfe`
    /// returns a constant; `import_otpks_cfe` imports nothing.
    #[test]
    fn one_time_prekeys_survive_a_restart() {
        let mut alice = device("alice");
        alice.generate_otpks(3).unwrap();
        let keys = alice.export_private_keys_cfe().unwrap();
        let otpks = alice.export_otpks_cfe().unwrap();

        let decoded = crate::cfe::decode_as::<crate::cfe::CfePrivateKeysV1>(
            &keys,
            crate::cfe::CfeMessageType::PrivateKeys,
        )
        .unwrap();
        let mut restored = Orchestrator::new(
            ClassicClient::<ClassicSuiteProvider>::from_private_keys_cfe(decoded).unwrap(),
            "alice".to_string(),
        );
        let fresh = restored.otpk_count();
        restored.import_otpks_cfe(&otpks).unwrap();
        assert_eq!(restored.otpk_count(), alice.otpk_count());
        assert_ne!(restored.otpk_count(), fresh);
        // The export walks a map, so the records come in no fixed order: compare them by id.
        let bundle = |bytes: &[u8]| {
            let mut b = crate::cfe::decode_as::<crate::cfe::CfeOtpkBundleV1>(
                bytes,
                crate::cfe::CfeMessageType::OtpkBundle,
            )
            .unwrap();
            b.records.sort_by_key(|r| r.id);
            b
        };
        let (before, after) = (
            bundle(&otpks),
            bundle(&restored.export_otpks_cfe().unwrap()),
        );
        assert_eq!(before.records.len(), 3);
        assert_eq!(after.records, before.records);
        assert_eq!(after.next_id, before.next_id);
    }

    /// The counts the platform tops the server up by. Mutation: `otpk_count`,
    /// `prune_otpks_below` or `prekeys_available` returns a constant.
    #[test]
    fn the_prekey_counts_follow_the_keys() {
        let mut o = device("alice");
        let base = o.otpk_count();
        let generated = o.generate_otpks(4).unwrap();
        assert_eq!(generated.len(), 4);
        let snapshot = |o: &Orchestrator| {
            let bytes = crate::crypto::SecretBytes::new(o.export_otpks_cfe().unwrap());
            crate::cfe::decode_as::<crate::cfe::CfeOtpkBundleV1>(
                bytes.expose(),
                crate::cfe::CfeMessageType::OtpkBundle,
            )
            .unwrap()
        };
        let before = snapshot(&o);
        assert_eq!(o.otpk_count(), base + 4);
        let cutoff = generated[2].0;
        assert_eq!(o.prune_otpks_below(cutoff), base + 2);
        assert_eq!(o.otpk_count(), 2);
        assert_eq!(o.prune_otpks_below(cutoff), 0);
        let after = snapshot(&o);
        let mut kept: Vec<_> = after
            .records
            .iter()
            .map(|r| (r.id, r.pub_key.as_ref()))
            .collect();
        kept.sort_by_key(|&(id, _)| id);
        assert_eq!(
            kept,
            vec![
                (cutoff, generated[2].1.as_slice()),
                (generated[3].0, generated[3].1.as_slice())
            ]
        );
        assert_eq!(
            after.next_id, before.next_id,
            "pruning must not rewind the ID cursor"
        );
        assert_eq!(o.generate_otpks(1).unwrap()[0].0, before.next_id);

        assert_eq!(o.prekeys_available(), 1, "the current SPK alone");
        o.rotate_spk().unwrap();
        assert_eq!(o.prekeys_available(), 2, "the old SPK is kept");
    }

    /// A rotation that did not upload is rolled back: the SPK served stays the old one and there
    /// is nothing left to commit. Mutation: `rollback_kyber_spk_rotation` does nothing.
    #[test]
    fn a_rolled_back_kyber_rotation_leaves_the_old_spk() {
        let mut o = device("alice");
        let served = o.current_kyber_spk_upload().unwrap().unwrap().key_id;
        let pending = o.begin_kyber_spk_rotation().unwrap();
        assert_ne!(pending.key_id, served);
        assert_eq!(
            o.current_kyber_spk_upload().unwrap().unwrap().key_id,
            served,
            "begin must not publish the pending key"
        );
        let repeated = o.begin_kyber_spk_rotation().unwrap();
        assert_eq!(
            repeated.key_id, pending.key_id,
            "begin reuses a pending key"
        );
        assert_eq!(repeated.public_key, pending.public_key);
        o.rollback_kyber_spk_rotation();
        assert!(!o.commit_kyber_spk_rotation(), "nothing pending");
        assert_eq!(
            o.current_kyber_spk_upload().unwrap().unwrap().key_id,
            served
        );

        let next = o.begin_kyber_spk_rotation().unwrap();
        assert!(
            next.key_id > pending.key_id,
            "rollback does not reuse an ID"
        );
        assert!(o.commit_kyber_spk_rotation());
        assert!(
            !o.commit_kyber_spk_rotation(),
            "commit consumes the pending key"
        );
        let current = o.current_kyber_spk_upload().unwrap().unwrap();
        assert_eq!(current.key_id, next.key_id);
        assert_eq!(current.public_key, next.public_key);
        assert_eq!(current.created_at, next.created_at);
    }

    /// A history transfer names the Kyber prekey the device serves now. Mutation: the
    /// orchestrator's `current_kyber_key_id` → `Ok(1)`.
    #[test]
    fn a_history_transfer_names_the_kyber_prekey_served_now() {
        use crate::history::session::DeviceKeys;
        let mut o = device("alice");
        let pending = o.begin_kyber_spk_rotation().unwrap();
        assert!(o.commit_kyber_spk_rotation());
        assert_ne!(pending.key_id, 1, "a rotated id, not the first");
        assert_eq!(DeviceKeys::current_kyber_key_id(&o), Ok(pending.key_id));
    }

    /// What `rotate_spk` returns is what the bundle now serves, signed over the X3DH message.
    /// Mutation: `rotate_spk` returns a constant.
    #[test]
    fn a_rotated_spk_is_the_one_the_bundle_serves() {
        let mut o = device("alice");
        let old = o.get_registration_bundle_fields().unwrap();
        let (id, public, signature) = o.rotate_spk().unwrap();
        let bundle = o.get_registration_bundle_fields().unwrap();
        assert_ne!(public, old.signed_prekey_public);
        assert_eq!(public, bundle.signed_prekey_public);
        assert_eq!(signature, bundle.signature);
        assert_eq!(
            Some(id),
            o.lifecycle.client.key_manager().current_signed_prekey_id()
        );
        assert!(id > 1, "a new id, not the first");
    }

    /// The hybrid prekey signature verifies under this device's hybrid key, and an imported
    /// hybrid key replaces it. Mutation: `sign_hybrid_prekey` returns a constant;
    /// `import_hybrid_signature_private_key` imports nothing.
    #[test]
    fn the_hybrid_key_signs_prekeys_and_an_imported_one_replaces_it() {
        use crate::crypto::suites::hybrid::HybridSuiteProvider;
        let mut o = Orchestrator::new(
            ClassicClient::<ClassicSuiteProvider>::new().unwrap(),
            "alice".into(),
        );
        assert!(o.hybrid_signature_public_key().is_none());
        let prekey = [0x5a; 32];
        let sig = o.sign_hybrid_prekey(0x01, &prekey).unwrap();
        let public = o.hybrid_signature_public_key().unwrap();
        let message = Orchestrator::build_x3dh_sign_message(0x01, &prekey);
        assert!(HybridSuiteProvider::verify(&public, &message, &sig).is_ok());

        let replacement = crate::crypto::SecretBytes::new(another_hybrid_key());
        let expected = HybridSuiteProvider::from_signature_private_to_public(&replacement).unwrap();
        o.import_hybrid_signature_private_key(replacement.expose().to_vec())
            .unwrap();
        assert_ne!(expected, public);
        assert_eq!(o.hybrid_signature_public_key().as_ref(), Some(&expected));
        assert!(
            o.import_hybrid_signature_private_key(vec![0; 1]).is_err(),
            "malformed import must be refused"
        );
        assert_eq!(o.hybrid_signature_public_key().as_ref(), Some(&expected));
        let sig = o.sign_hybrid_prekey(0x01, &prekey).unwrap();
        assert!(
            HybridSuiteProvider::verify(&expected, &message, &sig).is_ok(),
            "signing must use the imported key"
        );
    }

    /// Ten minutes between sweeps after the first; the timer tests count from the constant.
    /// Mutation: any change to the product.
    #[test]
    fn the_gc_sweep_runs_every_ten_minutes() {
        assert_eq!(GC_SWEEP_INTERVAL_MS, 600_000);
    }

    /// Both public paths produce the same canonical message. Mutation: return a constant.
    #[test]
    fn the_x3dh_sign_message_preserves_the_key_manager_api() {
        assert_eq!(
            Orchestrator::build_x3dh_sign_message(0x01, &[7; 32]),
            KeyManager::<ClassicSuiteProvider>::build_x3dh_sign_message(0x01, &[7; 32])
        );
    }

    /// The keys a device shows for linking, as the platform would pass them.
    fn link_keys(o: &Orchestrator) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
        let bundle = o.get_registration_bundle_fields().unwrap();
        let hybrid = o.hybrid_signature_public_key().unwrap();
        let bind = Orchestrator::build_hybrid_identity_bind_message(&hybrid);
        let binding = o.sign_with_device_key(&bind).unwrap();
        (
            bundle.identity_public,
            bundle.verifying_key,
            hybrid,
            binding,
        )
    }

    /// Linking through the orchestrator: the old device vouches for the new one, and a third
    /// device that trusts the old one finds the new one vouched for. The new device's answer to
    /// the QR secret is the proof over its own keys. Mutation: `issue_device_certificate`,
    /// `device_link_key_proof` or `judge_peer_devices` returns a constant.
    #[test]
    fn a_linked_device_is_vouched_for_by_the_device_that_linked_it() {
        use crate::crypto::device_certificate::{
            CertError, DeviceCertificate, DeviceKeys, DeviceVerdict, LinkEvidence, OfferedDevice,
            link_key_proof,
        };
        use crate::orchestration::clock::MockClock;

        let issued_at_ms = 1_700_000_123_456;
        let mut old = Orchestrator::new_with_clock(
            ClassicClient::<ClassicSuiteProvider>::new().unwrap(),
            "old".into(),
            Arc::new(MockClock::new(issued_at_ms)),
        );
        let (new, carol) = (device("new"), device("carol"));
        let (identity, verifying, hybrid, binding) = link_keys(&new);
        let subject = DeviceKeys {
            identity_public: &identity,
            verifying_key: &verifying,
            hybrid_public: &hybrid,
            hybrid_binding: &binding,
        };

        let secret = [3u8; 32];
        let proof = new.device_link_key_proof(&secret).unwrap();
        assert_eq!(proof, link_key_proof(&secret, &identity, &hybrid).unwrap());
        let evidence = LinkEvidence::QrSecret {
            secret: &secret,
            proof: &proof,
        };
        assert_eq!(
            old.device_link_key_proof(&secret),
            Err(CertError::KeysMalformed)
        );
        assert_eq!(
            old.issue_device_certificate(&subject, &evidence),
            Err(CertError::SigningFailed)
        );
        old.ensure_hybrid_signature_key().unwrap();

        let wrong_evidence = LinkEvidence::QrSecret {
            secret: &[4u8; 32],
            proof: &proof,
        };
        assert_eq!(
            old.issue_device_certificate(&subject, &wrong_evidence),
            Err(CertError::EvidenceMismatch)
        );
        let certificate = old.issue_device_certificate(&subject, &evidence).unwrap();
        assert_eq!(
            DeviceCertificate::decode(&certificate).unwrap().issued_at,
            issued_at_ms / 1_000,
            "the certificate uses the orchestrator's clock in seconds"
        );

        let (o_identity, o_verifying, o_hybrid, o_binding) = link_keys(&old);
        let old_id = crate::device_id::derive_device_id(&o_identity);
        let new_id = crate::device_id::derive_device_id(&identity);
        let offered = [
            OfferedDevice {
                device_id: &old_id,
                keys: DeviceKeys {
                    identity_public: &o_identity,
                    verifying_key: &o_verifying,
                    hybrid_public: &o_hybrid,
                    hybrid_binding: &o_binding,
                },
                certificate: None,
            },
            OfferedDevice {
                device_id: &new_id,
                keys: subject,
                certificate: Some(&certificate),
            },
        ];
        let verdicts = carol.judge_peer_devices(std::slice::from_ref(&old_id), &offered);
        assert_eq!(verdicts.len(), 2, "{verdicts:?}");
        assert_eq!(verdicts[1], DeviceVerdict::Vouched { by: old_id.clone() });
    }

    /// A delegation counts only when a root this build trusts signed it. Mutation:
    /// `admit_server_delegations` returns a constant.
    #[test]
    fn only_delegations_a_trusted_root_signed_are_admitted() {
        use crate::crypto::server_trust::{Purpose, ServerKeyRing, issue_delegation};
        use crate::crypto::suites::hybrid::hybrid_signature_keypair_from_seeds;
        let (root_sk, root_pk) = hybrid_signature_keypair_from_seeds(&[1; 32], &[2; 32]);
        let (_, server_pk) = hybrid_signature_keypair_from_seeds(&[10; 32], &[11; 32]);
        let mut o = device("alice");
        o.server_trust.ring = ServerKeyRing::new(vec![root_pk]);
        let now = o.clock.now_secs() as i64;
        let good = issue_delegation(
            &root_sk,
            Purpose::SenderCert,
            now - 60,
            now + 86_400,
            &server_pk,
        )
        .unwrap()
        .encode();
        assert_eq!(o.admit_server_delegations(vec![vec![0; 8]]), 0);
        assert_eq!(o.admit_server_delegations(vec![good, vec![0; 8]]), 1);
    }
}
