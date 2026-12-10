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
#[cfg(test)]
use crate::orchestration::actions::IncomingEvent;
use crate::orchestration::actions::{Action, SecureStoreSlot};
use crate::orchestration::clock::{Clock, system_clock};
#[cfg(test)]
use crate::orchestration::decryption_error::DecryptionError;
use crate::orchestration::decryption_error::DecryptionErrorHint;
use crate::orchestration::message_router::{IncomingMessage, MessageRouter, RoutingDecision};
use crate::orchestration::session_lifecycle::SessionLifecycleManager;
#[cfg(test)]
use crate::orchestration::session_machine::Effect as SessionEffect;
use crate::orchestration::session_machine::{Event as SessionEvent, SessionMachine};

mod session_opening;

mod device_keys;
mod events;

#[cfg(test)]
use events::{GC_SWEEP_INTERVAL_MS, decrypted_actions};

// Keep the existing public Rust import paths for the event payload types.
pub use super::session_bundle::{KyberBundleKeys, SessionBundle};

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
}

// ── Tests ─────────────────────────────────────────────────────────────────────

/// `NotifyError` code for a decrypt the ratchet refused. The message is the ratchet's own error.
pub const DECRYPT_FAILED: &str = "decrypt_failed";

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
