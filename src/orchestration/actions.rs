//! Action — платформенная операция, которую Rust-ядро просит выполнить Swift/Kotlin.
//!
//! Rust принимает события, вычисляет решения и возвращает `Vec<Action>`.
//! Платформенный слой исполняет каждое действие и при необходимости передаёт
//! результат обратно через `IncomingEvent`.

use super::session_bundle::SessionBundle;

/// Which durable slot a `SaveToSecureStore` payload belongs in.
///
/// The core names *what* the bytes are; the platform names *where* they go. Until 2026-08-26 the
/// action carried a formatted string (`"session_<id>"`, `"archive_<id>"`, `"pq_deferred_<id>"`, …)
/// and the platform parsed it back apart — so the naming rule for a store the core does not own
/// was written six times: `session_key()` here, twice more inline in `orchestrator.rs`, once in
/// reverse in `handle_session_loaded`, and twice again on the iOS side, which stripped the prefix
/// only to rebuild the identical string two layers down. A rule written six times is a rule that
/// can change in five places and hold in the sixth.
///
/// A variant here is also the only way a new slot can be added: the platform's `switch` stops
/// compiling until it says what to do with it. The string form had an `else` branch that logged
/// "unhandled storage key" at debug level and returned success, which is where `kyber_session_state`
/// and `kyber_spk_<id>` have been landing.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum SecureStoreSlot {
    /// Double Ratchet state for one contact. Empty payload means delete.
    Session { contact_id: String },
    /// Orchestrator coordination state.
    OrchestratorState,
}

/// A decrypted message body, or the share of it one KNST frame carries. Checked by the core: an
/// index is inside its count, and `total` distinct parts in order are exactly `length` bytes.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MessagePart {
    /// A chat message (1) or an own device's copy (23), never a silent type: a part of a silent
    /// frame is dropped by the core (`knst::Reading::ControlInParts`).
    pub content_type: u8,
    /// The id the sender gave the message, the same in each of its parts; a dashed lowercase UUID.
    pub e2e_message_id: String,
    pub index: u16,
    /// 1 for a message sent whole, at most 256.
    pub total: u16,
    /// The whole message's length, the same in each of its parts.
    pub length: u32,
    /// Without trailing padding; the whole message when `total` is 1.
    pub body: Vec<u8>,
}

impl From<crate::knst::Frame<'_>> for MessagePart {
    fn from(frame: crate::knst::Frame<'_>) -> Self {
        Self {
            content_type: frame.content_type,
            e2e_message_id: crate::knst::message_id_string(&frame.message_id),
            index: frame.chunk_index,
            total: frame.total_chunks,
            length: frame.plaintext_length,
            body: frame.body.to_vec(),
        }
    }
}

/// What the envelope of an incoming message said and its plaintext does not. The platform gives it
/// with the message and gets it back with what the message became, whether that is at once, after a
/// wait for a session, or on a later launch: until 0.108 each client kept it beside the core's queue
/// by message id, and a message handed out after a restart had lost it.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EnvelopeFacts {
    /// The account the message is filed under. The core does not read it.
    pub account_id: String,
    /// When it was sent, as the envelope has it: seconds.
    pub sent_at: i64,
    /// Its place in the server's order, as the platform writes it; empty when it has none.
    pub order_key: String,
    /// A copy of what another device of ours sent (SENDER_SYNC).
    pub own_copy: bool,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum Action {
    /// Write this and remember `message_id` as processed, in one transaction, before any action
    /// after it: the next one gives out the session with this message's key spent, and from then on
    /// nothing can open the message again. `frame` is the plaintext as it came; `decrypted_actions`
    /// reads it once more when the platform did not get to it (todo 428).
    ///
    /// Never reaches the platform: the bindings carry it out (`uniffi_bindings::orchestrator::opened`).
    KeepOpened {
        contact_id: String,
        message_id: String,
        frame: crate::crypto::SecretBytes,
        envelope: EnvelopeFacts,
    },

    /// A message, or one part of a split one, decrypted and its KNST frame read: the platform
    /// reads no header. `message_id` is the envelope's.
    MessageDecrypted {
        contact_id: String,
        message_id: String,
        part: MessagePart,
        envelope: EnvelopeFacts,
    },

    /// A CALL_SIGNAL (12) control frame's body.
    /// Carries raw proto bytes — `WebRTCSignal` serialized with protobuf.
    /// Never saved to Core Data; routed directly to the platform call manager.
    CallSignalDecrypted {
        contact_id: String,
        message_id: String,
        /// Serialised `WebRTCSignal` protobuf bytes.
        proto_bytes: Vec<u8>,
        envelope: EnvelopeFacts,
    },

    /// A silent control frame other than a call signal, sent whole — delivery receipt, heartbeat,
    /// contact card, profile, read sync, the retired ping/ready, or one from the silent range this
    /// build does not know — named by `control`. `body` is the frame's body, without the header.
    /// Never a chat message: nothing to notify and nothing for the transcript; the platform handles
    /// the body by `control` and records the message processed. Before 0.107 it carried byte 5 as
    /// a number, and each client kept its own list of which numbers these were.
    ControlFrameDecrypted {
        contact_id: String,
        message_id: String,
        control: crate::knst::ControlType,
        body: Vec<u8>,
        envelope: EnvelopeFacts,
    },

    /// A message of a type this build does not know, below the silent range (`knst::Reading::Unsupported`):
    /// from a newer version, or from a peer that is wrong. Show the person that a message came which
    /// this version cannot show — one placeholder per `e2e_message_id`, which every part of a split
    /// message repeats — and record the message processed. The body is not handed over: nothing here
    /// can read it. Before 0.106 it was a `MessageDecrypted` and became a bubble of its bytes.
    UnsupportedMessage {
        contact_id: String,
        message_id: String,
        e2e_message_id: String,
        /// For the log.
        content_type: u8,
        envelope: EnvelopeFacts,
    },

    /// Open a new session with `contact_id` — a device — as INITIATOR, over the one held: fetch
    /// that device's bundle and answer with `IncomingEvent::SessionBundleFetched` (or
    /// `SessionBundleUnavailable`). The core reopens inside the event, keeps the held state as a
    /// previous one, and answers with the save, the drained queue and the end of the open.
    /// Nothing is sent for it: the handshake header rides on the next message to the device.
    ///
    /// Raised by the PQXDH v2 upgrade sweep (`Orchestrator::pq_upgrade_candidates`), and by
    /// `IncomingEvent::SessionNeeded` when a send of ours needs a session and none is held —
    /// then there is nothing to keep, and the answer opens the first state.
    OpenSession {
        contact_id: String,
    },

    /// The answer to `IncomingEvent::SessionNeeded` while an open with `contact_id` is already
    /// in flight in this run: do not send now and do not fetch a bundle. The send waits in the
    /// platform's outbox and goes once the platform has answered that open (`OpenSession` →
    /// `SessionBundleFetched` / `SessionBundleUnavailable`). A second open would spend another of
    /// the peer's one-time prekeys on a state that will not be used.
    OpenInFlight {
        contact_id: String,
    },

    /// The answer to `IncomingEvent::SessionNeeded` when a session with `contact_id` is held
    /// after all — an open finished between the platform's check and the event. Send now.
    SessionHeld {
        contact_id: String,
    },

    /// A session with `contact_id` was opened from a bundle past the signed-prekey age limit,
    /// because none was held and waiting for a rotation would not help
    /// (`stale_spk_plan::plan_stale_spk` → `OpenDegraded`; `decisions/stale-peer-reachability.md`).
    /// The platform marks it at risk until the device writes to us or a clean open replaces it.
    SessionOpenedAtRisk {
        contact_id: String,
    },

    /// A message arrived while session init for this contact was already in flight. It is
    /// **queued inside the core** (`pending_queues`) and drained on `SessionInitCompleted` —
    /// nothing is required of the platform, and nothing has been lost.
    ///
    /// Also formerly `return vec![]`. iOS read that as a drop and logged "holding the cursor
    /// for redelivery" over a message the core was safely holding.
    MessageQueuedPendingInit {
        contact_id: String,
        queued_count: u32,
    },

    // ── Persistence ───────────────────────────────────────────────────────────
    /// Write `data` into `slot`. An empty `data` is a delete sentinel for the slots whose doc
    /// says so.
    SaveToSecureStore {
        slot: SecureStoreSlot,
        /// Session state, key records, deferred PQ secrets: what goes here is secret, so it
        /// is `SecretBytes` — zeroed on drop, and a `{:?}` of the action prints its length.
        data: crate::crypto::SecretBytes,
    },
    /// Persist an ACK deduplication record across app restarts.
    /// The platform must store `(message_id, timestamp)` and load them back
    /// via `ack_mark_processed` on next launch to pre-populate the in-memory cache.
    PersistAck {
        message_id: String,
        timestamp: u64,
    },
    /// Request the platform to delete ACK records older than `cutoff_ts` (unix seconds).
    PruneAckStore {
        cutoff_ts: u64,
    },
    MarkMessageDelivered {
        message_id: String,
    },
    /// The routing verdict for a message already handled: in the ACK cache, confirmed processed
    /// by the platform's DB, or carrying a ratchet position whose key is already used
    /// (`MESSAGE_KEY_CONSUMED`). Terminal: record it as processed, advance past it.
    ///
    /// Before this the verdict was an empty list, and an empty list also means "no decision".
    /// The platform could not tell them apart — a duplicate it had answered "not processed"
    /// for (a control message after a restart has no transcript row) read as a message held
    /// for redelivery, and held the stream cursor on a message that would come back as the
    /// same duplicate every time.
    ///
    /// `recorded`: somebody remembered handling it. `false` is a key already used with no record of
    /// what it opened — the sign of a message lost between the two (todo 428), or the same payload
    /// under another envelope id. The writer must not be told it arrived.
    DuplicateDropped {
        message_id: String,
        recorded: bool,
    },
    /// The routing verdict for a message whose payload does not parse — garbage, or a suite this
    /// build no longer reads (suite 3 since 0.24). Decrypt uses the same parser, so it can never
    /// open, and there is no state in it a DECRYPTION_ERROR could name. Terminal: record it as
    /// processed, advance past it. Nothing is sent.
    ///
    /// Before this the only answer was a `NotifyError`, which is no routing decision: the iOS
    /// router logged "no routing decision … NOT acked" as an ERROR and wrote no processed record
    /// (2026-10-01, a suite-3 message from a device on an old build). It did not come back — the
    /// stream cursor had moved past it — so the cost was a false alarm and a missing record, not
    /// a redelivery loop.
    MalformedDropped {
        message_id: String,
    },

    // ── Network ───────────────────────────────────────────────────────────────
    /// A message waits for a session with `contact_id` and can open one: the platform calls
    /// `open_receiving(contact_id)`. Nothing is fetched — the key the session opens with comes from
    /// the message's sender certificate. It stays a round trip, rather than an open inside this
    /// event, because the platform's bookkeeping after an open (prekey replenishment, the
    /// handshake controls, the queued sends) still hangs off the open's answer.
    OpenReceiving {
        contact_id: String,
    },
    SendEncryptedMessage {
        to: String,
        payload: Vec<u8>,
        /// Server-assigned message UUID.
        message_id: String,
        /// Content-type discriminator (matches proto ContentType enum).
        /// 0 = regular E2EE message; 12 = CALL_SIGNAL.
        content_type: u8,
    },
    /// We could not read `message_id` from `contact_id`: send `payload` to that device as a
    /// DECRYPTION_ERROR (content type 28) envelope, sealed-sender, and acknowledge the message.
    ///
    /// `payload` is complete — the core built and sealed it to the writer's identity key. It names
    /// the unread message's ratchet key, so the writer can tell whether its current state is the
    /// one that failed (`decryption_error`). One per unread message; a redelivery of the same one
    /// is a duplicate by then and sends nothing.
    SendDecryptionError {
        contact_id: String,
        message_id: String,
        payload: Vec<u8>,
        /// `payload` is a session envelope (the unread message came in one): send it as the
        /// sealed inner's envelope, with no certificate. Otherwise it is the X25519 box.
        enveloped: bool,
    },

    /// The peer could not read what we sent on the current state with `contact_id`, and the state
    /// is retired (`SessionLifecycleManager::retire_current`). There is no current state until
    /// the next send opens one; what the peer still sends on the retired one decrypts.
    ///
    /// `without_one_time_prekey`: the peer does not hold the one-time prekey it would be given,
    /// so the next open should not use one.
    SessionRetired {
        contact_id: String,
        without_one_time_prekey: bool,
    },

    /// The peer could not read `message_id`: send it again to `contact_id`, as a new message on
    /// whatever state is current — after a `SessionRetired` in the same answer, that resend is what
    /// opens the new one. Asked once per message.
    ResendMessage {
        contact_id: String,
        message_id: String,
    },

    // ── UI ────────────────────────────────────────────────────────────────────
    NotifyNewMessage {
        chat_id: String,
        preview: String,
    },
    NotifySessionCreated {
        contact_id: String,
    },
    NotifyError {
        code: String,
        message: String,
    },

    /// Request platform to query its persistent ACK store for `message_id`.
    /// The platform must respond with `IncomingEvent::AckDbResult`.
    /// While the check is pending the message is held in a buffer and not ACK'd.
    CheckAckInDb {
        message_id: String,
    },

    // ── Scheduling ────────────────────────────────────────────────────────────
    ScheduleTimer {
        timer_id: String,
        delay_ms: u64,
    },
}

/// Event — входящее событие, поступающее в Rust-ядро от платформенного слоя.
///
/// Платформа вызывает `Orchestrator::handle_event(event)` после каждого I/O результата.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum IncomingEvent {
    MessageReceived {
        /// Server-assigned message UUID (used for ACK deduplication).
        message_id: String,
        from: String,
        /// The wire payload as it arrived. Everything the core routes on — the message number,
        /// the handshake header — is read from it here, never taken from a platform's copy of
        /// the parse (the event carried `msg_num`, `kem_ct` and `otpk_id` beside it until
        /// 2026-09-29; the core ignored two and used the third only when `data` did not parse,
        /// which is exactly when nothing could decrypt it).
        data: Vec<u8>,
        /// The sender certificate the envelope was sealed with, as unsealed and not yet checked.
        /// `None` for a message that was not sealed. The only thing a first message can open a
        /// session from — see `SenderCertificate::identity_for_opening`.
        #[serde(default)]
        sender_certificate: Option<Box<crate::crypto::sealed_sender::SenderCertificate>>,
        /// The session envelope the message arrived in: the session its tag matched
        /// (`OrchestratorCore::open_envelope`). Set instead of a certificate — the pair names the
        /// writer — and what a DECRYPTION_ERROR is sealed back along.
        #[serde(default)]
        envelope_session: Option<String>,
        #[serde(default)]
        envelope: EnvelopeFacts,
    },
    /// Platform-side outgoing regular message.
    /// Rust orchestrator encrypts `plaintext` bytes with the Double Ratchet session,
    /// packs a WirePayload (including PQXDH KEM ciphertext for msgNum=0, sourced
    /// internally from `pq_manager`), and returns `Action::SendEncryptedMessage`.
    OutgoingMessage {
        /// Contact (peer) user ID.
        contact_id: String,
        /// Platform-generated message UUID for deduplication / ACK tracking.
        message_id: String,
        /// The plaintext to encrypt: one KNST frame. A receiver drops anything else.
        plaintext: Vec<u8>,
        /// Content-type discriminator (matches proto ContentType enum).
        /// 0 = regular E2EE message.
        content_type: u8,
    },
    /// Platform-side outgoing call signal.
    /// Rust orchestrator encrypts `proto_bytes` with the Double Ratchet session,
    /// packs a WirePayload, and returns `Action::SendEncryptedMessage`.
    OutgoingCallSignal {
        /// Contact (peer) user ID.
        contact_id: String,
        /// Platform-generated message UUID for deduplication / ACK tracking.
        message_id: String,
        /// The plaintext to encrypt: a whole KNST frame of type 12 around the `WebRTCSignal`.
        proto_bytes: Vec<u8>,
    },
    SessionInitCompleted {
        contact_id: String,
        /// CFE binary session bytes. May be empty if the session is already in the
        /// orchestrator (e.g. immediately after `initReceivingSession`).
        session_data: Vec<u8>,
    },
    AckReceived {
        message_id: String,
    },
    /// The answer to `Action::OpenSession`: the bundle of that one device. The core reopens from
    /// it and answers with everything that follows — the save of the record, the messages queued
    /// behind the open, the end of the open. `Err` is a bundle the FFI boundary already refused
    /// (stale, malformed), handled as any refused reopen.
    ///
    /// Until 2026-09-28 the platform called `reopen_session` itself, which returns only an id: the
    /// save, the queue and the end of the open had nobody to do them. iOS saved, Android did not,
    /// neither drained, and the open held its lock for the full TTL. This event replaced the JSON
    /// `KeyBundleFetched` → `InitSession` pair, which no platform answered.
    SessionBundleFetched {
        contact_id: String,
        /// Boxed: a parsed bundle is ~400 bytes and every other event is half that or less, so
        /// unboxed it set the size of each event moved through `handle_event`.
        bundle: Box<Result<SessionBundle, String>>,
    },
    /// The answer to `Action::OpenSession` when no bundle could be fetched (network, no such
    /// device on the server). Ends the open now rather than at its TTL; the held session stays.
    SessionBundleUnavailable {
        contact_id: String,
    },
    /// A send of ours needs a session with `contact_id` — a device — and the platform holds none.
    /// The core's machine answers once per open: `OpenSession` to the first send, `OpenInFlight`
    /// to every send while that open is in flight, `SessionHeld` if one was opened meanwhile.
    ///
    /// Until 0.77.0 a first send called `init_session` itself, past the machine: two sends at
    /// once both fetched a bundle, and the second `init_session` was refused (Android,
    /// 2026-11-12; `decisions/a-first-send-asks-the-machine-to-open.md`).
    SessionNeeded {
        contact_id: String,
    },
    NetworkReconnected,
    AppLaunched,
    TimerFired {
        timer_id: String,
    },
    /// Platform's response to `Action::CheckAckInDb`.
    /// If `is_processed` is `true`, the buffered message is discarded as a duplicate.
    /// If `false`, the message is re-routed as if freshly received.
    AckDbResult {
        message_id: String,
        is_processed: bool,
    },
    /// A DECRYPTION_ERROR (content type 28) arrived from `contact_id` — the device its sender
    /// certificate names. `payload` is the envelope's sealed box, opened here with our identity
    /// key. Answered with `SessionRetired` when the error is about our current state, and with
    /// nothing when it is stale.
    DecryptionErrorReceived {
        contact_id: String,
        payload: Vec<u8>,
        /// `payload` came out of a session envelope and is the error itself, not a box to open.
        #[serde(default)]
        opened: bool,
    },
    /// The platform received a heartbeat message from `contact_id`.
    /// The orchestrator should attempt to decrypt it — if nothing held decrypts it,
    /// the answer is the one any message gets (a receiving open or a decryption error).
    HeartbeatReceived {
        contact_id: String,
        message_id: String,
        /// Encrypted heartbeat payload (wire format, same as regular DR message). The message
        /// number is read from it, as for `MessageReceived`.
        data: Vec<u8>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_action_debug() {
        let a = Action::SaveToSecureStore {
            slot: SecureStoreSlot::Session {
                contact_id: "bob".to_string(),
            },
            data: vec![1, 2, 3].into(),
        };
        let s = format!("{:?}", a);
        assert!(s.contains("SaveToSecureStore"));
        // The slot names the contact; it does not name a place to put it.
        assert!(s.contains("bob"));
        assert!(
            !s.contains("session_bob"),
            "the core must not format a storage key: {s}"
        );
        assert!(
            !s.contains("[1, 2, 3]"),
            "the payload is secret; Debug must not print it: {s}"
        );
    }

    #[test]
    fn test_incoming_event_clone() {
        let ev = IncomingEvent::AckReceived {
            message_id: "abc-123".to_string(),
        };
        let ev2 = ev.clone();
        matches!(ev2, IncomingEvent::AckReceived { .. });
    }
}
