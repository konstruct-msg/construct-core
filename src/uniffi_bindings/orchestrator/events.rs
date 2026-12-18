use super::super::error::CryptoError;
use super::super::protocol::{BinaryKeyBundle, parse_fetched_bundle};
use super::super::sealed::SenderCertificate;

use super::OrchestratorCore;

pub use crate::knst::ControlType;
pub use crate::orchestration::{EnvelopeFacts, MessagePart};

// These are the UDL-exposed counterparts of the Rust-internal
// `orchestration::IncomingEvent` and `orchestration::Action` enums.
// They mirror every variant 1:1 so we can convert without heap allocations.

/// Typed platform event — UDL `[Enum] interface CfeIncomingEvent`.
pub enum CfeIncomingEvent {
    MessageReceived {
        message_id: String,
        from: String,
        data: Vec<u8>,
        sender_certificate: Option<SenderCertificate>,
        envelope_session: Option<String>,
        envelope: EnvelopeFacts,
    },
    OutgoingMessage {
        contact_id: String,
        message_id: String,
        plaintext: Vec<u8>,
        content_type: u8,
    },
    OutgoingCallSignal {
        contact_id: String,
        message_id: String,
        proto_bytes: Vec<u8>,
    },
    SessionInitCompleted {
        contact_id: String,
        session_data: Vec<u8>,
    },
    AckReceived {
        message_id: String,
    },
    /// The answer to `CfeAction::OpenSession`: the bundle of that one device.
    SessionBundleFetched {
        contact_id: String,
        bundle: BinaryKeyBundle,
    },
    /// The answer to `CfeAction::OpenSession` when no bundle could be fetched.
    SessionBundleUnavailable {
        contact_id: String,
    },
    /// A send of ours needs a session with this device and none is held. See
    /// `IncomingEvent::SessionNeeded`.
    SessionNeeded {
        contact_id: String,
    },
    NetworkReconnected,
    AppLaunched,
    TimerFired {
        timer_id: String,
    },
    /// Platform ACK DB lookup result — response to `CheckAckInDb` action.
    AckDbResult {
        message_id: String,
        is_processed: bool,
    },
    HeartbeatReceived {
        contact_id: String,
        message_id: String,
        data: Vec<u8>,
    },
    /// A DECRYPTION_ERROR (content type 28) arrived from `contact_id`; `payload` is its sealed box.
    DecryptionErrorReceived {
        contact_id: String,
        payload: Vec<u8>,
        opened: bool,
    },
}

impl CfeIncomingEvent {
    fn into_incoming_event(self) -> crate::orchestration::IncomingEvent {
        use crate::orchestration::IncomingEvent::*;
        match self {
            Self::MessageReceived {
                message_id,
                from,
                data,
                sender_certificate,
                envelope_session,
                envelope,
            } => MessageReceived {
                message_id,
                from,
                data,
                sender_certificate: sender_certificate.map(Box::new),
                envelope_session,
                envelope,
            },
            Self::OutgoingMessage {
                contact_id,
                message_id,
                plaintext,
                content_type,
            } => OutgoingMessage {
                contact_id,
                message_id,
                plaintext,
                content_type,
            },
            Self::OutgoingCallSignal {
                contact_id,
                message_id,
                proto_bytes,
            } => OutgoingCallSignal {
                contact_id,
                message_id,
                proto_bytes,
            },
            Self::SessionInitCompleted {
                contact_id,
                session_data,
            } => SessionInitCompleted {
                contact_id,
                session_data,
            },
            Self::AckReceived { message_id } => AckReceived { message_id },
            Self::SessionBundleFetched { contact_id, bundle } => SessionBundleFetched {
                contact_id,
                // Refused here or in the core, a bundle ends the same way: the handler's refusal.
                // A stale one is not refused here: whether it opens is the orchestrator's call.
                bundle: Box::new(parse_fetched_bundle(&bundle).map_err(|e| e.to_string())),
            },
            Self::SessionBundleUnavailable { contact_id } => {
                SessionBundleUnavailable { contact_id }
            }
            Self::SessionNeeded { contact_id } => SessionNeeded { contact_id },
            Self::NetworkReconnected => NetworkReconnected,
            Self::AppLaunched => AppLaunched,
            Self::TimerFired { timer_id } => TimerFired { timer_id },
            Self::AckDbResult {
                message_id,
                is_processed,
            } => AckDbResult {
                message_id,
                is_processed,
            },
            Self::HeartbeatReceived {
                contact_id,
                message_id,
                data,
            } => HeartbeatReceived {
                contact_id,
                message_id,
                data,
            },
            Self::DecryptionErrorReceived {
                contact_id,
                payload,
                opened,
            } => DecryptionErrorReceived {
                contact_id,
                payload,
                opened,
            },
        }
    }
}

/// Typed durable slot — UDL `[Enum] interface CfeSecureStoreSlot`.
///
/// Mirrors `orchestration::SecureStoreSlot`. The core says what the bytes are; the platform
/// decides where they live. See that type for why the string key it replaced was a defect.
pub enum CfeSecureStoreSlot {
    Session { contact_id: String },
    OrchestratorState,
}

impl From<crate::orchestration::SecureStoreSlot> for CfeSecureStoreSlot {
    fn from(slot: crate::orchestration::SecureStoreSlot) -> Self {
        use crate::orchestration::SecureStoreSlot as S;
        match slot {
            S::Session { contact_id } => Self::Session { contact_id },
            S::OrchestratorState => Self::OrchestratorState,
        }
    }
}

/// Typed platform action — UDL `[Enum] interface CfeAction`.
pub enum CfeAction {
    MessageDecrypted {
        contact_id: String,
        message_id: String,
        part: MessagePart,
        envelope: EnvelopeFacts,
    },
    SaveToSecureStore {
        slot: CfeSecureStoreSlot,
        data: Vec<u8>,
    },
    PersistAck {
        message_id: String,
        timestamp: u64,
    },
    PruneAckStore {
        cutoff_ts: u64,
    },
    MarkMessageDelivered {
        message_id: String,
    },
    DuplicateDropped {
        message_id: String,
        recorded: bool,
    },
    MalformedDropped {
        message_id: String,
    },
    OpenReceiving {
        contact_id: String,
    },
    SendEncryptedMessage {
        to: String,
        payload: Vec<u8>,
        message_id: String,
        content_type: u8,
    },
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
    ScheduleTimer {
        timer_id: String,
        delay_ms: u64,
    },
    CallSignalDecrypted {
        contact_id: String,
        message_id: String,
        proto_bytes: Vec<u8>,
        envelope: EnvelopeFacts,
    },
    ControlFrameDecrypted {
        contact_id: String,
        message_id: String,
        control: ControlType,
        body: Vec<u8>,
        envelope: EnvelopeFacts,
    },
    UnsupportedMessage {
        contact_id: String,
        message_id: String,
        e2e_message_id: String,
        content_type: u8,
        envelope: EnvelopeFacts,
    },
    /// Platform must query its persistent ACK store for `message_id`.
    CheckAckInDb {
        message_id: String,
    },
    /// Open a session with `contact_id` now, as INITIATOR, over the one held: `reopen_session`.
    /// Nothing is announced — the handshake header rides on the next message. The PQXDH v2
    /// upgrade sweep asks this for classical sessions, and `SessionNeeded` for a first send.
    OpenSession {
        contact_id: String,
    },
    /// See `Action::OpenInFlight`: an open with `contact_id` is in flight; the send waits for it.
    OpenInFlight {
        contact_id: String,
    },
    /// See `Action::SessionHeld`: a session with `contact_id` is held after all; send now.
    SessionHeld {
        contact_id: String,
    },
    /// See `Action::SessionOpenedAtRisk`: opened from a stale signed prekey; mark it at risk.
    SessionOpenedAtRisk {
        contact_id: String,
    },
    /// Message is queued inside the core behind an in-flight session init. Nothing lost,
    /// nothing required of the platform; it is drained when the init completes.
    MessageQueuedPendingInit {
        contact_id: String,
        queued_count: u32,
    },
    /// See `Action::SendDecryptionError`: send `payload` to `contact_id` as a DECRYPTION_ERROR
    /// (content type 28) envelope and acknowledge `message_id`.
    SendDecryptionError {
        contact_id: String,
        message_id: String,
        payload: Vec<u8>,
        enveloped: bool,
    },
    /// See `Action::SessionRetired`.
    SessionRetired {
        contact_id: String,
        without_one_time_prekey: bool,
    },
    /// See `Action::ResendMessage`.
    ResendMessage {
        contact_id: String,
        message_id: String,
    },
}

impl CfeAction {
    /// `None` for what the bindings carry out themselves.
    fn from_action(action: crate::orchestration::Action) -> Option<Self> {
        use crate::orchestration::Action::*;
        Some(match action {
            KeepOpened { .. } => return None,
            MessageDecrypted {
                contact_id,
                message_id,
                part,
                envelope,
            } => Self::MessageDecrypted {
                contact_id,
                message_id,
                part,
                envelope,
            },
            SaveToSecureStore { slot, data } => Self::SaveToSecureStore {
                slot: slot.into(),
                data: data.into_vec(),
            },
            PersistAck {
                message_id,
                timestamp,
            } => Self::PersistAck {
                message_id,
                timestamp,
            },
            PruneAckStore { cutoff_ts } => Self::PruneAckStore { cutoff_ts },
            MarkMessageDelivered { message_id } => Self::MarkMessageDelivered { message_id },
            DuplicateDropped {
                message_id,
                recorded,
            } => Self::DuplicateDropped {
                message_id,
                recorded,
            },
            MalformedDropped { message_id } => Self::MalformedDropped { message_id },
            OpenReceiving { contact_id } => Self::OpenReceiving { contact_id },
            SendEncryptedMessage {
                to,
                payload,
                message_id,
                content_type,
            } => Self::SendEncryptedMessage {
                to,
                payload,
                message_id,
                content_type,
            },
            SendDecryptionError {
                contact_id,
                message_id,
                payload,
                enveloped,
            } => Self::SendDecryptionError {
                contact_id,
                message_id,
                payload,
                enveloped,
            },
            SessionRetired {
                contact_id,
                without_one_time_prekey,
            } => Self::SessionRetired {
                contact_id,
                without_one_time_prekey,
            },
            ResendMessage {
                contact_id,
                message_id,
            } => Self::ResendMessage {
                contact_id,
                message_id,
            },
            NotifyNewMessage { chat_id, preview } => Self::NotifyNewMessage { chat_id, preview },
            NotifySessionCreated { contact_id } => Self::NotifySessionCreated { contact_id },
            NotifyError { code, message } => Self::NotifyError { code, message },
            ScheduleTimer { timer_id, delay_ms } => Self::ScheduleTimer { timer_id, delay_ms },
            CallSignalDecrypted {
                contact_id,
                message_id,
                proto_bytes,
                envelope,
            } => Self::CallSignalDecrypted {
                contact_id,
                message_id,
                proto_bytes,
                envelope,
            },
            ControlFrameDecrypted {
                contact_id,
                message_id,
                control,
                body,
                envelope,
            } => Self::ControlFrameDecrypted {
                contact_id,
                message_id,
                control,
                body,
                envelope,
            },
            UnsupportedMessage {
                contact_id,
                message_id,
                e2e_message_id,
                content_type,
                envelope,
            } => Self::UnsupportedMessage {
                contact_id,
                message_id,
                e2e_message_id,
                content_type,
                envelope,
            },
            CheckAckInDb { message_id } => Self::CheckAckInDb { message_id },
            OpenSession { contact_id } => Self::OpenSession { contact_id },
            OpenInFlight { contact_id } => Self::OpenInFlight { contact_id },
            SessionHeld { contact_id } => Self::SessionHeld { contact_id },
            SessionOpenedAtRisk { contact_id } => Self::SessionOpenedAtRisk { contact_id },
            MessageQueuedPendingInit {
                contact_id,
                queued_count,
            } => Self::MessageQueuedPendingInit {
                contact_id,
                queued_count,
            },
        })
    }
}

pub(super) fn for_platform(actions: Vec<crate::orchestration::Action>) -> Vec<CfeAction> {
    actions
        .into_iter()
        .filter_map(CfeAction::from_action)
        .collect()
}

impl OrchestratorCore {
    pub fn handle_event(&self, event: CfeIncomingEvent) -> Result<Vec<CfeAction>, CryptoError> {
        self.carry_out(event.into_incoming_event())
            .map(for_platform)
    }
}
