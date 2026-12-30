//! Rows as the clients read and write them. Plain data: no behaviour, no ids invented here.

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Contact {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub local_alias: Option<String>,
    pub avatar: Option<Vec<u8>>,
    pub known_identity_key: Option<Vec<u8>>,
    pub account_address: Option<Vec<u8>>,
    pub is_contact: bool,
    pub is_blocked: bool,
    pub is_sharing_with_me: bool,
    pub am_i_sharing_with: bool,
    pub shared_with_me_at: Option<i64>,
    pub added_at: Option<i64>,
    pub kt_status: i16,
    pub security_notice: i16,
    /// When the peer last edited the profile they share; 0 when never told. A profile that is not
    /// newer than this is not applied.
    pub profile_edited_at_ms: i64,
    /// An avatar the peer announced that has not been downloaded yet, and since when.
    pub pending_avatar_ref: Option<Vec<u8>>,
    pub pending_avatar_since: Option<i64>,
}

/// Our own profile — what we share with the people we share it with. One row.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OwnProfile {
    pub account_id: String,
    pub username: String,
    pub display_name: String,
    pub avatar: Option<Vec<u8>>,
    pub profile_edited_at_ms: i64,
}

/// A contact's pinned identity key, without the rest of the row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityKeyPin {
    pub contact_id: String,
    pub key: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Chat {
    pub id: String,
    /// One chat per peer.
    pub peer_id: String,
    /// The list's preview, as the client formatted it.
    pub last_message_text: Option<String>,
    /// Milliseconds since the Unix epoch.
    pub last_message_time: Option<i64>,
    pub is_pinned: bool,
    pub unread_count: i32,
}

/// A message's delivery status. The values are the iOS `deliveryStatusRaw`, which every client
/// stores. The store interprets them in one place: `delivery`, the rule for which writer
/// outranks which.
pub type DeliveryStatus = i16;

/// The delivery statuses, and the rule that decides between two writers who disagree.
///
/// Written from many places that run in no defined order — the send outcome, the peer's receipt,
/// the retry path, a timeout, a session archive. Until 0.37.0 the rule lived in the iOS app
/// (`DeliveryStatusTransition`), so a second client would have kept a copy of it.
pub mod delivery {
    use super::DeliveryStatus;

    pub const SENDING: DeliveryStatus = 0;
    /// The server took it.
    pub const SENT: DeliveryStatus = 1;
    /// The peer's end-to-end receipt.
    pub const DELIVERED: DeliveryStatus = 2;
    /// Not sent yet, and something will try again.
    pub const QUEUED: DeliveryStatus = 3;
    /// Not sent; nothing retries on its own unless the retry budget allows.
    pub const FAILED: DeliveryStatus = 4;

    /// How much a status proves about the message having reached someone else. A transport
    /// failure is ignorance, not a negative result: the statuses about our own attempt rank 0,
    /// interchangeable among themselves, and none of them may overwrite evidence.
    pub fn evidence_rank(status: DeliveryStatus) -> u8 {
        match status {
            DELIVERED => 2,
            SENT => 1,
            _ => 0,
        }
    }

    /// What a session archive does to an outgoing message encrypted under it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ArchiveOutcome {
        /// The peer confirmed it; no session change unsays that.
        Keep,
        /// Send again: it becomes queued.
        Resend,
        /// Attempts exhausted: it becomes failed, so the person sees it did not arrive.
        GiveUp,
    }

    /// `SENT` was evidence of arrival only while the peer could decrypt — and the archive ends
    /// exactly that, so a sent message the peer never confirmed goes back to being an attempt.
    pub fn after_session_archive(
        status: DeliveryStatus,
        retry_count: i16,
        max_retries: i16,
    ) -> ArchiveOutcome {
        if evidence_rank(status) >= evidence_rank(DELIVERED) {
            ArchiveOutcome::Keep
        } else if retry_count < max_retries {
            ArchiveOutcome::Resend
        } else {
            ArchiveOutcome::GiveUp
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Message {
    pub id: String,
    pub chat_id: String,
    pub from_user_id: String,
    pub to_user_id: String,
    pub is_sent_by_me: bool,
    pub timestamp: i64,
    /// Transcript order, server-assigned where the server placed the message. Pages are read in
    /// `(order_key, id)` order — total, so no two reads of one chat disagree.
    pub order_key: String,
    pub body: Vec<u8>,
    pub content_type: i16,
    pub delivery_status: DeliveryStatus,
    pub retry_count: i16,
    pub suite_id: i16,
    pub is_edited: bool,
    pub edited_at: Option<i64>,
    pub reply_to_message_id: Option<String>,
    pub reply_to_content: Option<String>,
    pub transcript_text: Option<String>,
    pub transcript_language: Option<String>,
    pub transcript_generated_at: Option<i64>,
    /// The account this message was exchanged with, when the chat has gone on with another one
    /// since (`Store::continue_chat`); `None` for the chat's peer.
    pub past_account: Option<String>,
    /// The account that handed this message over as a copy: it was exchanged between that account
    /// and a past one of ours, and only its word says so. `None` for a message of our own devices.
    pub copied_from: Option<String>,
}

/// What one contact handed over into a chat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatCopy {
    pub from_account: String,
    pub messages: u32,
    /// The messages' own times, milliseconds since the Unix epoch.
    pub first_at: i64,
    pub last_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Reaction {
    pub target_message_id: String,
    pub reactor_user_id: String,
    pub emoji: String,
    pub timestamp_ms: i64,
    pub received_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CallRecord {
    pub id: String,
    pub peer_user_id: String,
    pub peer_name: String,
    pub direction: i16,
    pub status: i16,
    pub started_at: Option<i64>,
    pub ended_at: Option<i64>,
    pub duration_seconds: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PeerDevice {
    pub device_id: String,
    pub account_id: String,
    pub identity_key: Vec<u8>,
    /// Milliseconds since the Unix epoch.
    pub first_seen_at: i64,
}

/// One decrypted part of an incoming message (`construct_core::MessagePart`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessagePart {
    pub content_type: u8,
    /// The sender's id of the message, the same in each part.
    pub message_id: String,
    pub index: u16,
    pub total: u16,
    /// The whole message's length, the same in each part.
    pub length: u32,
    pub body: Vec<u8>,
}

/// What became of a part (`Store::accept_message_part`). In every case its envelope is done with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartOutcome {
    /// The message is here: its whole body.
    Complete(Vec<u8>),
    /// The part is kept; others are still to come.
    Waiting,
    /// The part, or the message it completed, is damaged. Nothing of it is kept.
    Refused,
}

/// A frame of a copy of our message the server has not taken yet (`Store::held_copy`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldFrame {
    /// Its place in the copy.
    pub index: u32,
    /// As it was encrypted.
    pub payload: Vec<u8>,
}

/// A message given up for want of its other parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LostMessage {
    pub sender_id: String,
    pub message_id: String,
    /// The parts that came.
    pub held: u32,
    pub total: u32,
}

/// A message the core asked to send again to one device, not sent yet. `message_id` is the id
/// the reader named — for a sealed copy, the server's.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PendingResend {
    pub message_id: String,
    pub device_id: String,
    /// The device's account.
    pub account_id: String,
    pub created_at: i64,
    pub attempts: u32,
}

/// An invite capability this device minted.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IssuedInvite {
    pub jti: String,
    /// What the client calls the way it was handed out (a copied link, a QR code).
    pub kind: String,
    pub issued_at: i64,
    pub ttl_seconds: u32,
    /// The showing of the QR screen that minted it; its codes are one row to the user.
    pub sitting: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvEntry {
    pub key: String,
    pub value: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchHit {
    pub message_id: String,
    pub chat_id: String,
    pub timestamp: i64,
}

/// Where a message stands in its chat's transcript.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessagePlace {
    pub message_id: String,
    pub order_key: String,
}

/// An account a chat was with before it went on with another one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatContinuation {
    pub account_id: String,
    pub next_account_id: String,
    pub continued_at: i64,
    /// The first message exchanged with the next account; `None` while there is none. Two
    /// accounts that went on with the same one share it.
    pub starts: Option<MessagePlace>,
}

/// What `Store::continue_chat` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChatContinued {
    /// The chat is with the other account now, under the id it had.
    Continued,
    /// It was with that account already.
    SameAccount,
    /// There is no such chat, or no contact for the account: nothing was changed.
    Missing,
}

/// The two chats `Store::undo_chat_continuation` left.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeparatedChats {
    /// With the past account again.
    pub past_chat_id: String,
    /// The one it was taken out of.
    pub chat_id: String,
}

/// What one media item of a message is, for the chat gallery and the storage screen (vault todo
/// 327). The client decides it from the descriptor it already decodes; the store keeps the code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MediaKind {
    Photo,
    Video,
    File,
    Voice,
    VideoNote,
    Animation,
}

impl MediaKind {
    /// The stored code. Fixed: a store written by one build is read by the next.
    pub(crate) fn code(self) -> i64 {
        match self {
            Self::Photo => 1,
            Self::Video => 2,
            Self::File => 3,
            Self::Voice => 4,
            Self::VideoNote => 5,
            Self::Animation => 6,
        }
    }

    /// `None` for a code a later build wrote: such a row is skipped, not misread.
    pub(crate) fn from_code(code: i64) -> Option<Self> {
        Some(match code {
            1 => Self::Photo,
            2 => Self::Video,
            3 => Self::File,
            4 => Self::Voice,
            5 => Self::VideoNote,
            6 => Self::Animation,
            _ => return None,
        })
    }
}

/// One media item of a message, as the client indexes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaEntry {
    /// Position in the message (album order), from 0.
    pub item: u32,
    pub media_id: String,
    pub kind: MediaKind,
    /// The size the descriptor declares, in bytes; what is on disk is the client's to measure.
    pub byte_size: i64,
}

/// A media item of a chat with what the gallery shows next to it, read through its message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatMedia {
    pub message_id: String,
    pub item: u32,
    pub media_id: String,
    pub kind: MediaKind,
    pub byte_size: i64,
    pub timestamp: i64,
    pub is_sent_by_me: bool,
    /// The message's transcript order: with `message_id` and `item`, the next page's cursor.
    pub order_key: String,
}

/// Which chat, and which message in it, holds a media id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaOwner {
    pub media_id: String,
    pub chat_id: String,
    pub message_id: String,
}

/// Something kept for oneself, on this device only (vault todo 279).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Note {
    pub id: String,
    /// A message body (CTM1): text, or what a saved message held.
    pub body: Vec<u8>,
    /// Milliseconds since the epoch, as `edited_at` and `source_at`.
    pub created_at: i64,
    pub edited_at: Option<i64>,
    pub is_pinned: bool,
    /// Whose message it was saved from, as they were called then.
    pub source_name: Option<String>,
    /// When that message was sent.
    pub source_at: Option<i64>,
}

/// A file a note holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoteMedia {
    pub note_id: String,
    pub item: u32,
    pub media_id: String,
    pub kind: MediaKind,
    pub byte_size: i64,
}

/// A message the core opened and the client has not handled yet (`Store::keep_opened`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedMessage {
    /// The envelope's id, exactly as the server gave it.
    pub message_id: String,
    /// The device that wrote it.
    pub contact_id: String,
    /// The plaintext as it came, its KNST header included: whoever reads it again reads it as the
    /// first time.
    pub frame: Vec<u8>,
    /// What the envelope said and the plaintext does not.
    pub account_id: String,
    pub sent_at: i64,
    pub order_key: String,
    pub own_copy: bool,
}

/// Names one record of the MLS state (`Store::write_mls_records`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct MlsRecordKey {
    /// Empty: of no group.
    pub group_id: Vec<u8>,
    pub kind: u8,
    /// Which of its kind; empty where a group has one.
    pub part: Vec<u8>,
}
