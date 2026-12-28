//! `construct-store` over UniFFI, in this library's one component — a component of its own would
//! be a second Swift module every app target has to wire up. Field-for-field conversions only; the
//! store decides everything (`construct-docs/decisions/local-store-in-the-core.md`).
//!
//! The Tauri desktops and the TUI use `construct_store` directly and never see this file.

use crate::chat_joins;
use crate::history::shared_chat;
pub use crate::history::shared_chat::RemovedCopy as LocalRemovedCopy;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use construct_store as store;

use crate::crypto::sealed_sender::SealedCopyName;
use crate::orchestration::MessagePart;

mod photo_uploads;
pub use photo_uploads::LocalPhotoUpload;

#[derive(Debug, thiserror::Error)]
pub enum LocalStoreError {
    #[error("the key does not open this store")]
    WrongKey,
    #[error("the store key must be 32 bytes")]
    KeyLength,
    #[error("the store was written by a newer build")]
    SchemaTooNew,
    #[error("the store was wiped")]
    Closed,
    #[error("the bytes from another device do not read")]
    Malformed,
    /// SQLite or file errors, with the detail in the message.
    #[error("{0}")]
    Storage(String),
}

impl From<store::StoreError> for LocalStoreError {
    fn from(e: store::StoreError) -> Self {
        match e {
            store::StoreError::WrongKey => Self::WrongKey,
            store::StoreError::KeyLength { .. } => Self::KeyLength,
            store::StoreError::SchemaTooNew { .. } => Self::SchemaTooNew,
            other => Self::Storage(other.to_string()),
        }
    }
}

type Result<T> = std::result::Result<T, LocalStoreError>;

pub enum LocalStoreTable {
    Contacts,
    Chats,
    Messages,
    Reactions,
    Calls,
    PeerDevices,
    OwnProfile,
    IssuedInvites,
    Notes,
}

impl From<store::Table> for LocalStoreTable {
    fn from(t: store::Table) -> Self {
        match t {
            store::Table::Contacts => Self::Contacts,
            store::Table::Chats => Self::Chats,
            store::Table::Messages => Self::Messages,
            store::Table::Reactions => Self::Reactions,
            store::Table::Calls => Self::Calls,
            store::Table::PeerDevices => Self::PeerDevices,
            store::Table::OwnProfile => Self::OwnProfile,
            store::Table::IssuedInvites => Self::IssuedInvites,
            store::Table::Notes => Self::Notes,
        }
    }
}

pub enum LocalInsert {
    Inserted,
    AlreadyPresent,
}

impl From<store::Insert> for LocalInsert {
    fn from(i: store::Insert) -> Self {
        match i {
            store::Insert::Inserted => Self::Inserted,
            store::Insert::AlreadyPresent => Self::AlreadyPresent,
        }
    }
}

pub enum LocalArchiveOutcome {
    Keep,
    Resend,
    GiveUp,
}

impl From<store::delivery::ArchiveOutcome> for LocalArchiveOutcome {
    fn from(o: store::delivery::ArchiveOutcome) -> Self {
        match o {
            store::delivery::ArchiveOutcome::Keep => Self::Keep,
            store::delivery::ArchiveOutcome::Resend => Self::Resend,
            store::delivery::ArchiveOutcome::GiveUp => Self::GiveUp,
        }
    }
}

pub struct LocalStoreChange {
    pub table: LocalStoreTable,
    pub ids: Vec<String>,
}

pub trait LocalStoreObserver: Send + Sync {
    fn on_change(&self, change: LocalStoreChange);
}

struct ObserverBridge(Box<dyn LocalStoreObserver>);

impl store::StoreObserver for ObserverBridge {
    fn on_change(&self, change: store::Change) {
        self.0.on_change(LocalStoreChange {
            table: change.table.into(),
            ids: change.ids,
        });
    }
}

/// Declares a record twice — as UniFFI sees it and as the store does — with conversions both ways.
macro_rules! mirror {
    ($local:ident <=> $inner:path { $($field:ident: $ty:ty),* $(,)? }) => {
        pub struct $local { $(pub $field: $ty),* }
        impl From<$inner> for $local {
            fn from(v: $inner) -> Self { Self { $($field: v.$field),* } }
        }
        impl From<$local> for $inner {
            fn from(v: $local) -> Self { Self { $($field: v.$field),* } }
        }
    };
}

mirror!(LocalContact <=> store::Contact {
    id: String, username: String, display_name: String, local_alias: Option<String>,
    avatar: Option<Vec<u8>>, known_identity_key: Option<Vec<u8>>,
    account_address: Option<Vec<u8>>, is_contact: bool, is_blocked: bool,
    is_sharing_with_me: bool, am_i_sharing_with: bool, shared_with_me_at: Option<i64>,
    added_at: Option<i64>, kt_status: i16, security_notice: i16, profile_edited_at_ms: i64,
    pending_avatar_ref: Option<Vec<u8>>, pending_avatar_since: Option<i64>,
});

mirror!(LocalOwnProfile <=> store::OwnProfile {
    account_id: String, username: String, display_name: String, avatar: Option<Vec<u8>>,
    profile_edited_at_ms: i64,
});

mirror!(LocalIdentityKeyPin <=> store::IdentityKeyPin {
    contact_id: String, key: Vec<u8>,
});

mirror!(LocalChat <=> store::Chat {
    id: String, peer_id: String, last_message_text: Option<String>,
    last_message_time: Option<i64>, is_pinned: bool, unread_count: i32,
});

mirror!(LocalMessage <=> store::Message {
    id: String, chat_id: String, from_user_id: String, to_user_id: String,
    is_sent_by_me: bool, timestamp: i64, order_key: String, body: Vec<u8>, content_type: i16,
    delivery_status: i16, retry_count: i16, suite_id: i16, is_edited: bool,
    edited_at: Option<i64>, reply_to_message_id: Option<String>,
    reply_to_content: Option<String>, transcript_text: Option<String>,
    transcript_language: Option<String>, transcript_generated_at: Option<i64>,
    past_account: Option<String>, copied_from: Option<String>,
});

mirror!(LocalChatCopy <=> store::ChatCopy {
    from_account: String, messages: u32, first_at: i64, last_at: i64,
});

mirror!(LocalReaction <=> store::Reaction {
    target_message_id: String, reactor_user_id: String, emoji: String, timestamp_ms: i64,
    received_at: Option<i64>,
});

mirror!(LocalCall <=> store::CallRecord {
    id: String, peer_user_id: String, peer_name: String, direction: i16, status: i16,
    started_at: Option<i64>, ended_at: Option<i64>, duration_seconds: i32,
});

mirror!(LocalPeerDevice <=> store::PeerDevice {
    device_id: String, account_id: String, identity_key: Vec<u8>, first_seen_at: i64,
});

mirror!(LocalPendingResend <=> store::PendingResend {
    message_id: String, device_id: String, account_id: String, created_at: i64, attempts: u32,
});

mirror!(LocalIssuedInvite <=> store::IssuedInvite {
    jti: String, kind: String, issued_at: i64, ttl_seconds: u32, sitting: Option<String>,
});

mirror!(LocalKvEntry <=> store::KvEntry { key: String, value: Vec<u8> });

pub struct LocalMessageInsert {
    pub message: LocalMessage,
    pub search_text: Option<String>,
}

/// What became of a message part (`LocalStore::accept_message_part`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalPartOutcome {
    Complete { body: Vec<u8> },
    Waiting,
    Refused,
}

impl From<store::PartOutcome> for LocalPartOutcome {
    fn from(o: store::PartOutcome) -> Self {
        match o {
            store::PartOutcome::Complete(body) => Self::Complete { body },
            store::PartOutcome::Waiting => Self::Waiting,
            store::PartOutcome::Refused => Self::Refused,
        }
    }
}

mirror!(LocalHeldFrame <=> store::HeldFrame { index: u32, payload: Vec<u8> });

mirror!(LocalLostMessage <=> store::LostMessage {
    sender_id: String, message_id: String, held: u32, total: u32,
});

mirror!(LocalSearchHit <=> store::SearchHit {
    message_id: String, chat_id: String, timestamp: i64,
});

mirror!(LocalMessagePlace <=> store::MessagePlace { message_id: String, order_key: String });

mirror!(LocalSeparatedChats <=> store::SeparatedChats { past_chat_id: String, chat_id: String });

pub struct LocalChatContinuation {
    pub account_id: String,
    pub next_account_id: String,
    pub continued_at: i64,
    pub starts: Option<LocalMessagePlace>,
}

impl From<store::ChatContinuation> for LocalChatContinuation {
    fn from(c: store::ChatContinuation) -> Self {
        Self {
            account_id: c.account_id,
            next_account_id: c.next_account_id,
            continued_at: c.continued_at,
            starts: c.starts.map(Into::into),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalChatContinued {
    Continued,
    SameAccount,
    Missing,
}

impl From<store::ChatContinued> for LocalChatContinued {
    fn from(c: store::ChatContinued) -> Self {
        match c {
            store::ChatContinued::Continued => Self::Continued,
            store::ChatContinued::SameAccount => Self::SameAccount,
            store::ChatContinued::Missing => Self::Missing,
        }
    }
}

pub enum LocalMediaKind {
    Photo,
    Video,
    File,
    Voice,
    VideoNote,
    Animation,
}

impl From<store::MediaKind> for LocalMediaKind {
    fn from(v: store::MediaKind) -> Self {
        match v {
            store::MediaKind::Photo => Self::Photo,
            store::MediaKind::Video => Self::Video,
            store::MediaKind::File => Self::File,
            store::MediaKind::Voice => Self::Voice,
            store::MediaKind::VideoNote => Self::VideoNote,
            store::MediaKind::Animation => Self::Animation,
        }
    }
}

impl From<LocalMediaKind> for store::MediaKind {
    fn from(v: LocalMediaKind) -> Self {
        match v {
            LocalMediaKind::Photo => Self::Photo,
            LocalMediaKind::Video => Self::Video,
            LocalMediaKind::File => Self::File,
            LocalMediaKind::Voice => Self::Voice,
            LocalMediaKind::VideoNote => Self::VideoNote,
            LocalMediaKind::Animation => Self::Animation,
        }
    }
}

pub struct LocalMediaEntry {
    pub item: u32,
    pub media_id: String,
    pub kind: LocalMediaKind,
    pub byte_size: i64,
}

impl From<LocalMediaEntry> for store::MediaEntry {
    fn from(v: LocalMediaEntry) -> Self {
        Self {
            item: v.item,
            media_id: v.media_id,
            kind: v.kind.into(),
            byte_size: v.byte_size,
        }
    }
}

pub struct LocalChatMedia {
    pub message_id: String,
    pub item: u32,
    pub media_id: String,
    pub kind: LocalMediaKind,
    pub byte_size: i64,
    pub timestamp: i64,
    pub is_sent_by_me: bool,
    pub order_key: String,
}

impl From<store::ChatMedia> for LocalChatMedia {
    fn from(v: store::ChatMedia) -> Self {
        Self {
            message_id: v.message_id,
            item: v.item,
            media_id: v.media_id,
            kind: v.kind.into(),
            byte_size: v.byte_size,
            timestamp: v.timestamp,
            is_sent_by_me: v.is_sent_by_me,
            order_key: v.order_key,
        }
    }
}

pub struct LocalNote {
    pub id: String,
    pub body: Vec<u8>,
    pub created_at: i64,
    pub edited_at: Option<i64>,
    pub is_pinned: bool,
    pub source_name: Option<String>,
    pub source_at: Option<i64>,
}

impl From<store::Note> for LocalNote {
    fn from(v: store::Note) -> Self {
        Self {
            id: v.id,
            body: v.body,
            created_at: v.created_at,
            edited_at: v.edited_at,
            is_pinned: v.is_pinned,
            source_name: v.source_name,
            source_at: v.source_at,
        }
    }
}

impl From<LocalNote> for store::Note {
    fn from(v: LocalNote) -> Self {
        Self {
            id: v.id,
            body: v.body,
            created_at: v.created_at,
            edited_at: v.edited_at,
            is_pinned: v.is_pinned,
            source_name: v.source_name,
            source_at: v.source_at,
        }
    }
}

pub struct LocalNoteMedia {
    pub note_id: String,
    pub item: u32,
    pub media_id: String,
    pub kind: LocalMediaKind,
    pub byte_size: i64,
}

impl From<store::NoteMedia> for LocalNoteMedia {
    fn from(v: store::NoteMedia) -> Self {
        Self {
            note_id: v.note_id,
            item: v.item,
            media_id: v.media_id,
            kind: v.kind.into(),
            byte_size: v.byte_size,
        }
    }
}

pub struct LocalMediaOwner {
    pub media_id: String,
    pub chat_id: String,
    pub message_id: String,
}

impl From<store::MediaOwner> for LocalMediaOwner {
    fn from(v: store::MediaOwner) -> Self {
        Self {
            media_id: v.media_id,
            chat_id: v.chat_id,
            message_id: v.message_id,
        }
    }
}

/// The store, closable: `wipe` takes it out, and every call after is `Closed` — except another
/// `wipe` while files of the first one are still on disk, which removes them.
pub struct LocalStore {
    inner: RwLock<Option<store::Store>>,
    /// The path of a wiped store whose files could not all be removed. Until 2026-10-20 a failed
    /// wipe had already dropped the handle, so the retry answered `Closed` and the files stayed
    /// (TODO 196).
    wipe_retry: Mutex<Option<PathBuf>>,
}

fn all<T, U: From<T>>(rows: Vec<T>) -> Vec<U> {
    rows.into_iter().map(U::from).collect()
}

impl LocalStore {
    pub fn new(path: String, key: Vec<u8>) -> Result<Self> {
        Ok(Self {
            inner: RwLock::new(Some(store::Store::open(path, &key)?)),
            wipe_retry: Mutex::new(None),
        })
    }

    pub fn in_memory(key: Vec<u8>) -> Result<Self> {
        Ok(Self {
            inner: RwLock::new(Some(store::Store::open_in_memory(&key)?)),
            wipe_retry: Mutex::new(None),
        })
    }

    pub(crate) fn with<T>(
        &self,
        f: impl FnOnce(&store::Store) -> std::result::Result<T, store::StoreError>,
    ) -> Result<T> {
        self.with_open(|store| Ok(f(store)?))
    }

    pub(crate) fn with_open<T, E: From<LocalStoreError>>(
        &self,
        f: impl FnOnce(&store::Store) -> std::result::Result<T, E>,
    ) -> std::result::Result<T, E> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let store = guard.as_ref().ok_or(LocalStoreError::Closed)?;
        f(store)
    }

    pub fn set_observer(&self, observer: Option<Box<dyn LocalStoreObserver>>) {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        if let Some(store) = guard.as_ref() {
            store.set_observer(
                observer.map(|o| Arc::new(ObserverBridge(o)) as Arc<dyn store::StoreObserver>),
            );
        }
    }

    pub fn wipe(&self) -> Result<()> {
        let taken = self.inner.write().unwrap_or_else(|e| e.into_inner()).take();
        let mut retry = self.wipe_retry.lock().unwrap_or_else(|e| e.into_inner());
        match taken {
            Some(store) => {
                let path = store.path().map(Path::to_path_buf);
                match store.wipe() {
                    Ok(()) => Ok(()),
                    Err(e) => {
                        *retry = path;
                        Err(e.into())
                    }
                }
            }
            None => match retry.clone() {
                Some(path) => {
                    store::Store::remove_files(&path)?;
                    *retry = None;
                    Ok(())
                }
                None => Err(LocalStoreError::Closed),
            },
        }
    }

    pub fn upsert_contact(&self, contact: LocalContact) -> Result<()> {
        self.with(|s| s.upsert_contact(&contact.into()))
    }
    pub fn contact(&self, id: String) -> Result<Option<LocalContact>> {
        Ok(self.with(|s| s.contact(&id))?.map(Into::into))
    }
    pub fn contacts(&self) -> Result<Vec<LocalContact>> {
        Ok(all(self.with(|s| s.contacts())?))
    }
    pub fn insert_contact(&self, contact: LocalContact) -> Result<LocalInsert> {
        Ok(self.with(|s| s.insert_contact(&contact.into()))?.into())
    }
    pub fn replace_contact(&self, contact: LocalContact) -> Result<bool> {
        self.with(|s| s.replace_contact(&contact.into()))
    }
    pub fn delete_contact(&self, id: String) -> Result<bool> {
        self.with(|s| s.delete_contact(&id))
    }
    pub fn every_contact(&self, except_account: Option<String>) -> Result<Vec<LocalContact>> {
        Ok(all(
            self.with(|s| s.every_contact(except_account.as_deref()))?
        ))
    }
    pub fn sharing_with(&self, except_account: Option<String>) -> Result<Vec<String>> {
        self.with(|s| s.sharing_with(except_account.as_deref()))
    }
    pub fn contacts_with_pending_avatar(&self) -> Result<Vec<LocalContact>> {
        Ok(all(self.with(|s| s.contacts_with_pending_avatar())?))
    }
    pub fn identity_key_pins(&self) -> Result<Vec<LocalIdentityKeyPin>> {
        Ok(all(self.with(|s| s.identity_key_pins())?))
    }
    pub fn mark_contact(&self, id: String, added_at: i64) -> Result<bool> {
        self.with(|s| s.mark_contact(&id, added_at))
    }
    pub fn set_contact_blocked(&self, id: String, blocked: bool) -> Result<bool> {
        self.with(|s| s.set_contact_blocked(&id, blocked))
    }
    pub fn set_contact_alias(&self, id: String, alias: Option<String>) -> Result<bool> {
        self.with(|s| s.set_contact_alias(&id, alias.as_deref()))
    }
    pub fn set_sharing_with(&self, id: String, sharing: bool) -> Result<bool> {
        self.with(|s| s.set_sharing_with(&id, sharing))
    }
    pub fn set_identity_key(&self, id: String, key: Option<Vec<u8>>) -> Result<bool> {
        self.with(|s| s.set_identity_key(&id, key.as_deref()))
    }
    pub fn set_kt_status(&self, id: String, status: i16) -> Result<bool> {
        self.with(|s| s.set_kt_status(&id, status))
    }
    pub fn set_account_address(&self, id: String, address: Option<Vec<u8>>) -> Result<bool> {
        self.with(|s| s.set_account_address(&id, address.as_deref()))
    }
    pub fn set_security_notice(&self, id: String, notice: i16) -> Result<bool> {
        self.with(|s| s.set_security_notice(&id, notice))
    }
    pub fn set_contact_names(
        &self,
        id: String,
        username: String,
        display_name: String,
    ) -> Result<bool> {
        self.with(|s| s.set_contact_names(&id, &username, &display_name))
    }
    pub fn apply_shared_profile(
        &self,
        id: String,
        display_name: String,
        shared_with_me_at: i64,
        profile_edited_at_ms: i64,
    ) -> Result<bool> {
        self.with(|s| {
            s.apply_shared_profile(&id, &display_name, shared_with_me_at, profile_edited_at_ms)
        })
    }
    pub fn set_contact_avatar(
        &self,
        id: String,
        avatar: Option<Vec<u8>>,
        pending_ref: Option<Vec<u8>>,
        pending_since: Option<i64>,
    ) -> Result<bool> {
        self.with(|s| {
            s.set_contact_avatar(
                &id,
                avatar.as_deref(),
                pending_ref.as_deref(),
                pending_since,
            )
        })
    }
    pub fn set_pending_avatar(&self, id: String, pending_ref: Vec<u8>, since: i64) -> Result<bool> {
        self.with(|s| s.set_pending_avatar(&id, &pending_ref, since))
    }
    pub fn set_contact_avatar_keeping_pending(
        &self,
        id: String,
        avatar: Option<Vec<u8>>,
    ) -> Result<bool> {
        self.with(|s| s.set_contact_avatar_keeping_pending(&id, avatar.as_deref()))
    }
    pub fn complete_pending_avatar(
        &self,
        id: String,
        expected_ref: Vec<u8>,
        avatar: Vec<u8>,
    ) -> Result<bool> {
        self.with(|s| s.complete_pending_avatar(&id, &expected_ref, &avatar))
    }
    pub fn drop_pending_avatar(&self, id: String, expected_ref: Vec<u8>) -> Result<bool> {
        self.with(|s| s.drop_pending_avatar(&id, &expected_ref))
    }

    pub fn own_profile(&self) -> Result<Option<LocalOwnProfile>> {
        Ok(self.with(|s| s.own_profile())?.map(Into::into))
    }
    pub fn set_own_profile(&self, profile: LocalOwnProfile) -> Result<()> {
        self.with(|s| s.set_own_profile(&profile.into()))
    }

    pub fn upsert_chat(&self, chat: LocalChat) -> Result<()> {
        self.with(|s| s.upsert_chat(&chat.into()))
    }
    pub fn insert_chat(&self, chat: LocalChat) -> Result<LocalInsert> {
        Ok(self.with(|s| s.insert_chat(&chat.into()))?.into())
    }
    pub fn chat(&self, id: String) -> Result<Option<LocalChat>> {
        Ok(self.with(|s| s.chat(&id))?.map(Into::into))
    }
    pub fn chat_for_peer(&self, peer_id: String) -> Result<Option<LocalChat>> {
        Ok(self.with(|s| s.chat_for_peer(&peer_id))?.map(Into::into))
    }
    pub fn set_chat_preview(
        &self,
        id: String,
        text: Option<String>,
        time: Option<i64>,
    ) -> Result<bool> {
        self.with(|s| s.set_chat_preview(&id, text.as_deref(), time))
    }
    pub fn increment_unread(&self, id: String) -> Result<bool> {
        self.with(|s| s.increment_unread(&id))
    }
    pub fn set_unread(&self, id: String, count: i32) -> Result<bool> {
        self.with(|s| s.set_unread(&id, count))
    }
    pub fn first_unread(&self, id: String) -> Result<Option<LocalMessagePlace>> {
        Ok(self.with(|s| s.first_unread(&id))?.map(Into::into))
    }
    pub fn incoming_after(&self, chat_id: String, after: Option<LocalMessagePlace>) -> Result<u32> {
        let after = after.map(Into::into);
        self.with(|s| s.incoming_after(&chat_id, after.as_ref()))
    }
    pub fn set_chat_pinned(&self, id: String, pinned: bool) -> Result<bool> {
        self.with(|s| s.set_chat_pinned(&id, pinned))
    }
    pub fn chats(&self) -> Result<Vec<LocalChat>> {
        Ok(all(self.with(|s| s.chats())?))
    }
    pub fn delete_chat(&self, id: String) -> Result<()> {
        self.with(|s| s.delete_chat(&id))
    }
    pub fn continue_chat(
        &self,
        chat_id: String,
        account_id: String,
        at_ms: i64,
    ) -> Result<LocalChatContinued> {
        Ok(self
            .with(|s| s.continue_chat(&chat_id, &account_id, at_ms))?
            .into())
    }
    pub fn undo_chat_continuation(
        &self,
        chat_id: String,
        past_account: String,
    ) -> Result<Option<LocalSeparatedChats>> {
        Ok(self
            .with(|s| s.undo_chat_continuation(&chat_id, &past_account))?
            .map(Into::into))
    }
    pub fn chat_joins_to_send(&self) -> Result<Option<Vec<u8>>> {
        self.with(|s| s.chat_joins_to_send())?
            .map(|joins| {
                chat_joins::encode(&joins).ok_or_else(|| {
                    LocalStoreError::Storage("a joined account is no UUID".to_owned())
                })
            })
            .transpose()
    }
    pub fn chat_joins_sent(&self, body: Vec<u8>) -> Result<()> {
        let sent = chat_joins::decode(&body).ok_or(LocalStoreError::Malformed)?;
        self.with(|s| s.chat_joins_sent(&sent))
    }
    pub fn take_chat_joins(&self, body: Vec<u8>) -> Result<Vec<String>> {
        let received = chat_joins::decode(&body).ok_or(LocalStoreError::Malformed)?;
        self.with(|s| s.take_chat_joins(&received))
    }
    pub fn chat_continuations(&self, chat_id: String) -> Result<Vec<LocalChatContinuation>> {
        Ok(all(self.with(|s| s.chat_continuations(&chat_id))?))
    }
    pub fn chat_copies(&self, chat_id: String) -> Result<Vec<LocalChatCopy>> {
        Ok(all(self.with(|s| s.chat_copies(&chat_id))?))
    }
    pub fn remove_chat_copy(
        &self,
        chat_id: String,
        from_account: String,
    ) -> Result<LocalRemovedCopy> {
        self.with(|s| shared_chat::remove_copy(s, &chat_id, &from_account))
    }
    pub fn chat_of_account(&self, account_id: String) -> Result<Option<LocalChat>> {
        Ok(self
            .with(|s| s.chat_of_account(&account_id))?
            .map(Into::into))
    }

    pub fn insert_message(
        &self,
        message: LocalMessage,
        search_text: Option<String>,
    ) -> Result<LocalInsert> {
        Ok(self
            .with(|s| s.insert_message(&message.into(), search_text.as_deref()))?
            .into())
    }
    pub fn insert_messages(&self, messages: Vec<LocalMessageInsert>) -> Result<Vec<String>> {
        let rows: Vec<(store::Message, Option<String>)> = messages
            .into_iter()
            .map(|m| (m.message.into(), m.search_text))
            .collect();
        self.with(|s| s.insert_messages(&rows))
    }
    pub fn edit_message(
        &self,
        id: String,
        body: Vec<u8>,
        search_text: Option<String>,
        edited_at: i64,
    ) -> Result<bool> {
        self.with(|s| s.edit_message(&id, &body, search_text.as_deref(), edited_at))
    }
    pub fn set_message_body(
        &self,
        id: String,
        body: Vec<u8>,
        search_text: Option<String>,
    ) -> Result<bool> {
        self.with(|s| s.set_message_body(&id, &body, search_text.as_deref()))
    }
    pub fn set_delivery_status(&self, id: String, status: i16) -> Result<bool> {
        self.with(|s| s.set_delivery_status(&id, status))
    }
    pub fn apply_session_archive(
        &self,
        id: String,
        max_retries: i16,
    ) -> Result<Option<LocalArchiveOutcome>> {
        Ok(self
            .with(|s| s.apply_session_archive(&id, max_retries))?
            .map(Into::into))
    }
    pub fn set_retry_count(&self, id: String, count: i16) -> Result<bool> {
        self.with(|s| s.set_retry_count(&id, count))
    }
    pub fn increment_retry_count(&self, id: String) -> Result<Option<i16>> {
        self.with(|s| s.increment_retry_count(&id))
    }
    pub fn set_order_key(&self, id: String, order_key: String) -> Result<bool> {
        self.with(|s| s.set_order_key(&id, &order_key))
    }
    pub fn set_transcript(
        &self,
        id: String,
        text: Option<String>,
        language: Option<String>,
        generated_at: Option<i64>,
    ) -> Result<bool> {
        self.with(|s| s.set_transcript(&id, text.as_deref(), language.as_deref(), generated_at))
    }
    pub fn message(&self, id: String) -> Result<Option<LocalMessage>> {
        Ok(self.with(|s| s.message(&id))?.map(Into::into))
    }
    pub fn messages_before(
        &self,
        chat_id: String,
        before_order_key: Option<String>,
        before_id: Option<String>,
        limit: u32,
    ) -> Result<Vec<LocalMessage>> {
        let before = before_order_key.as_deref().zip(before_id.as_deref());
        Ok(all(
            self.with(|s| s.messages_before(&chat_id, before, limit))?
        ))
    }
    pub fn messages_from(
        &self,
        chat_id: String,
        from_order_key: String,
        from_id: String,
        limit: u32,
    ) -> Result<Vec<LocalMessage>> {
        Ok(all(self.with(|s| {
            s.messages_from(&chat_id, (&from_order_key, &from_id), limit)
        })?))
    }
    pub fn pending_sends(
        &self,
        chat_id: Option<String>,
        retry_ceiling: i16,
        limit: u32,
    ) -> Result<Vec<LocalMessage>> {
        Ok(all(self.with(|s| {
            s.pending_sends(chat_id.as_deref(), retry_ceiling, limit)
        })?))
    }
    pub fn own_messages_in_status(&self, status: i16, limit: u32) -> Result<Vec<LocalMessage>> {
        Ok(all(self.with(|s| s.own_messages_in_status(status, limit))?))
    }
    pub fn message_count(&self) -> Result<u64> {
        self.with(|s| s.message_count())
    }
    pub fn chat_message_count(&self, chat_id: String) -> Result<u64> {
        self.with(|s| s.chat_message_count(&chat_id))
    }
    pub fn all_messages_after(
        &self,
        after_order_key: Option<String>,
        after_id: Option<String>,
        limit: u32,
    ) -> Result<Vec<LocalMessage>> {
        let after = after_order_key.as_deref().zip(after_id.as_deref());
        Ok(all(self.with(|s| s.all_messages_after(after, limit))?))
    }
    pub fn delete_message(&self, id: String) -> Result<()> {
        self.with(|s| s.delete_message(&id))
    }
    pub fn search(&self, query: String, limit: u32) -> Result<Vec<LocalSearchHit>> {
        Ok(all(self.with(|s| s.search(&query, limit))?))
    }
    pub fn search_chat(
        &self,
        chat_id: String,
        query: String,
        limit: u32,
    ) -> Result<Vec<LocalSearchHit>> {
        Ok(all(self.with(|s| s.search_chat(&chat_id, &query, limit))?))
    }

    pub fn set_message_media(
        &self,
        message_id: String,
        entries: Vec<LocalMediaEntry>,
    ) -> Result<bool> {
        let entries: Vec<store::MediaEntry> = entries.into_iter().map(Into::into).collect();
        self.with(|s| s.set_message_media(&message_id, &entries))
    }
    pub fn unindexed_media_messages(&self, limit: u32) -> Result<Vec<String>> {
        self.with(|s| s.unindexed_media_messages(limit))
    }
    pub fn chat_media(
        &self,
        chat_id: String,
        kinds: Vec<LocalMediaKind>,
        before_order_key: Option<String>,
        before_message_id: Option<String>,
        before_item: Option<u32>,
        limit: u32,
    ) -> Result<Vec<LocalChatMedia>> {
        let kinds: Vec<store::MediaKind> = kinds.into_iter().map(Into::into).collect();
        // All three or none: a partial cursor is no cursor, the first page.
        let before = match (
            before_order_key.as_deref(),
            before_message_id.as_deref(),
            before_item,
        ) {
            (Some(key), Some(id), Some(item)) => Some((key, id, item)),
            _ => None,
        };
        Ok(all(
            self.with(|s| s.chat_media(&chat_id, &kinds, before, limit))?
        ))
    }
    pub fn chat_media_older_than(
        &self,
        chat_id: String,
        before_timestamp: i64,
    ) -> Result<Vec<LocalChatMedia>> {
        Ok(all(self.with(|s| {
            s.chat_media_older_than(&chat_id, before_timestamp)
        })?))
    }
    pub fn media_owners(&self, media_ids: Vec<String>) -> Result<Vec<LocalMediaOwner>> {
        Ok(all(self.with(|s| s.media_owners(&media_ids))?))
    }
    pub fn set_chat_auto_save_media(&self, id: String, on: bool) -> Result<bool> {
        self.with(|s| s.set_chat_auto_save_media(&id, on))
    }
    pub fn chat_auto_save_media(&self, id: String) -> Result<bool> {
        self.with(|s| s.chat_auto_save_media(&id))
    }

    pub fn insert_note(
        &self,
        note: LocalNote,
        search_text: Option<String>,
        media: Vec<LocalMediaEntry>,
    ) -> Result<LocalInsert> {
        let media: Vec<store::MediaEntry> = media.into_iter().map(Into::into).collect();
        Ok(self
            .with(|s| s.insert_note(&note.into(), search_text.as_deref(), &media))?
            .into())
    }
    pub fn edit_note(
        &self,
        id: String,
        body: Vec<u8>,
        search_text: Option<String>,
        media: Vec<LocalMediaEntry>,
        edited_at: i64,
    ) -> Result<Option<Vec<String>>> {
        let media: Vec<store::MediaEntry> = media.into_iter().map(Into::into).collect();
        self.with(|s| s.edit_note(&id, &body, search_text.as_deref(), &media, edited_at))
    }
    pub fn set_note_pinned(&self, id: String, pinned: bool) -> Result<bool> {
        self.with(|s| s.set_note_pinned(&id, pinned))
    }
    pub fn delete_notes(&self, ids: Vec<String>) -> Result<Vec<String>> {
        self.with(|s| s.delete_notes(&ids))
    }
    pub fn note(&self, id: String) -> Result<Option<LocalNote>> {
        Ok(self.with(|s| s.note(&id))?.map(Into::into))
    }
    pub fn notes(&self, after: Option<LocalNote>, limit: u32) -> Result<Vec<LocalNote>> {
        let before = after
            .as_ref()
            .map(|n| (n.is_pinned, n.created_at, n.id.as_str()));
        Ok(all(self.with(|s| s.notes(before, limit))?))
    }
    pub fn search_notes(&self, query: String, limit: u32) -> Result<Vec<LocalNote>> {
        Ok(all(self.with(|s| s.search_notes(&query, limit))?))
    }
    pub fn notes_media(&self) -> Result<Vec<LocalNoteMedia>> {
        Ok(all(self.with(|s| s.notes_media())?))
    }

    pub fn upsert_reaction(&self, reaction: LocalReaction) -> Result<()> {
        self.with(|s| s.upsert_reaction(&reaction.into()))
    }
    pub fn reactions(&self, target_message_id: String) -> Result<Vec<LocalReaction>> {
        Ok(all(self.with(|s| s.reactions(&target_message_id))?))
    }
    pub fn delete_reaction(
        &self,
        target_message_id: String,
        reactor_user_id: String,
    ) -> Result<()> {
        self.with(|s| s.delete_reaction(&target_message_id, &reactor_user_id))
    }

    pub fn all_reactions(&self) -> Result<Vec<LocalReaction>> {
        Ok(all(self.with(|s| s.all_reactions())?))
    }
    pub fn expire_reactions(&self, cutoff: i64) -> Result<u32> {
        self.with(|s| s.expire_reactions(cutoff))
    }
    pub fn reactions_in_chat(&self, chat_id: String) -> Result<Vec<LocalReaction>> {
        Ok(all(self.with(|s| s.reactions_in_chat(&chat_id))?))
    }

    pub fn upsert_call(&self, call: LocalCall) -> Result<()> {
        self.with(|s| s.upsert_call(&call.into()))
    }
    pub fn calls(&self, limit: u32) -> Result<Vec<LocalCall>> {
        Ok(all(self.with(|s| s.calls(limit))?))
    }
    pub fn delete_call(&self, id: String) -> Result<bool> {
        self.with(|s| s.delete_call(&id))
    }

    pub fn delete_all_calls(&self) -> Result<u32> {
        self.with(|s| s.delete_all_calls())
    }

    pub fn record_peer_device(&self, device: LocalPeerDevice) -> Result<LocalInsert> {
        Ok(self.with(|s| s.record_peer_device(&device.into()))?.into())
    }
    pub fn peer_devices(&self, account_id: String) -> Result<Vec<LocalPeerDevice>> {
        Ok(all(self.with(|s| s.peer_devices(&account_id))?))
    }
    pub fn peer_device(&self, device_id: String) -> Result<Option<LocalPeerDevice>> {
        Ok(self.with(|s| s.peer_device(&device_id))?.map(Into::into))
    }
    pub fn all_peer_devices(&self) -> Result<Vec<LocalPeerDevice>> {
        Ok(all(self.with(|s| s.all_peer_devices())?))
    }
    pub fn retain_peer_devices(
        &self,
        account_id: String,
        active: Vec<String>,
    ) -> Result<Vec<String>> {
        self.with(|s| s.retain_peer_devices(&account_id, &active))
    }

    pub fn record_server_message_id(
        &self,
        server_id: String,
        local_id: String,
        recorded_at: i64,
    ) -> Result<()> {
        self.with(|s| s.record_server_message_id(&server_id, &local_id, recorded_at))
    }
    pub fn local_message_id(&self, server_id: String) -> Result<Option<String>> {
        self.with(|s| s.local_message_id(&server_id))
    }
    pub fn forget_server_message_ids_before(&self, cutoff: i64) -> Result<u64> {
        self.with(|s| s.forget_server_message_ids_before(cutoff))
    }

    /// The names come from the frames here, so no caller can hold a copy without the ids its
    /// receipts will name.
    pub fn hold_copy(
        &self,
        message_id: String,
        device_id: String,
        frames: Vec<Vec<u8>>,
        now: i64,
    ) -> Result<()> {
        let frames = frames
            .into_iter()
            .map(|frame| {
                let name = SealedCopyName::of(&frame)
                    .map_err(|e| LocalStoreError::Storage(e.to_string()))?;
                Ok((name.message_id, frame))
            })
            .collect::<Result<Vec<_>>>()?;
        self.with(|s| s.hold_copy(&message_id, &device_id, &frames, now))
    }
    pub fn held_copy(
        &self,
        message_id: String,
        device_id: String,
        now: i64,
    ) -> Result<Vec<LocalHeldFrame>> {
        Ok(all(
            self.with(|s| s.held_copy(&message_id, &device_id, now))?
        ))
    }
    pub fn held_frame_taken(
        &self,
        message_id: String,
        device_id: String,
        index: u32,
    ) -> Result<()> {
        self.with(|s| s.held_frame_taken(&message_id, &device_id, index))
    }

    pub fn mark_processed(
        &self,
        message_id: String,
        sender_id: String,
        processed_at: i64,
    ) -> Result<bool> {
        self.with(|s| s.mark_processed(&message_id, &sender_id, processed_at))
    }
    pub fn is_processed(&self, message_id: String) -> Result<bool> {
        self.with(|s| s.is_processed(&message_id))
    }
    pub fn processed_message_ids(&self) -> Result<Vec<String>> {
        self.with(|s| s.processed_message_ids())
    }
    pub fn forget_processed_before(&self, cutoff: i64) -> Result<u64> {
        self.with(|s| s.forget_processed_before(cutoff))
    }

    pub fn accept_message_part(
        &self,
        sender_id: String,
        part: MessagePart,
        received_at: i64,
    ) -> Result<LocalPartOutcome> {
        let part = store::MessagePart {
            content_type: part.content_type,
            message_id: part.e2e_message_id,
            index: part.index,
            total: part.total,
            length: part.length,
            body: part.body,
        };
        self.with(|s| s.accept_message_part(&sender_id, part, received_at))
            .map(Into::into)
    }
    pub fn give_up_message_parts(&self, now: i64) -> Result<Vec<LocalLostMessage>> {
        Ok(all(self.with(|s| s.give_up_message_parts(now))?))
    }

    pub fn record_delivery_receipt(
        &self,
        peer_id: String,
        message_ids: Vec<String>,
        received_at: i64,
    ) -> Result<Vec<String>> {
        self.with(|s| s.record_delivery_receipt(&peer_id, &message_ids, received_at))
    }

    pub fn queue_resend(&self, resend: LocalPendingResend) -> Result<bool> {
        self.with(|s| s.queue_resend(&resend.into()))
    }
    pub fn pending_resends(&self) -> Result<Vec<LocalPendingResend>> {
        Ok(all(self.with(|s| s.pending_resends())?))
    }
    pub fn count_resend_attempt(
        &self,
        message_id: String,
        device_id: String,
    ) -> Result<Option<u32>> {
        self.with(|s| s.count_resend_attempt(&message_id, &device_id))
    }
    pub fn delete_resend(&self, message_id: String, device_id: String) -> Result<()> {
        self.with(|s| s.delete_resend(&message_id, &device_id))
    }
    pub fn forget_resends_before(&self, cutoff: i64) -> Result<u64> {
        self.with(|s| s.forget_resends_before(cutoff))
    }

    pub fn record_issued_invite(&self, invite: LocalIssuedInvite) -> Result<()> {
        self.with(|s| s.record_issued_invite(&invite.into()))
    }
    pub fn issued_invites(&self) -> Result<Vec<LocalIssuedInvite>> {
        Ok(all(self.with(|s| s.issued_invites())?))
    }
    pub fn delete_issued_invites(&self, jtis: Vec<String>) -> Result<()> {
        self.with(|s| s.delete_issued_invites(&jtis))
    }

    pub fn put(&self, key: String, value: Vec<u8>) -> Result<()> {
        self.with(|s| s.put(&key, &value))
    }
    pub fn get(&self, key: String) -> Result<Option<Vec<u8>>> {
        self.with(|s| s.get(&key))
    }
    pub fn remove(&self, key: String) -> Result<()> {
        self.with(|s| s.remove(&key))
    }
    pub fn entries_with_prefix(&self, prefix: String) -> Result<Vec<LocalKvEntry>> {
        Ok(all(self.with(|s| s.entries_with_prefix(&prefix))?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::knst::{CHUNK_PAYLOAD_SIZE, Frame, MAX_CHUNKS, encode_chunks};

    /// What the core splits, the store puts together: the longest message there is, its parts read
    /// from their frames and arriving from the last to the first.
    /// Mutation: `total` and `index` swapped in `accept_message_part`.
    #[test]
    fn the_longest_message_split_by_the_core_is_whole_again() {
        let body: Vec<u8> = (0..CHUNK_PAYLOAD_SIZE * MAX_CHUNKS - 1)
            .map(|i| (i % 251) as u8)
            .collect();
        let frames = encode_chunks(&body, 1, &[7; 16]).unwrap();
        assert_eq!(frames.len(), MAX_CHUNKS);
        let store = LocalStore::in_memory(vec![3; 32]).unwrap();
        let mut outcomes: Vec<_> = frames
            .iter()
            .rev()
            .map(|frame| {
                let part = MessagePart::from(Frame::parse(frame).unwrap());
                store.accept_message_part("a".into(), part, 1).unwrap()
            })
            .collect();
        assert!(outcomes.pop() == Some(LocalPartOutcome::Complete { body }));
        assert!(outcomes.iter().all(|o| *o == LocalPartOutcome::Waiting));
    }
}
