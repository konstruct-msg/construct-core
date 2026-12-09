//! `construct-store` over UniFFI, in this library's one component — a component of its own would
//! be a second Swift module every app target has to wire up. Field-for-field conversions only; the
//! store decides everything (`construct-docs/decisions/local-store-in-the-core.md`).
//!
//! The Tauri desktops and the TUI use `construct_store` directly and never see this file.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use construct_store as store;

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

mirror!(LocalPendingChunk <=> store::PendingChunk {
    sender_id: String, message_id: String, chunk_index: u32, total_chunks: u32,
    plaintext_length: u64, content_type: u8, payload: Vec<u8>, envelope_id: Option<String>,
    received_at: i64,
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

pub struct LocalPendingChunkMessage {
    pub sender_id: String,
    pub message_id: String,
}

mirror!(LocalSearchHit <=> store::SearchHit {
    message_id: String, chat_id: String, timestamp: i64,
});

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

    fn with<T>(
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
    pub fn set_chat_pinned(&self, id: String, pinned: bool) -> Result<bool> {
        self.with(|s| s.set_chat_pinned(&id, pinned))
    }
    pub fn chats(&self) -> Result<Vec<LocalChat>> {
        Ok(all(self.with(|s| s.chats())?))
    }
    pub fn delete_chat(&self, id: String) -> Result<()> {
        self.with(|s| s.delete_chat(&id))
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

    pub fn add_pending_chunk(&self, chunk: LocalPendingChunk) -> Result<bool> {
        self.with(|s| s.add_pending_chunk(&chunk.into()))
    }
    pub fn pending_chunks(
        &self,
        sender_id: String,
        message_id: String,
    ) -> Result<Vec<LocalPendingChunk>> {
        Ok(all(
            self.with(|s| s.pending_chunks(&sender_id, &message_id))?
        ))
    }
    pub fn pending_chunk_count(&self, sender_id: String, message_id: String) -> Result<u32> {
        self.with(|s| s.pending_chunk_count(&sender_id, &message_id))
    }
    pub fn pending_chunk_messages(&self) -> Result<Vec<LocalPendingChunkMessage>> {
        Ok(self
            .with(|s| s.pending_chunk_messages())?
            .into_iter()
            .map(|(sender_id, message_id)| LocalPendingChunkMessage {
                sender_id,
                message_id,
            })
            .collect())
    }
    pub fn delete_pending_chunks(&self, sender_id: String, message_id: String) -> Result<()> {
        self.with(|s| s.delete_pending_chunks(&sender_id, &message_id))
    }
    pub fn forget_pending_chunks_before(&self, cutoff: i64) -> Result<u64> {
        self.with(|s| s.forget_pending_chunks_before(cutoff))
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

// MARK: - History projection

use crate::history::project;
use crate::uniffi_bindings::HistoryError;

type HistoryResult<T> = std::result::Result<T, HistoryError>;

pub struct HistoryChatImport {
    pub peer_id: String,
    pub pin: bool,
}

// A value UniFFI copies across field by field, once per record; boxing the row buys nothing there.
#[allow(clippy::large_enum_variant)]
pub enum HistoryMessageImport {
    Row {
        peer_id: String,
        message: LocalMessage,
    },
    UnknownBody,
}

pub struct HistoryMediaRef {
    pub id: String,
    pub mime: String,
}

pub enum HistoryMessageExport {
    Record {
        record: Vec<u8>,
        media: Vec<HistoryMediaRef>,
    },
    Control,
    Empty,
    Legacy,
}

pub fn history_import_contact(
    record: Vec<u8>,
    existing: Option<LocalContact>,
    now_ms: i64,
) -> HistoryResult<LocalContact> {
    Ok(project::import_contact(&record, existing.map(Into::into), now_ms)?.into())
}

pub fn history_import_chat(record: Vec<u8>) -> HistoryResult<HistoryChatImport> {
    let chat = project::import_chat(&record)?;
    Ok(HistoryChatImport {
        peer_id: chat.peer_id,
        pin: chat.pin,
    })
}

pub fn history_import_message(
    record: Vec<u8>,
    own_account_id: String,
) -> HistoryResult<HistoryMessageImport> {
    Ok(match project::import_message(&record, &own_account_id)? {
        project::MessageImport::Row { peer_id, message } => HistoryMessageImport::Row {
            peer_id,
            message: (*message).into(),
        },
        project::MessageImport::UnknownBody => HistoryMessageImport::UnknownBody,
    })
}

pub fn history_import_reaction(
    record: Vec<u8>,
    received_at_ms: i64,
) -> HistoryResult<LocalReaction> {
    Ok(project::import_reaction(&record, received_at_ms)?.into())
}

pub fn history_import_peer_device(
    record: Vec<u8>,
    now_ms: i64,
) -> HistoryResult<Option<LocalPeerDevice>> {
    Ok(project::import_peer_device(&record, now_ms)?.map(Into::into))
}

pub fn history_import_call(
    record: Vec<u8>,
    peer_name: String,
    now_ms: i64,
) -> HistoryResult<LocalCall> {
    Ok(project::import_call(&record, &peer_name, now_ms)?.into())
}

pub fn history_export_contact(contact: LocalContact) -> Vec<u8> {
    project::export_contact(&contact.into())
}

pub fn history_export_chat(peer_id: String, is_pinned: bool) -> Vec<u8> {
    project::export_chat(&peer_id, is_pinned)
}

pub fn history_export_message(
    message: LocalMessage,
    own_account_id: String,
    chat_peer_id: Option<String>,
) -> HistoryMessageExport {
    match project::export_message(&message.into(), &own_account_id, chat_peer_id.as_deref()) {
        project::MessageExport::Record { record, media } => HistoryMessageExport::Record {
            record,
            media: media
                .into_iter()
                .map(|m| HistoryMediaRef {
                    id: m.id,
                    mime: m.mime,
                })
                .collect(),
        },
        project::MessageExport::Control => HistoryMessageExport::Control,
        project::MessageExport::Empty => HistoryMessageExport::Empty,
        project::MessageExport::Legacy => HistoryMessageExport::Legacy,
    }
}

pub fn history_export_reaction(reaction: LocalReaction) -> Vec<u8> {
    project::export_reaction(&reaction.into())
}

pub fn history_export_peer_device(device: LocalPeerDevice) -> Vec<u8> {
    project::export_peer_device(&device.into())
}

pub fn history_export_call(call: LocalCall) -> Vec<u8> {
    project::export_call(&call.into())
}
