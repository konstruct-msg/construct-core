//! One history transfer into the open store: over the local network or from a file, transcript
//! and media. The platform moves bytes and fetches our account's devices; what a record becomes,
//! which device is believed and where a blob goes is decided here, once for every client
//! (`construct-docs/decisions/one-history-stream-three-keys.md`).
//!
//! The import only adds. A held message, reaction, call or file is never replaced, and nothing
//! here moves an unread count or the stream cursor.

use std::path::PathBuf;

use construct_store::sealed_file::{self, SealError, SealedMediaFile};
use construct_store::{
    CallRecord, HistoryBatch, HistoryReaction, Message, Reaction, Store, StoreError,
};
use zeroize::Zeroizing;

use crate::crypto::device_certificate::OfferedDevice;

use super::cth1::Event;
use super::discovery::qr_fingerprint;
use super::frames::Pin;
use super::media_gate::{Gated, MediaGate};
use super::project::{self, ChatImport, ContactImport, MessageImport};
use super::session::{DeviceKeys, Receiver, Source, Status};
use super::{HistoryFailure, record_type, records, sender, wire};

/// Messages read at a time when the store is asked which media its messages name.
const HELD_PAGE: u32 = 500;
/// `manifest.phase`: the transcript alone, its media coming in a transfer of their own.
const PHASE_TRANSCRIPT: u64 = 1;
/// `manifest.phase`: the media alone, for messages an earlier transfer brought.
const PHASE_MEDIA: u64 = 2;

/// A failure stops this import. A retry starts a new one against the same store.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ImportError {
    #[error(transparent)]
    History(#[from] HistoryFailure),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Media(#[from] SealError),
    /// Our account lists no device with the id the transfer names.
    #[error("the sending device is not in the account")]
    UnknownSender,
    #[error("the history import has stopped")]
    Stopped,
}

/// What this run did, including a run that ended with an error: only what is on disk counts.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ImportSummary {
    pub messages_added: u64,
    pub messages_kept: u64,
    /// Records of a type or with a body from a later version.
    pub records_skipped: u64,
    pub reactions_added: u64,
    pub reactions_kept: u64,
    pub reactions_missing_message: u64,
    pub calls_added: u64,
    pub calls_kept: u64,
    pub media_added: u64,
    /// Files this device had already.
    pub media_kept: u64,
    /// Blobs `media_gate` would not let through.
    pub media_refused: u64,
    /// Media bytes the transfer announced and those that have arrived, for the progress bar.
    pub media_bytes_total: u64,
    pub media_bytes_received: u64,
    /// The transfer is the transcript alone; its media come in the next one.
    pub media_follows: bool,
    /// The chats that got a message or a call, by id. The words of the chat list are the client's,
    /// so it sets their previews.
    pub chats: Vec<String>,
    /// Once the transfer ended whole, a skip included: the fingerprint of the device it came from,
    /// for the platform to keep as this device's pin.
    pub sender_fingerprint: Option<Vec<u8>>,
}

impl ImportSummary {
    fn touch(&mut self, chat_id: String) {
        if !self.chats.contains(&chat_id) {
            self.chats.push(chat_id);
        }
    }
}

/// Where received media are sealed: `media/<id>` beside the store's file.
pub struct MediaPlace {
    key: Zeroizing<[u8; sealed_file::KEY_LEN]>,
    forbidden_cache: Option<PathBuf>,
}

impl MediaPlace {
    /// `forbidden_cache` is Android's `filesDir/media`, which older builds empty.
    ///
    /// # Errors
    /// The key is not 32 bytes.
    pub fn new(key: &[u8], forbidden_cache: Option<PathBuf>) -> Result<Self, SealError> {
        Ok(Self {
            key: Zeroizing::new(
                key.try_into()
                    .map_err(|_| SealError::InvalidKey(key.len()))?,
            ),
            forbidden_cache,
        })
    }

    /// `None` when the finished file is there already.
    fn begin(&self, store: &Store, media_id: &str) -> Result<Option<SealedMediaFile>, SealError> {
        let dir = store
            .path()
            .and_then(|file| file.parent())
            .ok_or_else(|| std::io::Error::other("a store in memory keeps no media"))?;
        match SealedMediaFile::begin(
            dir,
            media_id,
            &self.key[..],
            self.forbidden_cache.as_deref(),
        ) {
            Err(SealError::AlreadyPresent) => Ok(None),
            begun => begun.map(Some),
        }
    }
}

/// A record decoded outside the store's transaction, ready to be written inside it.
enum Row {
    Contact(ContactImport),
    Chat(ChatImport),
    Message {
        peer_id: String,
        message: Box<Message>,
        search_text: Option<String>,
    },
    Reaction(Reaction),
    Call {
        call: CallRecord,
        message: Box<Message>,
    },
}

impl Row {
    /// Write the row and count the outcome.
    fn apply(
        self,
        batch: &mut HistoryBatch<'_>,
        now_ms: i64,
        summary: &mut ImportSummary,
    ) -> Result<(), StoreError> {
        match self {
            Row::Contact(incoming) => {
                let id = incoming.id.clone();
                batch.merge_contact(&id, |held| incoming.merge(held, now_ms))?;
            }
            Row::Chat(chat) => {
                batch.ensure_chat(&chat.peer_id, chat.pin)?;
            }
            Row::Message {
                peer_id,
                message,
                search_text,
            } => match batch.insert_message(&peer_id, *message, search_text.as_deref())? {
                Some(chat_id) => {
                    summary.messages_added += 1;
                    summary.touch(chat_id);
                }
                None => summary.messages_kept += 1,
            },
            Row::Reaction(reaction) => match batch.insert_reaction(&reaction)? {
                HistoryReaction::Inserted => summary.reactions_added += 1,
                HistoryReaction::Kept => summary.reactions_kept += 1,
                HistoryReaction::MissingMessage => summary.reactions_missing_message += 1,
            },
            Row::Call { call, message } => {
                let peer_id = call.peer_user_id.clone();
                if batch.insert_call(call)? {
                    summary.calls_added += 1;
                    if let Some(chat_id) = batch.insert_message(&peer_id, *message, None)? {
                        summary.touch(chat_id);
                    }
                } else {
                    summary.calls_kept += 1;
                }
            }
        }
        Ok(())
    }
}

/// One incoming transfer. Only records and blobs its own receiver verified can reach the store.
#[must_use]
pub struct Import {
    /// `None` once the import finished or failed.
    receiver: Option<Receiver>,
    gate: MediaGate,
    own_account_id: String,
    held: Pin,
    place: MediaPlace,
    /// The blob being written. `None` between blobs, and through one whose file is here already.
    blob: Option<SealedMediaFile>,
    now_ms: i64,
    sender_fingerprint: Option<[u8; 32]>,
    summary: ImportSummary,
}

impl Import {
    /// `held` is the pin this device keeps for the device that linked it, `now_ms` the local time
    /// at the start (for contacts with no added-at in the transfer).
    pub fn new(
        source: Source,
        account_id: [u8; 16],
        held: Pin,
        place: MediaPlace,
        now_ms: i64,
    ) -> Self {
        Self {
            receiver: Some(Receiver::new(source, account_id)),
            gate: MediaGate::default(),
            own_account_id: records::dashed(&account_id)
                .expect("a 16-byte account has a dashed form"),
            held,
            place,
            blob: None,
            now_ms,
            sender_fingerprint: None,
            summary: ImportSummary::default(),
        }
    }

    /// The largest input block the next feed accepts. Zero means a stop for keys or completion.
    ///
    /// # Errors
    /// The import already finished or failed.
    pub fn need(&self) -> Result<usize, ImportError> {
        Ok(self.receiver.as_ref().ok_or(ImportError::Stopped)?.need())
    }

    /// Believe the sender or refuse it. `account` is every device the directory lists for our
    /// account: the one that vouches for the sender is among them. Over the network the result is
    /// the reply to write back; a file and a skip have none.
    ///
    /// # Errors
    /// The receiver was not awaiting keys, the account has no such device, or the device is not
    /// the pinned one and nobody trusted vouches for it.
    pub fn accept_sender(
        &mut self,
        keys: &dyn DeviceKeys,
        account: &[OfferedDevice<'_>],
    ) -> Result<Option<Vec<u8>>, ImportError> {
        let mut receiver = self.receiver.take().ok_or(ImportError::Stopped)?;
        let Status::AwaitKeys { sender_device_id } = receiver.status() else {
            return Err(HistoryFailure::Malformed.into());
        };
        let sender = hex::encode(sender_device_id);
        let (known, pin) = sender::believe(keys, &sender, account, &self.held)?
            .ok_or(ImportError::UnknownSender)?;
        let reply = receiver.accept(keys, &known, &pin)?;
        self.sender_fingerprint =
            Some(qr_fingerprint(&known.identity_public, &known.hybrid_public));
        self.receiver = Some(receiver);
        Ok(reply)
    }

    /// Read at most one requested block: its complete records in one transaction, then its media.
    ///
    /// # Errors
    /// The receiver refused the bytes, the store did not commit, or a media file could not be
    /// written. The import stops and drops the blob in progress. What earlier blocks wrote stays,
    /// as does its summary.
    pub fn feed(&mut self, store: &Store, data: &[u8]) -> Result<Status, ImportError> {
        let mut receiver = self.receiver.take().ok_or(ImportError::Stopped)?;
        let fed = self.feed_block(&mut receiver, store, data);
        if fed.is_ok() {
            self.receiver = Some(receiver);
        } else {
            self.blob = None;
        }
        fed
    }

    fn feed_block(
        &mut self,
        receiver: &mut Receiver,
        store: &Store,
        data: &[u8],
    ) -> Result<Status, ImportError> {
        if data.len() > receiver.need() {
            return Err(HistoryFailure::Malformed.into());
        }
        let (events, status) = receiver.feed(data)?;
        self.apply(store, events)?;
        Ok(status)
    }

    /// The input is over: the file ended or the socket closed. The caller must not drop trailing
    /// bytes after `Status::Done`: a feed after protocol EOF refuses them.
    ///
    /// # Errors
    /// The stream was cut short or the import already stopped.
    pub fn end_of_input(&mut self) -> Result<(), ImportError> {
        self.blob = None;
        self.receiver
            .take()
            .ok_or(ImportError::Stopped)?
            .end_of_input()?;
        self.summary.sender_fingerprint = self.sender_fingerprint.map(|f| f.to_vec());
        Ok(())
    }

    pub fn summary(&self) -> &ImportSummary {
        &self.summary
    }

    fn apply(&mut self, store: &Store, events: Vec<Event>) -> Result<(), ImportError> {
        // Counted on a copy: a batch that is refused or not committed counts nothing.
        let mut summary = self.summary.clone();
        let mut rows = Vec::new();
        let mut media = Vec::new();
        // Ahead of the gate: the first block of a media-only transfer may carry a blob already.
        self.read_manifest(store, &events, &mut summary)?;
        for gated in self.gate.filter(events) {
            match gated {
                Gated::Event(Event::Record { record_type, proto }) => {
                    rows.extend(self.decode(record_type, &proto, &mut summary)?);
                }
                Gated::Event(Event::Skipped { .. }) => summary.records_skipped += 1,
                Gated::Event(event) => media.push(event),
                Gated::Refused(_) => summary.media_refused += 1,
            }
        }
        if !rows.is_empty() {
            store.write_history_batch(|batch| {
                rows.into_iter()
                    .try_for_each(|row| row.apply(batch, self.now_ms, &mut summary))
            })?;
        }
        self.summary = summary;
        // The stream has no record after its first blob, so the rows are never behind the media.
        media
            .into_iter()
            .try_for_each(|event| self.receive_media(store, event))
    }

    /// What the transfer announces, and for one that brings media alone the ids the messages held
    /// here refer to.
    fn read_manifest(
        &mut self,
        store: &Store,
        events: &[Event],
        summary: &mut ImportSummary,
    ) -> Result<(), ImportError> {
        // The reader lets a manifest through only as the first record.
        let Some(Event::Record {
            record_type: record_type::MANIFEST,
            proto,
        }) = events.first()
        else {
            return Ok(());
        };
        let manifest = wire::manifest(proto)?;
        summary.media_bytes_total = manifest.media_byte_count;
        summary.media_follows = manifest.phase == PHASE_TRANSCRIPT;
        if !summary.media_follows
            && let Some(dir) = store.path().and_then(|file| file.parent())
        {
            // What an import killed in the middle of a blob left behind.
            sealed_file::remove_incomplete(dir)?;
        }
        if manifest.phase == PHASE_MEDIA {
            self.gate.expect(held_media(store)?);
        }
        Ok(())
    }

    /// The row a record asks for, if any.
    fn decode(
        &self,
        record_type: u8,
        proto: &[u8],
        summary: &mut ImportSummary,
    ) -> Result<Option<Row>, HistoryFailure> {
        Ok(Some(match record_type {
            record_type::CONTACT => Row::Contact(ContactImport::decode(proto)?),
            record_type::CHAT => Row::Chat(project::import_chat(proto)?),
            record_type::MESSAGE => match project::import_message(proto, &self.own_account_id)? {
                MessageImport::Row { peer_id, message } => Row::Message {
                    peer_id,
                    search_text: project::body_of(&message.body)
                        .and_then(|body| records::words(&body)),
                    message,
                },
                MessageImport::UnknownBody => {
                    summary.records_skipped += 1;
                    return Ok(None);
                }
            },
            record_type::REACTION => Row::Reaction(project::import_reaction(proto, self.now_ms)?),
            record_type::CALL => {
                let call = project::import_call(proto, "", self.now_ms)?;
                Row::Call {
                    message: Box::new(project::call_message(&call, &self.own_account_id)),
                    call,
                }
            }
            // A peer's device as the sender knew it. This device learns a peer's devices from the
            // directory and their certificates: a list kept from a transfer would be taken for the
            // whole set to send to.
            _ => return Ok(None),
        }))
    }

    fn receive_media(&mut self, store: &Store, event: Event) -> Result<(), ImportError> {
        match event {
            Event::MediaStart { media_id, .. } => {
                self.blob = self.place.begin(store, &media_id)?;
                if self.blob.is_none() {
                    self.summary.media_kept += 1;
                }
            }
            Event::MediaBytes(bytes) => {
                if let Some(blob) = &mut self.blob {
                    blob.push(&bytes)?;
                }
                self.summary.media_bytes_received += bytes.len() as u64;
            }
            Event::MediaEnd => {
                if let Some(blob) = self.blob.take() {
                    match blob.commit() {
                        // The message was opened meanwhile and its file downloaded.
                        Err(SealError::AlreadyPresent) => self.summary.media_kept += 1,
                        done => {
                            done?;
                            self.summary.media_added += 1;
                        }
                    }
                }
            }
            Event::Record { .. } | Event::Skipped { .. } | Event::End => {}
        }
        Ok(())
    }
}

/// The media every message held here names.
fn held_media(store: &Store) -> Result<Vec<String>, StoreError> {
    let mut ids = Vec::new();
    let mut after: Option<(String, String)> = None;
    loop {
        let place = after.as_ref().map(|(key, id)| (key.as_str(), id.as_str()));
        let page = store.all_messages_after(place, HELD_PAGE)?;
        let Some(last) = page.last() else {
            return Ok(ids);
        };
        after = Some((last.order_key.clone(), last.id.clone()));
        let bodies = page.iter().filter_map(|m| project::body_of(&m.body));
        ids.extend(
            bodies
                .flat_map(|body| records::media_refs(&body))
                .map(|r| r.id),
        );
    }
}
