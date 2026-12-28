//! One history transfer into the open store: over the local network or from a file, transcript
//! and media. The platform moves bytes and fetches our account's devices; what a record becomes,
//! which device is believed and where a blob goes is decided here, once for every client
//! (`construct-docs/decisions/one-history-stream-three-keys.md`).
//!
//! The import only adds. A held message, reaction, call or file is never replaced, and nothing
//! here moves an unread count or the stream cursor.
//!
//! `Import::shared_chat` takes something else: one chat, from a contact, for our new account
//! (`construct-docs/decisions/a-contact-hands-over-the-shared-chat.md`). Nothing proves its words
//! but that contact's, so the person is asked first, and it is held to what they were shown.

use construct_store::sealed_file::{self, SealError, SealedMediaFile};
use construct_store::{
    CallRecord, HistoryBatch, HistoryReaction, Message, Reaction, Store, StoreError,
};

use crate::crypto::device_certificate::OfferedDevice;

use super::cth1::Event;
use super::discovery::qr_fingerprint;
use super::media_gate::{Gated, MediaGate};
use super::media_place::MediaPlace;
use super::pins::Pins;
use super::project::{self, ChatImport, ContactImport, MessageImport, Parties};
use super::session::{DeviceKeys, Receiver, Source, Status};
use super::{HistoryFailure, phase, record_type, records, trust, wire};

/// Messages read at a time when the store is asked which media its messages name.
const HELD_PAGE: u32 = 500;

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
    /// The account it should come from lists no device with the id the transfer names.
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
    /// Once the transfer ended whole, a skip included: what this device's pins are now, for the
    /// platform to keep (`Pins::to_bytes`).
    pub pins: Option<Vec<u8>>,
}

impl ImportSummary {
    fn touch(&mut self, chat_id: String) {
        if !self.chats.contains(&chat_id) {
            self.chats.push(chat_id);
        }
    }

    fn count(&mut self, reaction: HistoryReaction) {
        match reaction {
            HistoryReaction::Inserted => self.reactions_added += 1,
            HistoryReaction::Kept => self.reactions_kept += 1,
            HistoryReaction::MissingMessage => self.reactions_missing_message += 1,
        }
    }
}

/// The chat a contact hands over, in their words: what the person is shown before they take it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedChatOffer {
    pub from_account: String,
    /// The accounts of ours it was with, as the contact says.
    pub past_accounts: Vec<String>,
    pub messages: u64,
    pub media_bytes: u64,
    pub first_message_ms: i64,
    pub last_message_ms: i64,
}

/// A chat being handed over: from whom it was asked for, and what they said it is.
struct SharedChat {
    from_account: String,
    offer: Option<SharedChatOffer>,
    received: u64,
}

impl SharedChat {
    /// What the first record says, once it holds together.
    fn read(
        &self,
        manifest: &wire::ManifestFields,
        own_account_id: &str,
    ) -> Result<SharedChatOffer, HistoryFailure> {
        let chat = manifest
            .shared_chat
            .as_ref()
            .ok_or(HistoryFailure::EnvelopeManifestMismatch)?;
        let from_account = records::dashed(&chat.from_account).ok_or(HistoryFailure::Malformed)?;
        if from_account != self.from_account {
            return Err(HistoryFailure::EnvelopeManifestMismatch);
        }
        let past_accounts: Vec<String> = chat
            .past_accounts
            .iter()
            .map(|raw| records::dashed(raw))
            .collect::<Option<_>>()
            .ok_or(HistoryFailure::Malformed)?;
        // Neither the contact nor the account we have now is a past one of ours: a copy says
        // nothing of what this account wrote.
        let is_past = |id: &String| *id != from_account && id != own_account_id;
        if past_accounts.is_empty()
            || !past_accounts.iter().all(is_past)
            || manifest.phase == phase::MEDIA
            || manifest.message_count == 0
            || chat.first_message_ms > chat.last_message_ms
        {
            return Err(HistoryFailure::Malformed);
        }
        Ok(SharedChatOffer {
            from_account,
            past_accounts,
            messages: manifest.message_count,
            media_bytes: manifest.media_byte_count,
            first_message_ms: chat.first_message_ms,
            last_message_ms: chat.last_message_ms,
        })
    }

    fn parties(&self) -> Result<Parties, HistoryFailure> {
        let offer = self.offer.as_ref().ok_or(HistoryFailure::RecordOrder)?;
        Ok(Parties {
            from_account: offer.from_account.clone(),
            past_accounts: offer.past_accounts.clone(),
        })
    }

    /// The person agreed to so many messages of such a time, not to others.
    fn admit(&mut self, message: &Message) -> Result<(), HistoryFailure> {
        let offer = self.offer.as_ref().ok_or(HistoryFailure::RecordOrder)?;
        self.received += 1;
        if self.received > offer.messages
            || !(offer.first_message_ms..=offer.last_message_ms).contains(&message.timestamp)
        {
            return Err(HistoryFailure::Malformed);
        }
        Ok(())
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
    CopiedReaction {
        reaction: Reaction,
        from_account: String,
    },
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
            Row::Reaction(reaction) => summary.count(batch.insert_reaction(&reaction)?),
            Row::CopiedReaction {
                reaction,
                from_account,
            } => summary.count(batch.insert_copied_reaction(&reaction, &from_account)?),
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
    held: Pins,
    place: MediaPlace,
    /// The blob being written. `None` between blobs, and through one whose file is here already.
    blob: Option<SealedMediaFile>,
    now_ms: i64,
    sender: Option<[u8; 32]>,
    shared: Option<SharedChat>,
    summary: ImportSummary,
}

impl Import {
    /// `held` are the devices of the account this one was shown, `now_ms` the local time
    /// at the start (for contacts with no added-at in the transfer).
    pub fn new(
        source: Source,
        account_id: [u8; 16],
        held: Pins,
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
            sender: None,
            shared: None,
            summary: ImportSummary::default(),
        }
    }

    /// The chat `from_account` had with a past account of ours, over the local network, from
    /// whoever scanned the code this device shows with `code_secret` in it. `accept_sender` then
    /// takes the devices of that contact, and after `Status::AwaitConsent` the person is asked.
    pub fn shared_chat(
        account_id: [u8; 16],
        from_account: &str,
        code_secret: &[u8; 32],
        place: MediaPlace,
        now_ms: i64,
    ) -> Self {
        // The contact's devices are the directory's word, and the secret in the key is what a
        // server that answers with its own does not have.
        let held = Pins::DirectoryOnly;
        Self {
            receiver: Some(Receiver::shared_chat(account_id, code_secret)),
            shared: Some(SharedChat {
                from_account: from_account.to_lowercase(),
                offer: None,
                received: 0,
            }),
            ..Self::new(Source::Nearby, account_id, held, place, now_ms)
        }
    }

    /// What the contact hands over, once they said it.
    pub fn offer(&self) -> Option<&SharedChatOffer> {
        self.shared.as_ref()?.offer.as_ref()
    }

    /// The person takes the chat: the answer to write back. Until then no message leaves the other
    /// device, and nothing is written here.
    ///
    /// # Errors
    /// Nobody waits for an answer.
    pub fn consent(&mut self) -> Result<Vec<u8>, ImportError> {
        let receiver = self.receiver.as_mut().ok_or(ImportError::Stopped)?;
        Ok(receiver.consent()?.to_vec())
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
    /// The receiver was not awaiting keys, the account has no such device, or the device is not a
    /// pinned one and nobody trusted vouches for it.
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
        let (known, pin) = trust::believe(keys, &sender, account, &self.held)?
            .ok_or(ImportError::UnknownSender)?;
        let reply = receiver.accept(keys, &known, &pin)?;
        self.sender = Some(qr_fingerprint(&known.identity_public, &known.hybrid_public));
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
        self.summary.pins = self
            .sender
            // A contact's device is no device of ours.
            .filter(|_| self.shared.is_none())
            .and_then(|sender| self.held.after_transfer(sender).to_bytes());
        Ok(())
    }

    pub fn summary(&self) -> &ImportSummary {
        &self.summary
    }

    fn apply(&mut self, store: &Store, events: Vec<Event>) -> Result<(), ImportError> {
        // Counted on a copy: a batch that is refused or not committed counts nothing.
        let mut summary = self.summary.clone();
        let mut shared = self.shared.take();
        let done = self.apply_events(store, events, shared.as_mut(), &mut summary);
        self.shared = shared;
        let media = done?;
        self.summary = summary;
        // The stream has no record after its first blob, so the rows are never behind the media.
        media
            .into_iter()
            .try_for_each(|event| self.receive_media(store, event))
    }

    /// Writes the records and gives back the media events.
    fn apply_events(
        &mut self,
        store: &Store,
        events: Vec<Event>,
        mut shared: Option<&mut SharedChat>,
        summary: &mut ImportSummary,
    ) -> Result<Vec<Event>, ImportError> {
        let mut rows = Vec::new();
        let mut media = Vec::new();
        // Ahead of the gate: the first block of a media-only transfer may carry a blob already.
        self.read_manifest(store, &events, shared.as_deref_mut(), summary)?;
        for gated in self.gate.filter(events) {
            match gated {
                Gated::Event(Event::Record { record_type, proto }) => {
                    rows.extend(match shared.as_deref_mut() {
                        Some(chat) => self.decode_shared(record_type, &proto, chat, summary)?,
                        None => self.decode(record_type, &proto, summary)?,
                    });
                }
                Gated::Event(Event::Skipped { .. }) => summary.records_skipped += 1,
                Gated::Event(event) => media.push(event),
                Gated::Refused(_) => summary.media_refused += 1,
            }
        }
        if !rows.is_empty() {
            store.write_history_batch(|batch| {
                rows.into_iter()
                    .try_for_each(|row| row.apply(batch, self.now_ms, summary))
            })?;
        }
        Ok(media)
    }

    /// What the transfer announces, and for one that brings media alone the ids the messages held
    /// here refer to.
    fn read_manifest(
        &mut self,
        store: &Store,
        events: &[Event],
        shared: Option<&mut SharedChat>,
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
        summary.media_follows = manifest.phase == phase::TRANSCRIPT && shared.is_none();
        if let Some(chat) = shared {
            chat.offer = Some(chat.read(&manifest, &self.own_account_id)?);
        }
        if manifest.phase != phase::TRANSCRIPT
            && let Some(dir) = store.path().and_then(|file| file.parent())
        {
            // What an import killed in the middle of a blob left behind.
            sealed_file::remove_incomplete(dir)?;
        }
        if manifest.phase == phase::MEDIA {
            self.gate.expect(held_media(store)?);
        }
        Ok(())
    }

    /// The same for a chat a contact hands over. The reader lets nothing but messages and reactions
    /// come here.
    fn decode_shared(
        &self,
        record_type: u8,
        proto: &[u8],
        chat: &mut SharedChat,
        summary: &mut ImportSummary,
    ) -> Result<Option<Row>, HistoryFailure> {
        let parties = match record_type {
            record_type::MESSAGE | record_type::REACTION => chat.parties()?,
            _ => return Ok(None),
        };
        if record_type == record_type::REACTION {
            let (own, now) = (&self.own_account_id, self.now_ms);
            return Ok(Some(Row::CopiedReaction {
                reaction: project::import_shared_reaction(proto, &parties, own, now)?,
                from_account: parties.from_account,
            }));
        }
        let imported = project::import_shared_message(proto, &parties)?;
        if let MessageImport::Row { message, .. } = &imported {
            chat.admit(message)?;
        }
        Ok(message_row(imported, summary))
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
            record_type::MESSAGE => {
                let imported = project::import_message(proto, &self.own_account_id)?;
                return Ok(message_row(imported, summary));
            }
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

fn message_row(imported: MessageImport, summary: &mut ImportSummary) -> Option<Row> {
    match imported {
        MessageImport::Row { peer_id, message } => Some(Row::Message {
            peer_id,
            search_text: project::body_of(&message.body).and_then(|body| records::words(&body)),
            message,
        }),
        MessageImport::UnknownBody => {
            summary.records_skipped += 1;
            None
        }
    }
}

/// The media every message held here names.
pub(super) fn held_media(store: &Store) -> Result<Vec<String>, StoreError> {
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
