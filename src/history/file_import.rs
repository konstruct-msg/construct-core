//! Apply verified CTHF transcript rows to the existing store. A device hint is compared with
//! local data, never used to choose a new send target. Calls go to the app's call log only.
//! Do not expose this #314 slice to Android until call presentation is wired. Local media stays
//! refused: CTS1 can be written beside the database, but not into the cache an old build deletes.

use construct_store::{
    CallRecord, HistoryBatch, HistoryReaction, Message, PeerDevice, Reaction, Store, StoreError,
};

use super::cth1::Event;
use super::frames::{KnownKeys, Pin};
use super::project::{self, ChatImport, ContactImport, MessageImport};
use super::session::{DeviceKeys, Receiver, Source, Status};
use super::{HistoryFailure, record_type, records};

/// A failure stops this reader. A retry opens the file again against the same store.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum FileImportError {
    #[error(transparent)]
    History(#[from] HistoryFailure),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("history record type {0:#04x} is not handled by the file importer")]
    UnsupportedRecord(u8),
    #[error("the history reader has stopped")]
    Stopped,
}

/// What this run did, including a run that ended with an error: only committed batches count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct FileImportSummary {
    pub messages_added: u64,
    pub messages_kept: u64,
    pub records_skipped: u64,
    pub reactions_added: u64,
    pub reactions_kept: u64,
    pub reactions_missing_message: u64,
    /// Rows of the application's call log, not call bubbles.
    pub calls_added: u64,
    pub calls_kept: u64,
    /// Device hints are compared and dropped; none of these records an identity or a route.
    pub device_hints_matched: u64,
    pub device_hints_unmatched: u64,
    pub device_hints_invalid: u64,
}

/// A record decoded outside the store's transaction, ready to be written inside it.
enum Row {
    Contact(ContactImport),
    Chat(ChatImport),
    Message {
        peer_id: String,
        message: Box<Message>,
    },
    Reaction(Reaction),
    Call(CallRecord),
    PeerHint(PeerDevice),
}

impl Row {
    /// Write the row, or for a device hint only compare it, and count the outcome.
    fn apply(
        self,
        batch: &mut HistoryBatch<'_>,
        now_ms: i64,
        summary: &mut FileImportSummary,
    ) -> Result<(), StoreError> {
        let count = match self {
            Row::Contact(incoming) => {
                let id = incoming.id.clone();
                return batch.merge_contact(&id, |held| incoming.merge(held, now_ms));
            }
            Row::Chat(chat) => return batch.ensure_chat(&chat.peer_id, chat.pin).map(drop),
            // Search projection and previews stay in the full importer scope.
            Row::Message { peer_id, message } => {
                if batch.insert_message(&peer_id, *message, None)? {
                    &mut summary.messages_added
                } else {
                    &mut summary.messages_kept
                }
            }
            Row::Reaction(reaction) => match batch.insert_reaction(&reaction)? {
                HistoryReaction::Inserted => &mut summary.reactions_added,
                HistoryReaction::Kept => &mut summary.reactions_kept,
                HistoryReaction::MissingMessage => &mut summary.reactions_missing_message,
            },
            Row::Call(call) => {
                if batch.insert_call(call)? {
                    &mut summary.calls_added
                } else {
                    &mut summary.calls_kept
                }
            }
            Row::PeerHint(hint) => {
                if batch.matches_device_hint(&hint)? {
                    &mut summary.device_hints_matched
                } else {
                    &mut summary.device_hints_unmatched
                }
            }
        };
        *count += 1;
        Ok(())
    }
}

/// One CTHF file after Flow A (the new device scanned the offering device's QR).
///
/// Only this receiver's verified events can reach the store. File and key-directory I/O belong
/// to the caller. No imported message changes a held message, unread count or stream cursor.
#[must_use]
pub struct FileTranscriptImport {
    /// `None` once the import finished or failed.
    receiver: Option<Receiver>,
    own_account_id: String,
    pin: Pin,
    now_ms: i64,
    summary: FileImportSummary,
}

impl FileTranscriptImport {
    /// `account_id` is the current account, `fingerprint` the one named by the offer QR, and
    /// `now_ms` the local time at the start of import (for contacts with no added-at in the file).
    /// No directory-only fallback: without a fingerprint this Flow A import cannot start.
    pub fn new(account_id: [u8; 16], fingerprint: [u8; 32], now_ms: i64) -> Self {
        Self {
            receiver: Some(Receiver::new(Source::File, account_id)),
            own_account_id: records::dashed(&account_id)
                .expect("a 16-byte account has a dashed form"),
            pin: Pin::Fingerprint(fingerprint),
            now_ms,
            summary: FileImportSummary::default(),
        }
    }

    /// The largest input block the next feed accepts. Zero means a stop for keys or completion.
    ///
    /// # Errors
    /// The import already finished or failed.
    pub fn need(&self) -> Result<usize, FileImportError> {
        Ok(self
            .receiver
            .as_ref()
            .ok_or(FileImportError::Stopped)?
            .need())
    }

    /// Verify the named source using its public keys from this account's directory.
    ///
    /// # Errors
    /// The receiver was not awaiting keys, or the header, directory keys or QR pin did not agree.
    pub fn accept_source(
        &mut self,
        keys: &dyn DeviceKeys,
        known: &KnownKeys,
    ) -> Result<(), FileImportError> {
        let mut receiver = self.receiver.take().ok_or(FileImportError::Stopped)?;
        receiver.accept(keys, known, &self.pin)?;
        self.receiver = Some(receiver);
        Ok(())
    }

    /// Read at most one requested block, then apply its complete records in one transaction.
    /// A rejected record never leaves earlier writes from this batch in the store.
    ///
    /// # Errors
    /// The receiver rejected the bytes, the batch contains an unsupported record, or the store did
    /// not commit. The reader stops. Previously committed batches remain, as does their summary.
    pub fn feed(&mut self, store: &Store, data: &[u8]) -> Result<Status, FileImportError> {
        let mut receiver = self.receiver.take().ok_or(FileImportError::Stopped)?;
        if data.len() > receiver.need() {
            return Err(HistoryFailure::Malformed.into());
        }
        let (events, status) = receiver.feed(data)?;
        self.apply_batch(store, events)?;
        self.receiver = Some(receiver);
        Ok(status)
    }

    /// Close the reader at the file's actual end. The caller must not drop trailing bytes after
    /// seeing `Status::Done`: if more bytes exist, a feed after protocol EOF rejects them.
    ///
    /// # Errors
    /// The stream was cut short or the reader already stopped.
    pub fn end_of_input(&mut self) -> Result<(), FileImportError> {
        self.receiver
            .take()
            .ok_or(FileImportError::Stopped)?
            .end_of_input()?;
        Ok(())
    }

    pub fn summary(&self) -> FileImportSummary {
        self.summary
    }

    fn apply_batch(&mut self, store: &Store, events: Vec<Event>) -> Result<(), FileImportError> {
        // Counted on a copy: a batch that is refused or not committed counts nothing.
        let mut summary = self.summary;
        let mut rows = Vec::new();
        for event in events {
            rows.extend(self.decode(event, &mut summary)?);
        }
        if !rows.is_empty() {
            store.write_history_batch(|batch| {
                rows.into_iter()
                    .try_for_each(|row| row.apply(batch, self.now_ms, &mut summary))
            })?;
        }
        self.summary = summary;
        Ok(())
    }

    /// The row an event asks for, if any. A record this version cannot use is counted here.
    fn decode(
        &self,
        event: Event,
        summary: &mut FileImportSummary,
    ) -> Result<Option<Row>, FileImportError> {
        let (record_type, proto) = match event {
            Event::Record { record_type, proto } => (record_type, proto),
            Event::Skipped { .. } => {
                summary.records_skipped += 1;
                return Ok(None);
            }
            Event::MediaStart { .. } | Event::MediaBytes(_) | Event::MediaEnd => {
                return Err(FileImportError::UnsupportedRecord(record_type::MEDIA_BLOB));
            }
            Event::End => return Ok(None),
        };
        Ok(Some(match record_type {
            record_type::MANIFEST => return Ok(None),
            record_type::CONTACT => Row::Contact(ContactImport::decode(&proto)?),
            record_type::CHAT => Row::Chat(project::import_chat(&proto)?),
            record_type::MESSAGE => match project::import_message(&proto, &self.own_account_id)? {
                MessageImport::Row { peer_id, message } => Row::Message { peer_id, message },
                MessageImport::UnknownBody => {
                    summary.records_skipped += 1;
                    return Ok(None);
                }
            },
            record_type::REACTION => Row::Reaction(project::import_reaction(&proto, self.now_ms)?),
            record_type::CALL => Row::Call(project::import_call(&proto, "", self.now_ms)?),
            record_type::PEER_DEVICE => match project::import_peer_device(&proto, self.now_ms)? {
                Some(hint) => Row::PeerHint(hint),
                None => {
                    summary.device_hints_invalid += 1;
                    return Ok(None);
                }
            },
            other => return Err(FileImportError::UnsupportedRecord(other)),
        }))
    }
}
