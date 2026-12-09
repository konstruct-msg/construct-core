//! Apply verified CTHF message batches to the existing store. The first #314 slice works with
//! chats that already exist. It refuses contacts, chat records, reactions and media rather than
//! presenting a partial import as success. Do not expose it to Android until those handlers and
//! the local media contract land.

use construct_store::{Store, StoreError};

use super::cth1::Event;
use super::frames::{KnownKeys, Pin};
use super::project::{self, MessageImport};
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
    #[error("the history message has no chat in this store")]
    MissingChat,
    #[error("history record type {0:#04x} is not handled by the message importer")]
    UnsupportedRecord(u8),
    #[error("the history reader has stopped")]
    Stopped,
}

/// The cumulative effect of this run, including if it ended with an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct FileImportSummary {
    pub inserted: usize,
    pub kept: usize,
    pub skipped: usize,
}

/// One CTHF file after Flow A (the new device scanned the offering device's QR).
///
/// Only this receiver's verified events can reach the store. File and key-directory I/O belong
/// to the caller. No imported message changes a held row, an unread count or a stream cursor.
#[must_use]
pub struct FileMessageImport<'store> {
    store: &'store Store,
    receiver: Option<Receiver>,
    own_account_id: String,
    pin: Pin,
    summary: FileImportSummary,
}

impl<'store> FileMessageImport<'store> {
    /// `account_id` is the current account and `fingerprint` is the one named by the offer QR.
    /// No directory-only fallback: without a fingerprint this Flow A import cannot start.
    pub fn new(store: &'store Store, account_id: [u8; 16], fingerprint: [u8; 32]) -> Self {
        Self {
            store,
            receiver: Some(Receiver::new(Source::File, account_id)),
            own_account_id: records::dashed(&account_id)
                .expect("a 16-byte account has a dashed form"),
            pin: Pin::Fingerprint(fingerprint),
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

    /// Read at most one requested block, then apply its complete message records in one
    /// transaction. An invalid record never leaves earlier records from this batch in the store.
    ///
    /// # Errors
    /// The receiver rejected the bytes, a record or chat was unsupported here, or the store did
    /// not commit. The reader stops. Previously committed batches remain, as does their summary.
    pub fn feed(&mut self, data: &[u8]) -> Result<Status, FileImportError> {
        let mut receiver = self.receiver.take().ok_or(FileImportError::Stopped)?;
        if data.len() > receiver.need() {
            return Err(HistoryFailure::Malformed.into());
        }
        let (events, status) = receiver.feed(data)?;
        self.apply_batch(events)?;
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

    fn apply_batch(&mut self, events: Vec<Event>) -> Result<(), FileImportError> {
        let mut rows = Vec::new();
        let mut skipped = 0;
        for event in events {
            match event {
                Event::Record {
                    record_type: record_type::MESSAGE,
                    proto,
                } => match project::import_message(&proto, &self.own_account_id)? {
                    MessageImport::Row {
                        peer_id,
                        mut message,
                    } => {
                        let chat = self
                            .store
                            .chat_for_peer(&peer_id)?
                            .ok_or(FileImportError::MissingChat)?;
                        message.chat_id = chat.id;
                        // Search projection and previews are part of the full transcript importer.
                        rows.push((*message, None));
                    }
                    MessageImport::UnknownBody => skipped += 1,
                },
                Event::Record {
                    record_type: record_type::MANIFEST,
                    ..
                }
                | Event::End => {}
                Event::Skipped { .. } => skipped += 1,
                Event::Record { record_type, .. } => {
                    return Err(FileImportError::UnsupportedRecord(record_type));
                }
                Event::MediaStart { .. } | Event::MediaBytes(_) | Event::MediaEnd => {
                    return Err(FileImportError::UnsupportedRecord(record_type::MEDIA_BLOB));
                }
            }
        }
        // The store resolves message-id conflicts and FK failures inside the transaction. No
        // read-before-insert race and no second writer can update an existing message here.
        let inserted = if rows.is_empty() {
            0
        } else {
            self.store.insert_messages(&rows)?.len()
        };
        self.summary.inserted += inserted;
        self.summary.kept += rows.len() - inserted;
        self.summary.skipped += skipped;
        Ok(())
    }
}
