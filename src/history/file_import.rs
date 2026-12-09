//! Apply verified CTHF transcript rows to the existing store. A device hint is compared with
//! local data, never used to choose a new send target. Calls go to the app's call log only.
//! Do not expose this #314 slice to Android until call presentation is wired. Local media stays
//! refused: CTS1 can be written beside the database, but not into the cache an old build deletes.

use construct_store::{
    CallRecord, HistoryReaction, Message, PeerDevice, Reaction, Store, StoreError,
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

/// The cumulative effect of this run, including if it ended with an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct FileImportSummary {
    pub inserted: usize,
    pub kept: usize,
    pub skipped: usize,
    pub reactions: ReactionImportSummary,
    pub calls: CallImportSummary,
    pub device_hints: DeviceHintSummary,
}

/// Effects of importing reaction records, separate from the message counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct ReactionImportSummary {
    pub inserted: usize,
    pub kept: usize,
    pub missing_message: usize,
}

/// Counts of application call-log rows, not call bubbles or calls made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct CallImportSummary {
    pub inserted: usize,
    pub kept: usize,
}

/// Device hints are observations only. None of these outcomes records an identity or a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct DeviceHintSummary {
    pub matched_local: usize,
    pub unmatched: usize,
    pub invalid: usize,
}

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

/// One CTHF file after Flow A (the new device scanned the offering device's QR).
///
/// Only this receiver's verified events can reach the store. File and key-directory I/O belong
/// to the caller. No imported message changes a held message, unread count or stream cursor.
#[must_use]
pub struct FileTranscriptImport<'store> {
    store: &'store Store,
    state: FileTranscriptState,
}

/// Parser and accounting state, separate from the store's lifetime for the FFI handle.
pub(crate) struct FileTranscriptState {
    receiver: Option<Receiver>,
    own_account_id: String,
    pin: Pin,
    now_ms: i64,
    summary: FileImportSummary,
}

impl<'store> FileTranscriptImport<'store> {
    /// `account_id` is the current account, `fingerprint` the one named by the offer QR, and
    /// `now_ms` the local time at the start of import (for contacts with no added-at in the file).
    /// No directory-only fallback: without a fingerprint this Flow A import cannot start.
    pub fn new(
        store: &'store Store,
        account_id: [u8; 16],
        fingerprint: [u8; 32],
        now_ms: i64,
    ) -> Self {
        Self {
            store,
            state: FileTranscriptState::new(account_id, fingerprint, now_ms),
        }
    }

    /// The largest input block the next feed accepts. Zero means a stop for keys or completion.
    ///
    /// # Errors
    /// The import already finished or failed.
    pub fn need(&self) -> Result<usize, FileImportError> {
        self.state.need()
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
        self.state.accept_source(keys, known)
    }

    /// Read at most one requested block and apply its complete records in one transaction.
    ///
    /// # Errors
    /// The receiver rejected the bytes, the batch contains an unsupported record, or the store did
    /// not commit. The reader stops. Previously committed batches remain, as does their summary.
    pub fn feed(&mut self, data: &[u8]) -> Result<Status, FileImportError> {
        self.state.feed(self.store, data)
    }

    /// Close at actual file EOF. Feed any trailing bytes before calling this method.
    ///
    /// # Errors
    /// The stream was cut short or the reader already stopped.
    pub fn end_of_input(&mut self) -> Result<(), FileImportError> {
        self.state.end_of_input()
    }

    pub fn summary(&self) -> FileImportSummary {
        self.state.summary()
    }
}

impl FileTranscriptState {
    pub(crate) fn new(account_id: [u8; 16], fingerprint: [u8; 32], now_ms: i64) -> Self {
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
    pub(crate) fn feed(&mut self, store: &Store, data: &[u8]) -> Result<Status, FileImportError> {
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
        let mut rows = Vec::new();
        let mut skipped = 0;
        let mut invalid_hints = 0;
        for event in events {
            match event {
                Event::Record {
                    record_type: record_type::CONTACT,
                    proto,
                } => rows.push(Row::Contact(ContactImport::decode(&proto)?)),
                Event::Record {
                    record_type: record_type::CHAT,
                    proto,
                } => rows.push(Row::Chat(project::import_chat(&proto)?)),
                Event::Record {
                    record_type: record_type::MESSAGE,
                    proto,
                } => match project::import_message(&proto, &self.own_account_id)? {
                    MessageImport::Row { peer_id, message } => {
                        rows.push(Row::Message { peer_id, message })
                    }
                    MessageImport::UnknownBody => skipped += 1,
                },
                Event::Record {
                    record_type: record_type::REACTION,
                    proto,
                } => rows.push(Row::Reaction(project::import_reaction(
                    &proto,
                    self.now_ms,
                )?)),
                Event::Record {
                    record_type: record_type::CALL,
                    proto,
                } => rows.push(Row::Call(project::import_call(&proto, "", self.now_ms)?)),
                Event::Record {
                    record_type: record_type::PEER_DEVICE,
                    proto,
                } => match project::import_peer_device(&proto, self.now_ms)? {
                    Some(hint) => rows.push(Row::PeerHint(hint)),
                    None => invalid_hints += 1,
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
        let effect = if rows.is_empty() {
            FileImportSummary::default()
        } else {
            store.write_history_batch(|batch| {
                let mut effect = FileImportSummary::default();
                for row in rows {
                    match row {
                        Row::Contact(incoming) => {
                            let id = incoming.id.clone();
                            batch.merge_contact(&id, |current| {
                                incoming.merge(current, self.now_ms)
                            })?;
                        }
                        Row::Chat(chat) => {
                            batch.ensure_chat(&chat.peer_id, chat.pin)?;
                        }
                        Row::Message { peer_id, message } => {
                            // Search projection and previews stay in the full importer scope.
                            if batch.insert_message(&peer_id, *message, None)? {
                                effect.inserted += 1;
                            } else {
                                effect.kept += 1;
                            }
                        }
                        Row::Reaction(reaction) => match batch.insert_reaction(&reaction)? {
                            HistoryReaction::Inserted => effect.reactions.inserted += 1,
                            HistoryReaction::Kept => effect.reactions.kept += 1,
                            HistoryReaction::MissingMessage => {
                                effect.reactions.missing_message += 1
                            }
                        },
                        Row::Call(call) => {
                            if batch.insert_call(call)? {
                                effect.calls.inserted += 1;
                            } else {
                                effect.calls.kept += 1;
                            }
                        }
                        Row::PeerHint(hint) => {
                            if batch.matches_device_hint(&hint)? {
                                effect.device_hints.matched_local += 1;
                            } else {
                                effect.device_hints.unmatched += 1;
                            }
                        }
                    }
                }
                Ok(effect)
            })?
        };
        self.summary.inserted += effect.inserted;
        self.summary.kept += effect.kept;
        self.summary.skipped += skipped;
        self.summary.reactions.inserted += effect.reactions.inserted;
        self.summary.reactions.kept += effect.reactions.kept;
        self.summary.reactions.missing_message += effect.reactions.missing_message;
        self.summary.calls.inserted += effect.calls.inserted;
        self.summary.calls.kept += effect.calls.kept;
        self.summary.device_hints.matched_local += effect.device_hints.matched_local;
        self.summary.device_hints.unmatched += effect.device_hints.unmatched;
        self.summary.device_hints.invalid += invalid_hints;
        Ok(())
    }
}
