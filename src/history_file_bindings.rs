//! Flow A file import over the same store handle used by the live client.

use std::sync::{Arc, Mutex, MutexGuard};

use crate::history::file_import::{FileImportError, FileImportSummary, FileTranscriptState};
use crate::history::record_type;
use crate::local_store_bindings::{LocalStore, LocalStoreError};
use crate::uniffi_bindings::{HistoryError, HistoryKnownKeys, HistoryStatus, OrchestratorCore};

/// Failures a file picker can report without parsing error messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HistoryFileImportError {
    #[error("{reason}")]
    Protocol { reason: HistoryError },
    #[error("this build does not import media")]
    MediaUnsupported,
    #[error("unsupported history record type {record_type:#04x}")]
    UnsupportedRecord { record_type: u8 },
    #[error("the open store is no longer available")]
    StoreClosed,
    #[error("the store could not apply this batch")]
    Storage,
    #[error("the history reader has stopped")]
    Stopped,
}

impl From<HistoryError> for HistoryFileImportError {
    fn from(reason: HistoryError) -> Self {
        Self::Protocol { reason }
    }
}

impl From<FileImportError> for HistoryFileImportError {
    fn from(error: FileImportError) -> Self {
        match error {
            FileImportError::History(reason) => HistoryError::from(reason).into(),
            FileImportError::UnsupportedRecord(record_type::MEDIA_BLOB) => Self::MediaUnsupported,
            FileImportError::UnsupportedRecord(record_type) => {
                Self::UnsupportedRecord { record_type }
            }
            FileImportError::Store(_) => Self::Storage,
            FileImportError::Stopped => Self::Stopped,
        }
    }
}

impl From<LocalStoreError> for HistoryFileImportError {
    fn from(error: LocalStoreError) -> Self {
        match error {
            LocalStoreError::Closed => Self::StoreClosed,
            _ => Self::Storage,
        }
    }
}

/// Counts for this run only; on failure they describe the already committed prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryFileImportSummary {
    pub messages_added: u64,
    pub messages_kept: u64,
    pub records_skipped: u64,
    pub reactions_added: u64,
    pub reactions_kept: u64,
    pub reactions_missing_message: u64,
    pub calls_added: u64,
    pub calls_kept: u64,
    pub device_hints_matched: u64,
    pub device_hints_unmatched: u64,
    pub device_hints_invalid: u64,
}

impl From<FileImportSummary> for HistoryFileImportSummary {
    fn from(s: FileImportSummary) -> Self {
        Self {
            messages_added: s.inserted as u64,
            messages_kept: s.kept as u64,
            records_skipped: s.skipped as u64,
            reactions_added: s.reactions.inserted as u64,
            reactions_kept: s.reactions.kept as u64,
            reactions_missing_message: s.reactions.missing_message as u64,
            calls_added: s.calls.inserted as u64,
            calls_kept: s.calls.kept as u64,
            device_hints_matched: s.device_hints.matched_local as u64,
            device_hints_unmatched: s.device_hints.unmatched as u64,
            device_hints_invalid: s.device_hints.invalid as u64,
        }
    }
}

/// One pinned CTHF input. Neither a reopened store nor an unverified record can enter this path.
pub struct HistoryFileImport {
    core: Arc<OrchestratorCore>,
    store: Arc<LocalStore>,
    state: Mutex<FileTranscriptState>,
}

impl OrchestratorCore {
    /// Start a stream bound to an existing store, the current account and its Flow A QR pin.
    ///
    /// # Errors
    /// The account or fingerprint has the wrong length, the fingerprint is absent, or the
    /// store was wiped. No records can be written until `accept_source` verifies the header.
    pub fn history_import_file(
        self: Arc<Self>,
        store: Arc<LocalStore>,
        user_id: Vec<u8>,
        qr_fingerprint: Option<Vec<u8>>,
        now_ms: i64,
    ) -> Result<Arc<HistoryFileImport>, HistoryFileImportError> {
        let user_id = crate::uniffi_bindings::history_user_id(user_id)?;
        let pin = qr_fingerprint
            .ok_or(HistoryError::QrPinAbsent)?
            .try_into()
            .map_err(|_| HistoryError::QrPinMismatch)?;
        store.with_open(|_| Ok::<_, HistoryFileImportError>(()))?;
        Ok(Arc::new(HistoryFileImport {
            core: self,
            store,
            state: Mutex::new(FileTranscriptState::new(user_id, pin, now_ms)),
        }))
    }
}

impl HistoryFileImport {
    fn lock(&self) -> MutexGuard<'_, FileTranscriptState> {
        self.state
            .lock()
            .expect("history file import lock poisoned")
    }

    /// Maximum input size; zero while waiting for source keys or after protocol EOF.
    ///
    /// # Errors
    /// The file reader has already stopped.
    pub fn need(&self) -> Result<u32, HistoryFileImportError> {
        Ok(self.lock().need()? as u32)
    }

    /// Feed a block and apply its complete records in one transaction.
    ///
    /// # Errors
    /// The file or store refused the block. The already committed prefix remains.
    pub fn feed(&self, data: Vec<u8>) -> Result<HistoryStatus, HistoryFileImportError> {
        let mut state = self.lock();
        self.store
            .with_open(|store| Ok(state.feed(store, &data)?.into()))
    }

    /// Supply the exact device entry requested by `AwaitKeys`, from the current account.
    ///
    /// # Errors
    /// The header, directory keys or captured QR pin did not agree, or keys were not expected.
    pub fn accept_source(&self, known: HistoryKnownKeys) -> Result<(), HistoryFileImportError> {
        let mut state = self.lock();
        self.store.with_open(|_| {
            self.core
                .with_history_keys(|keys| state.accept_source(keys, &known.into()))?;
            Ok(())
        })
    }

    /// Confirm actual file EOF; protocol `Done` alone is not success.
    ///
    /// # Errors
    /// The file stopped early, has already failed, or the store was wiped.
    pub fn end_of_input(&self) -> Result<HistoryFileImportSummary, HistoryFileImportError> {
        let mut state = self.lock();
        self.store.with_open(|_| {
            state.end_of_input()?;
            Ok(state.summary().into())
        })
    }

    /// Effects of already committed batches, even if the import ended with an error.
    pub fn summary(&self) -> HistoryFileImportSummary {
        self.lock().summary().into()
    }
}
