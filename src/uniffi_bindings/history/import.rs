//! One incoming history transfer over the store handle the live client uses.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};

use super::{HistoryError, HistoryImportSummary, HistoryKeySource, HistoryStatus};
use crate::crypto::device_certificate::OfferedDevice;
use crate::history::import::{Import, ImportError, SharedChatOffer};
use crate::history::media_place::MediaPlace;
use crate::local_store_bindings::{LocalStore, LocalStoreError};
use crate::uniffi_bindings::OfferedPeerDevice;

/// Failures a screen can report without parsing error messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HistoryImportError {
    #[error("{reason}")]
    Protocol { reason: HistoryError },
    #[error("the sending device is not in the account")]
    UnknownSender,
    #[error("the open store is no longer available")]
    StoreClosed,
    #[error("the store or a media file could not be written")]
    Storage,
    #[error("the history import has stopped")]
    Stopped,
}

impl From<HistoryError> for HistoryImportError {
    fn from(reason: HistoryError) -> Self {
        Self::Protocol { reason }
    }
}

impl From<ImportError> for HistoryImportError {
    fn from(error: ImportError) -> Self {
        match error {
            ImportError::History(reason) => reason.into(),
            ImportError::UnknownSender => Self::UnknownSender,
            ImportError::Store(_) | ImportError::Media(_) => Self::Storage,
            ImportError::Stopped => Self::Stopped,
        }
    }
}

impl From<LocalStoreError> for HistoryImportError {
    fn from(error: LocalStoreError) -> Self {
        match error {
            LocalStoreError::Closed => Self::StoreClosed,
            _ => Self::Storage,
        }
    }
}

/// Neither a reopened store nor an unverified record can enter this path.
pub struct HistoryImport {
    keys: Arc<dyn HistoryKeySource>,
    store: Arc<LocalStore>,
    state: Mutex<Import>,
}

impl HistoryImport {
    /// `start` makes the import over the place its media go to.
    pub(in crate::uniffi_bindings) fn new(
        keys: Arc<dyn HistoryKeySource>,
        store: Arc<LocalStore>,
        media: (Vec<u8>, Option<String>),
        start: impl FnOnce(MediaPlace) -> Import,
    ) -> Result<Self, HistoryImportError> {
        let (key, blob_cache) = media;
        let place =
            MediaPlace::new(&key, blob_cache.map(PathBuf::from)).map_err(ImportError::from)?;
        store.with_open(|_| Ok::<_, HistoryImportError>(()))?;
        Ok(Self {
            keys,
            store,
            state: Mutex::new(start(place)),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Import> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn need(&self) -> Result<u32, HistoryImportError> {
        Ok(self.lock().need()? as u32)
    }

    pub fn feed(&self, data: Vec<u8>) -> Result<HistoryStatus, HistoryImportError> {
        let mut state = self.lock();
        self.store
            .with_open(|store| Ok(state.feed(store, &data)?.into()))
    }

    pub fn accept_sender(
        &self,
        account: Vec<OfferedPeerDevice>,
    ) -> Result<Option<Vec<u8>>, HistoryImportError> {
        let account: Vec<OfferedDevice<'_>> = account.iter().map(OfferedPeerDevice::view).collect();
        let mut state = self.lock();
        self.store
            .with_open(|_| Ok(self.keys.accept_import(&mut state, &account)?))
    }

    pub fn offer(&self) -> Option<SharedChatOffer> {
        self.lock().offer().cloned()
    }

    pub fn consent(&self) -> Result<Vec<u8>, HistoryImportError> {
        Ok(self.lock().consent()?)
    }

    pub fn end_of_input(&self) -> Result<HistoryImportSummary, HistoryImportError> {
        let mut state = self.lock();
        self.store.with_open(|_| {
            state.end_of_input()?;
            Ok(state.summary().clone())
        })
    }

    pub fn summary(&self) -> HistoryImportSummary {
        self.lock().summary().clone()
    }
}
