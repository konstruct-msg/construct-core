//! One outgoing history transfer over the store handle the live client uses.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};

use super::{HistoryError, HistoryExportSummary, history_user_id};
use crate::crypto::device_certificate::OfferedDevice;
use crate::history::export::{Export, ExportError, Next, Prekey, Target};
use crate::history::media_place::MediaPlace;
use crate::history::pins::Pins;
use crate::history::shared_chat::{self, SharedChatSize};
use crate::local_store_bindings::{LocalStore, LocalStoreError};
use crate::uniffi_bindings::OfferedPeerDevice;

/// Failures a screen can report without parsing error messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HistoryExportError {
    #[error("{reason}")]
    Protocol { reason: HistoryError },
    #[error("the receiving device is not in the account")]
    UnknownReceiver,
    #[error("the chat has nothing to hand over")]
    NothingToShare,
    #[error("the open store is no longer available")]
    StoreClosed,
    #[error("the store or a media file could not be read")]
    Storage,
    #[error("the history export has stopped")]
    Stopped,
}

impl From<HistoryError> for HistoryExportError {
    fn from(reason: HistoryError) -> Self {
        Self::Protocol { reason }
    }
}

impl From<ExportError> for HistoryExportError {
    fn from(error: ExportError) -> Self {
        match error {
            ExportError::History(reason) => reason.into(),
            ExportError::UnknownReceiver => Self::UnknownReceiver,
            ExportError::NothingToShare => Self::NothingToShare,
            ExportError::Store(_) | ExportError::Media(_) => Self::Storage,
            ExportError::Stopped => Self::Stopped,
        }
    }
}

impl From<LocalStoreError> for HistoryExportError {
    fn from(error: LocalStoreError) -> Self {
        match error {
            LocalStoreError::Closed => Self::StoreClosed,
            _ => Self::Storage,
        }
    }
}

pub struct HistoryTarget {
    pub device_id: String,
    pub account: Vec<OfferedPeerDevice>,
    pub pins: Option<Vec<u8>>,
    pub kyber_prekey_id: u32,
    pub kyber_prekey_public: Vec<u8>,
    pub kyber_prekey_created_at: u64,
    pub kyber_prekey_hybrid_signature: Vec<u8>,
}

impl HistoryTarget {
    pub(in crate::uniffi_bindings) fn with_view<T>(
        self,
        f: impl FnOnce(&Target<'_>) -> Result<T, HistoryExportError>,
    ) -> Result<T, HistoryExportError> {
        let account: Vec<OfferedDevice<'_>> =
            self.account.iter().map(OfferedPeerDevice::view).collect();
        f(&Target {
            device_id: &self.device_id,
            account: &account,
            held: Pins::read(self.pins.as_deref()),
            prekey: Prekey {
                id: self.kyber_prekey_id,
                public: &self.kyber_prekey_public,
                created_at: self.kyber_prekey_created_at,
                hybrid_signature: &self.kyber_prekey_hybrid_signature,
            },
        })
    }
}

pub struct HistoryMediaElsewhere {
    pub media_id: String,
    pub byte_len: u64,
}

pub enum HistoryExportStep {
    Write { data: Vec<u8> },
    AwaitReply,
    AwaitConsent,
    NeedMedia { media_id: String },
    Done,
}

impl From<Next> for HistoryExportStep {
    fn from(next: Next) -> Self {
        match next {
            Next::Write(data) => Self::Write { data },
            Next::AwaitReply => Self::AwaitReply,
            Next::AwaitConsent => Self::AwaitConsent,
            Next::NeedMedia { media_id } => Self::NeedMedia { media_id },
            Next::Done => Self::Done,
        }
    }
}

/// Where the media are: the key they are sealed under, the server-blob cache, and what only the
/// platform can read.
pub(in crate::uniffi_bindings) fn media_places(
    media_key: &[u8],
    blob_cache: Option<String>,
    elsewhere: Vec<HistoryMediaElsewhere>,
) -> Result<(MediaPlace, HashMap<String, u64>), HistoryExportError> {
    let place =
        MediaPlace::new(media_key, blob_cache.map(PathBuf::from)).map_err(ExportError::from)?;
    let elsewhere = elsewhere
        .into_iter()
        .map(|m| (m.media_id, m.byte_len))
        .collect();
    Ok((place, elsewhere))
}

pub fn shared_chat_size(
    store: Arc<LocalStore>,
    user_id: Vec<u8>,
    chat_id: String,
    media_key: Vec<u8>,
    blob_cache: Option<String>,
    elsewhere: Vec<HistoryMediaElsewhere>,
) -> Result<SharedChatSize, HistoryExportError> {
    let user_id = history_user_id(user_id)?;
    let (place, elsewhere) = media_places(&media_key, blob_cache, elsewhere)?;
    store.with_open(|store| {
        let size = shared_chat::size(store, user_id, &chat_id, &place, &elsewhere);
        Ok(size.map_err(ExportError::from)?)
    })
}

pub struct HistoryExport {
    store: Arc<LocalStore>,
    state: Mutex<Export>,
}

impl HistoryExport {
    pub(in crate::uniffi_bindings) fn new(store: Arc<LocalStore>, state: Export) -> Self {
        Self {
            store,
            state: Mutex::new(state),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Export> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn next(&self) -> Result<HistoryExportStep, HistoryExportError> {
        let mut state = self.lock();
        self.store.with_open(|store| Ok(state.next(store)?.into()))
    }

    pub fn accept_reply(&self, reply: Vec<u8>) -> Result<(), HistoryExportError> {
        Ok(self.lock().accept_reply(&reply)?)
    }

    pub fn accept_consent(&self, consent: Vec<u8>) -> Result<(), HistoryExportError> {
        Ok(self.lock().accept_consent(&consent)?)
    }

    pub fn supply_media(&self, bytes: Option<Vec<u8>>) -> Result<(), HistoryExportError> {
        Ok(self.lock().supply_media(bytes)?)
    }

    pub fn summary(&self) -> HistoryExportSummary {
        self.lock().summary().clone()
    }
}
