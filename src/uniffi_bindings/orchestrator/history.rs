use std::path::PathBuf;
use std::sync::Arc;

use crate::crypto::device_certificate::OfferedDevice;
use crate::history::HistoryFailure;
use crate::history::export::{Export, ExportError};
use crate::history::frames::{KnownKeys, Pin};
use crate::history::import::{Import, ImportError};
use crate::history::media_place::MediaPlace;
use crate::history::session::{Receiver, Source};
use crate::local_store_bindings::LocalStore;

use super::super::error::CryptoError;
use super::super::history::{
    HistoryContents, HistoryError, HistoryExport, HistoryExportError, HistoryImport,
    HistoryImportError, HistoryKeySource, HistoryMediaElsewhere, HistoryPeerKeys, HistoryPin,
    HistoryReceiver, HistorySender, HistoryTarget, history_user_id,
};

use super::OrchestratorCore;

impl OrchestratorCore {
    pub fn history_file_channel_key(
        &self,
        sender_eph_pub: Vec<u8>,
        kem_key_id: u32,
        kem_ciphertext: Vec<u8>,
        snapshot_id: Vec<u8>,
    ) -> Result<Vec<u8>, CryptoError> {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.history_file_channel_key(&sender_eph_pub, kem_key_id, &kem_ciphertext, &snapshot_id)
            .map_err(|message| CryptoError::DecryptionFailed { detail: message })
    }

    pub fn history_offer_nearby(
        &self,
        user_id: Vec<u8>,
        peer: HistoryPeerKeys,
        skip: bool,
        pinned_receiver_identity: Option<Vec<u8>>,
    ) -> Result<Arc<HistorySender>, HistoryError> {
        let user_id = history_user_id(user_id)?;
        let peer = peer.into_core()?;
        let pinned = match pinned_receiver_identity {
            Some(p) => Some(<[u8; 32]>::try_from(p).map_err(|_| HistoryError::Malformed)?),
            None => None,
        };
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let sender = crate::history::session::Sender::nearby(&*orch, user_id, &peer, skip, pinned)?;
        Ok(Arc::new(HistorySender::new(sender)))
    }

    pub fn history_offer_file(
        &self,
        user_id: Vec<u8>,
        peer: HistoryPeerKeys,
    ) -> Result<Arc<HistorySender>, HistoryError> {
        let user_id = history_user_id(user_id)?;
        let peer = peer.into_core()?;
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let sender = crate::history::session::Sender::file(&*orch, user_id, &peer)?;
        Ok(Arc::new(HistorySender::new(sender)))
    }

    pub fn history_receive(
        self: Arc<Self>,
        user_id: Vec<u8>,
        from_file: bool,
    ) -> Arc<HistoryReceiver> {
        // A malformed id cannot match any stream; the receiver refuses it at the first check
        // that reads it rather than here, so this constructor cannot fail.
        let user_id: [u8; 16] = user_id.try_into().unwrap_or([0; 16]);
        Arc::new(HistoryReceiver::new(self, source(from_file), user_id))
    }

    /// Start receiving one transfer into `store`. Nothing is written until `accept_sender`
    /// believed the device it comes from.
    ///
    /// # Errors
    /// The account, the pin or the media key has the wrong length, or the store was wiped.
    pub fn history_import(
        self: Arc<Self>,
        store: Arc<LocalStore>,
        user_id: Vec<u8>,
        from_file: bool,
        pin: HistoryPin,
        media_key: Vec<u8>,
        blob_cache: Option<String>,
        now_ms: i64,
    ) -> Result<Arc<HistoryImport>, HistoryImportError> {
        Ok(Arc::new(HistoryImport::new(
            self,
            store,
            history_user_id(user_id)?,
            source(from_file),
            pin,
            (media_key, blob_cache),
            now_ms,
        )?))
    }

    #[allow(clippy::too_many_arguments)] // the UDL's signature
    pub fn history_export(
        &self,
        store: Arc<LocalStore>,
        user_id: Vec<u8>,
        to_file: bool,
        contents: HistoryContents,
        target: HistoryTarget,
        media_key: Vec<u8>,
        blob_cache: Option<String>,
        elsewhere: Vec<HistoryMediaElsewhere>,
    ) -> Result<Arc<HistoryExport>, HistoryExportError> {
        let user_id = history_user_id(user_id)?;
        let place = MediaPlace::new(&media_key, blob_cache.map(PathBuf::from))
            .map_err(ExportError::from)?;
        let elsewhere = elsewhere
            .into_iter()
            .map(|m| (m.media_id, m.byte_len))
            .collect();
        store.with_open(|_| Ok::<_, HistoryExportError>(()))?;
        let export = target.with_view(|target| {
            let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            Ok(Export::new(
                &*orch,
                source(to_file),
                user_id,
                contents,
                target,
                place,
                elsewhere,
            )?)
        })?;
        Ok(Arc::new(HistoryExport::new(store, export)))
    }
}

fn source(file: bool) -> Source {
    if file { Source::File } else { Source::Nearby }
}

impl HistoryKeySource for OrchestratorCore {
    fn accept_transfer(
        &self,
        receiver: &mut Receiver,
        known: &KnownKeys,
        pin: &Pin,
    ) -> Result<Option<Vec<u8>>, HistoryFailure> {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        receiver.accept(&*orch, known, pin)
    }

    fn accept_import(
        &self,
        state: &mut Import,
        account: &[OfferedDevice<'_>],
    ) -> Result<Option<Vec<u8>>, ImportError> {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        state.accept_sender(&*orch, account)
    }
}
