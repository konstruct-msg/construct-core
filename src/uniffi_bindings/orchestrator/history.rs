use std::sync::Arc;

use crate::history::HistoryFailure;
use crate::history::file_import::{FileImportError, FileTranscriptImport};
use crate::history::frames::{KnownKeys, Pin};
use crate::history::session::Receiver;
use crate::local_store_bindings::LocalStore;

use super::super::error::CryptoError;
use super::super::history::{
    HistoryError, HistoryFileImport, HistoryFileImportError, HistoryKeySource, HistoryPeerKeys,
    HistoryReceiver, HistorySender, history_user_id,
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
        use crate::history::session::Source;
        let source = if from_file {
            Source::File
        } else {
            Source::Nearby
        };
        // A malformed id cannot match any stream; the receiver refuses it at the first check
        // that reads it rather than here, so this constructor cannot fail.
        let user_id: [u8; 16] = user_id.try_into().unwrap_or([0; 16]);
        Arc::new(HistoryReceiver::new(self, source, user_id))
    }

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
        Ok(Arc::new(HistoryFileImport::new(
            self,
            store,
            user_id,
            qr_fingerprint,
            now_ms,
        )?))
    }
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

    fn accept_file(
        &self,
        state: &mut FileTranscriptImport,
        known: &KnownKeys,
    ) -> Result<(), FileImportError> {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        state.accept_source(&*orch, known)
    }
}
