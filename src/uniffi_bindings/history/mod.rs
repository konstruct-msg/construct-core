use std::sync::{Arc, Mutex};

use crate::crypto::device_certificate::OfferedDevice;
use crate::history::import::{Import, ImportError};
use crate::history::media_gate::Gated;
use crate::history::pins::Pins;
use crate::history::session::Receiver;
use crate::history::trust::{self, Checked};
use crate::uniffi_bindings::OfferedPeerDevice;

mod export;
mod import;
mod projection;

pub use crate::history::HistoryFailure as HistoryError;
pub use crate::history::export::{
    Contents as HistoryContents, ExportSummary as HistoryExportSummary,
};
pub use crate::history::frames::KnownKeys as HistoryKnownKeys;
pub use crate::history::import::ImportSummary as HistoryImportSummary;
pub use crate::history::import::SharedChatOffer;
pub use crate::history::media_gate::MediaRefusal as HistoryMediaRefusal;
pub use crate::history::shared_chat::SharedChatSize;
pub(super) use export::media_places;
pub use export::{
    HistoryExport, HistoryExportError, HistoryExportStep, HistoryMediaElsewhere, HistoryTarget,
    shared_chat_size,
};
pub use import::{HistoryImport, HistoryImportError};
pub use projection::*;

/// Source acceptance borrows the device's keys under the orchestrator's lock. The receive
/// handles can accept a source, but need neither the orchestrator nor its key material.
pub(super) trait HistoryKeySource: Send + Sync {
    fn accept_transfer(
        &self,
        receiver: &mut Receiver,
        known: &HistoryKnownKeys,
        pins: &Pins,
    ) -> Result<Option<Vec<u8>>, HistoryError>;

    fn accept_import(
        &self,
        state: &mut Import,
        account: &[OfferedDevice<'_>],
    ) -> Result<Option<Vec<u8>>, ImportError>;
}

pub(super) fn history_user_id(user_id: Vec<u8>) -> Result<[u8; 16], HistoryError> {
    user_id.try_into().map_err(|_| HistoryError::Malformed)
}

pub struct HistoryPeerKeys {
    pub identity_public: Vec<u8>,
    pub hybrid_public: Vec<u8>,
    pub kyber_prekey_public: Vec<u8>,
    pub kyber_prekey_id: u32,
}

impl HistoryPeerKeys {
    pub(super) fn into_core(self) -> Result<crate::history::session::PeerKeys, HistoryError> {
        if self.hybrid_public.is_empty() || self.kyber_prekey_public.is_empty() {
            return Err(HistoryError::NoHybridKey);
        }
        Ok(crate::history::session::PeerKeys {
            identity_public: self
                .identity_public
                .try_into()
                .map_err(|_| HistoryError::Malformed)?,
            hybrid_public: self.hybrid_public,
            kyber_prekey_public: self.kyber_prekey_public,
            kyber_prekey_id: self.kyber_prekey_id,
        })
    }
}

pub enum DeviceCheck {
    Known { pins: Vec<u8> },
    ThisDevice,
    NotListed,
    OtherKeys,
}

impl From<Checked> for DeviceCheck {
    fn from(checked: Checked) -> Self {
        match checked {
            Checked::Known { pins } => Self::Known {
                pins: pins.concat(),
            },
            Checked::ThisDevice => Self::ThisDevice,
            Checked::NotListed => Self::NotListed,
            Checked::OtherKeys => Self::OtherKeys,
        }
    }
}

pub fn check_approver(
    secret: Vec<u8>,
    proof: Vec<u8>,
    account: Vec<OfferedPeerDevice>,
    pins: Option<Vec<u8>>,
) -> Option<Vec<u8>> {
    let account: Vec<_> = account.iter().map(OfferedPeerDevice::view).collect();
    let pins = trust::approver(&secret, &proof, &account, Pins::read(pins.as_deref()))?;
    Some(pins.concat())
}

pub struct HistoryRecordOut {
    pub record_type: u8,
    pub proto: Vec<u8>,
}

pub enum HistoryEvent {
    Record {
        record_type: u8,
        proto: Vec<u8>,
    },
    Skipped {
        record_type: u8,
    },
    MediaStart {
        media_id: String,
        mime_type: String,
        byte_len: u64,
    },
    MediaBytes {
        data: Vec<u8>,
    },
    MediaEnd,
    /// A whole blob the receiver may not write — its bytes are dropped
    /// (`history::media_gate`).
    MediaRefused {
        reason: HistoryMediaRefusal,
    },
    End,
}

impl From<Gated> for HistoryEvent {
    fn from(g: Gated) -> Self {
        match g {
            Gated::Event(e) => e.into(),
            Gated::Refused(reason) => Self::MediaRefused { reason },
        }
    }
}

impl From<crate::history::cth1::Event> for HistoryEvent {
    fn from(e: crate::history::cth1::Event) -> Self {
        use crate::history::cth1::Event as E;
        match e {
            E::Record { record_type, proto } => Self::Record { record_type, proto },
            E::Skipped { record_type } => Self::Skipped { record_type },
            E::MediaStart {
                media_id,
                mime_type,
                byte_len,
            } => Self::MediaStart {
                media_id,
                mime_type,
                byte_len,
            },
            E::MediaBytes(data) => Self::MediaBytes { data },
            E::MediaEnd => Self::MediaEnd,
            E::End => Self::End,
        }
    }
}

pub enum HistoryStatus {
    NeedMore,
    AwaitKeys { sender_device_id: String },
    AwaitConsent,
    Skipped,
    Done,
}

impl From<crate::history::session::Status> for HistoryStatus {
    fn from(status: crate::history::session::Status) -> Self {
        use crate::history::session::Status;
        match status {
            Status::NeedMore => Self::NeedMore,
            Status::AwaitKeys { sender_device_id } => Self::AwaitKeys {
                sender_device_id: hex::encode(sender_device_id),
            },
            Status::AwaitConsent => Self::AwaitConsent,
            Status::Skipped => Self::Skipped,
            Status::Done => Self::Done,
        }
    }
}

pub struct HistoryStep {
    pub events: Vec<HistoryEvent>,
    pub status: HistoryStatus,
}

pub struct HistorySender {
    inner: Mutex<crate::history::session::Sender>,
    first_frame: Vec<u8>,
    snapshot_id: Vec<u8>,
}

impl HistorySender {
    pub(super) fn new(sender: crate::history::session::Sender) -> Self {
        Self {
            first_frame: sender.first_frame().to_vec(),
            snapshot_id: sender.snapshot_id().to_vec(),
            inner: Mutex::new(sender),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, crate::history::session::Sender> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn first_frame(&self) -> Vec<u8> {
        self.first_frame.clone()
    }

    pub fn snapshot_id(&self) -> Vec<u8> {
        self.snapshot_id.clone()
    }

    pub fn accept_reply(&self, reply: Vec<u8>) -> Result<(), HistoryError> {
        self.lock().accept_reply(&reply)
    }

    pub fn push_records(&self, records: Vec<HistoryRecordOut>) -> Result<Vec<u8>, HistoryError> {
        let mut sender = self.lock();
        let mut out = Vec::new();
        for r in &records {
            sender.push_record(r.record_type, &r.proto, &mut out)?;
        }
        Ok(out)
    }

    pub fn begin_media(
        &self,
        media_id: String,
        mime_type: String,
        byte_len: u64,
    ) -> Result<Vec<u8>, HistoryError> {
        let mut out = Vec::new();
        self.lock()
            .begin_media(&media_id, &mime_type, byte_len, &mut out)?;
        Ok(out)
    }

    pub fn push_media(&self, piece: Vec<u8>) -> Result<Vec<u8>, HistoryError> {
        let mut out = Vec::with_capacity(piece.len() + 64);
        self.lock().push_media(&piece, &mut out)?;
        Ok(out)
    }

    pub fn finish(&self) -> Result<Vec<u8>, HistoryError> {
        let mut out = Vec::new();
        self.lock().finish(&mut out)?;
        Ok(out)
    }
}

pub struct HistoryReceiver {
    keys: Arc<dyn HistoryKeySource>,
    inner: Mutex<crate::history::session::Receiver>,
    /// Which blobs may be written: every event passes it (`history::media_gate`).
    media: Mutex<crate::history::media_gate::MediaGate>,
}

impl HistoryReceiver {
    pub(super) fn new(
        keys: Arc<dyn HistoryKeySource>,
        source: crate::history::session::Source,
        user_id: [u8; 16],
    ) -> Self {
        Self {
            keys,
            inner: Mutex::new(crate::history::session::Receiver::new(source, user_id)),
            media: Mutex::new(Default::default()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, crate::history::session::Receiver> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn need(&self) -> u32 {
        self.lock().need() as u32
    }

    /// Media ids the messages this device already holds refer to. A media-only (phase 2)
    /// transfer brings no messages, so its blobs are let through against these.
    pub fn expect_media(&self, media_ids: Vec<String>) {
        self.media
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .expect(media_ids);
    }

    pub fn feed(&self, data: Vec<u8>) -> Result<HistoryStep, HistoryError> {
        let (events, status) = self.lock().feed(&data)?;
        let events = self
            .media
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .filter(events);
        Ok(HistoryStep {
            events: events.into_iter().map(HistoryEvent::from).collect(),
            status: status.into(),
        })
    }

    pub fn accept(
        &self,
        known: HistoryKnownKeys,
        pins: Option<Vec<u8>>,
    ) -> Result<Option<Vec<u8>>, HistoryError> {
        let pins = Pins::read(pins.as_deref());
        let mut receiver = self.lock();
        self.keys.accept_transfer(&mut receiver, &known, &pins)
    }

    pub fn end_of_input(&self) -> Result<(), HistoryError> {
        self.lock().end_of_input()
    }
}

pub fn history_reply_len() -> u32 {
    crate::history::frames::REPLY_LEN as u32
}

pub fn history_consent_len() -> u32 {
    crate::history::channel::CONSENT_LEN as u32
}

pub fn history_max_blob_bytes() -> u64 {
    crate::history::MAX_BLOB_BYTES
}

pub fn history_discovery_tag(user_id_dashed: String, device_id_hex: String) -> String {
    crate::history::discovery::discovery_tag(&user_id_dashed, &device_id_hex)
}

pub fn history_discovery_instance_name(tag: String) -> String {
    crate::history::discovery::discovery_instance_name(&tag)
}

pub fn history_qr_fingerprint(identity_public: Vec<u8>, hybrid_public: Vec<u8>) -> Vec<u8> {
    crate::history::discovery::qr_fingerprint(&identity_public, &hybrid_public).to_vec()
}
