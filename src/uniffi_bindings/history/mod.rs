use std::sync::{Arc, Mutex};

use crate::history::HistoryFailure;
use crate::history::file_import::{FileImportError, FileTranscriptState};
use crate::history::frames::{KnownKeys, Pin};
use crate::history::session::Receiver;

mod file_import;
mod projection;

pub use file_import::{HistoryFileImport, HistoryFileImportError, HistoryFileImportSummary};
pub use projection::*;

/// Source acceptance borrows the device's keys under the orchestrator's lock. The receive
/// handles can accept a source, but need neither the orchestrator nor its key material.
pub(super) trait HistoryKeySource: Send + Sync {
    fn accept_transfer(
        &self,
        receiver: &mut Receiver,
        known: &KnownKeys,
        pin: &Pin,
    ) -> Result<Option<Vec<u8>>, HistoryFailure>;

    fn accept_file(
        &self,
        state: &mut FileTranscriptState,
        known: &KnownKeys,
    ) -> Result<(), FileImportError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HistoryError {
    #[error("malformed")]
    Malformed,
    #[error("truncated")]
    Truncated,
    #[error("unknown_version")]
    UnknownVersion,
    #[error("user_mismatch")]
    UserMismatch,
    #[error("record_order")]
    RecordOrder,
    #[error("envelope_manifest_mismatch")]
    EnvelopeManifestMismatch,
    #[error("v1_refused_for_history")]
    V1RefusedForHistory,
    #[error("identity_mismatch")]
    IdentityMismatch,
    #[error("kem_key_id_mismatch")]
    KemKeyIdMismatch,
    #[error("qr_pin_mismatch")]
    QrPinMismatch,
    #[error("qr_pin_absent")]
    QrPinAbsent,
    #[error("no_hybrid_key")]
    NoHybridKey,
    #[error("signature_invalid")]
    SignatureInvalid,
    #[error("chunk_open_failed")]
    ChunkOpenFailed,
    #[error("local_keys_unavailable")]
    LocalKeysUnavailable,
}

impl From<crate::history::HistoryFailure> for HistoryError {
    fn from(f: crate::history::HistoryFailure) -> Self {
        use crate::history::HistoryFailure as F;
        match f {
            F::Malformed => Self::Malformed,
            F::Truncated => Self::Truncated,
            F::UnknownVersion => Self::UnknownVersion,
            F::UserMismatch => Self::UserMismatch,
            F::RecordOrder => Self::RecordOrder,
            F::EnvelopeManifestMismatch => Self::EnvelopeManifestMismatch,
            F::V1RefusedForHistory => Self::V1RefusedForHistory,
            F::IdentityMismatch => Self::IdentityMismatch,
            F::KemKeyIdMismatch => Self::KemKeyIdMismatch,
            F::QrPinMismatch => Self::QrPinMismatch,
            F::QrPinAbsent => Self::QrPinAbsent,
            F::NoHybridKey => Self::NoHybridKey,
            F::SignatureInvalid => Self::SignatureInvalid,
            F::ChunkOpenFailed => Self::ChunkOpenFailed,
            F::LocalKeysUnavailable => Self::LocalKeysUnavailable,
        }
    }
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

pub struct HistoryKnownKeys {
    pub identity_public: Vec<u8>,
    pub hybrid_public: Vec<u8>,
}

impl From<HistoryKnownKeys> for crate::history::frames::KnownKeys {
    fn from(keys: HistoryKnownKeys) -> Self {
        Self {
            identity_public: keys.identity_public,
            hybrid_public: keys.hybrid_public,
        }
    }
}

pub enum HistoryPin {
    Fingerprint { fingerprint: Vec<u8> },
    BundleOnly,
    Absent,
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

/// Why a media blob of a transfer was dropped.
pub enum HistoryMediaRefusal {
    /// Its id is not a server media id (a dashed UUID).
    BadId,
    /// No message of the transcript — this transfer's or this device's — names it.
    NotReferenced,
}

impl From<crate::history::media_gate::Gated> for HistoryEvent {
    fn from(g: crate::history::media_gate::Gated) -> Self {
        use crate::history::media_gate::{Gated, MediaRefusal};
        match g {
            Gated::Event(e) => e.into(),
            Gated::Refused(MediaRefusal::BadId) => Self::MediaRefused {
                reason: HistoryMediaRefusal::BadId,
            },
            Gated::Refused(MediaRefusal::NotReferenced) => Self::MediaRefused {
                reason: HistoryMediaRefusal::NotReferenced,
            },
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
        Ok(self.lock().accept_reply(&reply)?)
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
        pin: HistoryPin,
    ) -> Result<Option<Vec<u8>>, HistoryError> {
        use crate::history::frames::Pin;
        let pin = match pin {
            HistoryPin::Fingerprint { fingerprint } => Pin::Fingerprint(
                fingerprint
                    .try_into()
                    .map_err(|_| HistoryError::QrPinMismatch)?,
            ),
            HistoryPin::BundleOnly => Pin::BundleOnly,
            HistoryPin::Absent => Pin::Absent,
        };
        let mut receiver = self.lock();
        Ok(self
            .keys
            .accept_transfer(&mut receiver, &known.into(), &pin)?)
    }

    pub fn end_of_input(&self) -> Result<(), HistoryError> {
        Ok(self.lock().end_of_input()?)
    }
}

pub fn history_reply_len() -> u32 {
    crate::history::frames::REPLY_LEN as u32
}

/// The largest blob whose record — head (at most `MEDIA_HEAD_CAP`) and blob — fits
/// `MAX_RECORD_BYTES`.
pub fn history_max_blob_bytes() -> u64 {
    crate::history::MAX_RECORD_BYTES - crate::history::cth1::MEDIA_HEAD_CAP as u64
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
