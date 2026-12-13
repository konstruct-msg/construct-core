use std::sync::{Arc, Mutex};

use super::error::{CryptoError, serialization_failed};

// One client's local OS share. This is a storage codec, not a send or session operation.
pub use crate::share_draft::{ShareDraft, ShareDraftItem, ShareDraftStage};

pub fn share_draft_encode(draft: ShareDraft) -> Result<Vec<u8>, CryptoError> {
    crate::share_draft::encode(&draft).map_err(|e| serialization_failed("share draft", e))
}

pub fn share_draft_decode(kept: Vec<u8>) -> Result<ShareDraft, CryptoError> {
    crate::share_draft::decode(&kept).map_err(|e| serialization_failed("share draft", e))
}

/// See the UDL `SealedMedia`.
#[derive(Debug, Clone, PartialEq)]
pub struct SealedMedia {
    pub key: Vec<u8>,
    pub blob: Vec<u8>,
    pub sha256: Vec<u8>,
}

pub fn seal_media(plaintext: Vec<u8>) -> Result<SealedMedia, CryptoError> {
    let sealed = crate::media::seal_media(&plaintext).map_err(media_error)?;
    Ok(SealedMedia {
        key: sealed.key,
        blob: sealed.blob,
        sha256: sealed.sha256,
    })
}

pub fn open_media(key: Vec<u8>, blob: Vec<u8>) -> Result<Vec<u8>, CryptoError> {
    crate::media::open_media(&key, &blob).map_err(media_error)
}

/// The CTS1 path beside the database. The caller does not assemble this path itself.
pub fn local_media_path(database_dir: String, media_id: String) -> Result<String, CryptoError> {
    construct_store::sealed_file::sealed_media_path(std::path::Path::new(&database_dir), &media_id)
        .map(|path| path.to_string_lossy().into_owned())
        .map_err(seal_error)
}

/// Open the local CTS1 copy, or `None` when there is none. A failure leaves the file in place.
pub fn open_local_media(
    database_dir: String,
    media_id: String,
    key: Vec<u8>,
    forbidden_cache: String,
) -> Result<Option<Arc<LocalMediaReader>>, CryptoError> {
    let reader = construct_store::sealed_file::SealedReader::open_local(
        std::path::Path::new(&database_dir),
        &media_id,
        &key,
        std::path::Path::new(&forbidden_cache),
    )
    .map_err(seal_error)?;
    Ok(reader.map(|inner| {
        Arc::new(LocalMediaReader {
            inner: Mutex::new(inner),
        })
    }))
}

/// One local CTS1 file, read a chunk at a time.
pub struct LocalMediaReader {
    inner: Mutex<construct_store::sealed_file::SealedReader>,
}

impl LocalMediaReader {
    pub fn next_chunk(&self) -> Result<Option<Vec<u8>>, CryptoError> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .next_chunk()
            .map_err(seal_error)
    }
}

fn seal_error(error: construct_store::sealed_file::SealError) -> CryptoError {
    use construct_store::sealed_file::SealError;
    match error {
        SealError::InvalidKey(_) => CryptoError::InvalidKeyData,
        SealError::BadId | SealError::LegacyCache | SealError::AlreadyPresent => {
            CryptoError::InvalidCiphertext
        }
        SealError::NotSealed
        | SealError::Truncated
        | SealError::Corrupt
        | SealError::TooLarge
        | SealError::Io(_) => CryptoError::DecryptionFailed {
            detail: error.to_string(),
        },
    }
}

pub fn media_max_plaintext_len() -> u64 {
    crate::media::max_plaintext_len()
}

fn media_error(e: crate::media::MediaError) -> CryptoError {
    use crate::media::MediaError;
    match e {
        MediaError::TooLarge(_) => CryptoError::EncryptionFailed {
            detail: e.to_string(),
        },
        MediaError::InvalidKey(_) => CryptoError::InvalidKeyData,
        MediaError::Unauthenticated => CryptoError::DecryptionFailed {
            detail: e.to_string(),
        },
        MediaError::MalformedPadding => CryptoError::InvalidCiphertext,
    }
}
