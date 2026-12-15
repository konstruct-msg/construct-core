//! Core-owned photo checkpoints over the encrypted store. The app supplies its album template
//! and network response; it does not persist the attachment key or decide handoff order itself.

use construct_store as store;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::{LocalMessage, LocalStore, LocalStoreError, Result};
use crate::cfe::{self, CfeMessageType};

/// The exact sealed bytes of an active upload, and what the app needs to form its final album.
/// The attachment key is local until it is placed inside the encrypted message.
pub struct LocalPhotoUpload {
    pub ciphertext: Vec<u8>,
    pub sha256: Vec<u8>,
    pub key: Vec<u8>,
    pub album_template: Vec<u8>,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct PhotoCheckpoint {
    #[serde(with = "serde_bytes")]
    key: Vec<u8>,
    #[serde(with = "serde_bytes")]
    sha256: Vec<u8>,
    #[serde(with = "serde_bytes")]
    album_template: Vec<u8>,
}

impl LocalStore {
    /// Seal and stage one prepared photo before its first network operation. The template is
    /// opaque protobuf bytes; the client fills the server reference only on a successful ACK.
    pub fn stage_photo_upload(
        &self,
        placeholder: LocalMessage,
        photo: Vec<u8>,
        album_template: Vec<u8>,
    ) -> Result<bool> {
        if photo.is_empty() || album_template.is_empty() {
            return Err(store::StoreError::InvalidPhotoUpload.into());
        }
        let photo = Zeroizing::new(photo);
        let sealed = crate::media::seal_media(&photo).map_err(checkpoint_error)?;
        let checkpoint = PhotoCheckpoint {
            key: sealed.key,
            sha256: sealed.sha256,
            album_template,
        };
        let kept = Zeroizing::new(
            cfe::encode(CfeMessageType::ClientPhotoUpload, &checkpoint)
                .map_err(checkpoint_error)?,
        );
        self.with(|store| store.stage_photo_upload(&placeholder.into(), &kept, &sealed.blob))
    }

    /// Jobs still awaiting upload, in transcript order and without materialising keys or files.
    pub fn pending_photo_ids(&self) -> Result<Vec<String>> {
        self.with(store::Store::pending_photo_ids)
    }

    /// Load one upload to run again. A cancelled or promoted job has no upload to run.
    pub fn load_photo_upload(&self, id: String) -> Result<Option<LocalPhotoUpload>> {
        let Some(upload) = self.with(|store| store.load_photo_upload(&id))? else {
            return Ok(None);
        };
        let kept = Zeroizing::new(upload.checkpoint);
        let mut checkpoint: PhotoCheckpoint =
            cfe::decode_as(&kept, CfeMessageType::ClientPhotoUpload).map_err(checkpoint_error)?;
        Ok(Some(LocalPhotoUpload {
            ciphertext: upload.ciphertext,
            key: std::mem::take(&mut checkpoint.key),
            sha256: std::mem::take(&mut checkpoint.sha256),
            album_template: std::mem::take(&mut checkpoint.album_template),
        }))
    }

    /// Turn the successful ACK into the existing row's ready album, or refuse a stale ACK.
    pub fn complete_photo_upload(
        &self,
        id: String,
        body: Vec<u8>,
        search_text: Option<String>,
    ) -> Result<bool> {
        self.with(|store| store.complete_photo_upload(&id, &body, search_text.as_deref()))
    }

    /// Remove outgoing ciphertext files no pending or sent message still needs.
    pub fn collect_photo_files(&self) -> Result<u64> {
        self.with(store::Store::collect_photo_files)
    }
}

fn checkpoint_error(error: impl std::fmt::Display) -> LocalStoreError {
    LocalStoreError::Storage(format!("photo checkpoint: {error}"))
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;

    #[test]
    fn binding_reopens_the_original_server_blob_and_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir
            .path()
            .join("construct.db")
            .to_string_lossy()
            .into_owned();
        let key = [73; 32];
        let store = LocalStore::new(path.clone(), key.to_vec()).unwrap();
        store
            .with(|store| {
                store.upsert_contact(&store::Contact {
                    id: "peer".into(),
                    ..store::Contact::default()
                })?;
                store.upsert_chat(&store::Chat {
                    id: "chat".into(),
                    peer_id: "peer".into(),
                    ..store::Chat::default()
                })
            })
            .unwrap();
        let id = "b7f099c5-691e-4143-849a-ccf9d1c4f136";
        let placeholder = store::Message {
            id: id.into(),
            chat_id: "chat".into(),
            from_user_id: "me".into(),
            to_user_id: "peer".into(),
            is_sent_by_me: true,
            order_key: "order-photo".into(),
            body: b"placeholder".to_vec(),
            ..store::Message::default()
        };
        let photo = vec![0, 0xc3, 0xff, 5];
        let template = vec![9, 0x80, 0xff];
        assert!(
            store
                .stage_photo_upload(placeholder.into(), photo.clone(), template.clone())
                .unwrap()
        );
        let first = store.load_photo_upload(id.into()).unwrap().unwrap();
        drop(store);
        let store = LocalStore::new(path, key.to_vec()).unwrap();
        assert_eq!(store.pending_photo_ids().unwrap(), [id]);
        let retry = store.load_photo_upload(id.into()).unwrap().unwrap();
        assert_eq!(retry.ciphertext, first.ciphertext);
        assert_eq!(
            crate::media::open_media(&retry.key, &retry.ciphertext).unwrap(),
            photo
        );
        assert_eq!(retry.sha256, Sha256::digest(&retry.ciphertext).to_vec());
        assert_eq!(retry.album_template, template);
        let body = store::payload::encode(store::payload::kind::MESSAGE_CONTENT, b"ready");
        assert!(store.complete_photo_upload(id.into(), body, None).unwrap());
        assert!(store.load_photo_upload(id.into()).unwrap().is_none());
        assert_eq!(store.pending_sends(None, 3, 10).unwrap().len(), 1);
    }
}
