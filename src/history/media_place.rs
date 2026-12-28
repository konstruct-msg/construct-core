//! Where a transfer's media live on this device: sealed in `media/<id>` beside the store's file,
//! and on Android also in the cache of the blobs the server served.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};

use construct_store::Store;
use construct_store::sealed_file::{self, SealError, SealedMediaFile, SealedReader, media_context};
use zeroize::Zeroizing;

use crate::media;

use super::MAX_BLOB_BYTES;
use super::records::MediaRef;

/// The key the media are sealed under, and the server-blob cache if this device keeps one.
pub struct MediaPlace {
    key: Zeroizing<[u8; sealed_file::KEY_LEN]>,
    blob_cache: Option<PathBuf>,
}

/// The files messages name, those this device has and those it does not.
#[derive(Default)]
pub(super) struct MeasuredMedia {
    pub(super) found: VecDeque<MediaRef>,
    pub(super) bytes: u64,
    pub(super) missing: u64,
    pub(super) too_large: u64,
}

/// A media file in the clear, a piece at a time.
pub(super) enum ClearMedia {
    Sealed(SealedReader),
    /// Held whole, with how much of it was read: a server blob opens only at once.
    Whole(Zeroizing<Vec<u8>>, usize),
}

impl ClearMedia {
    pub(super) fn whole(bytes: Vec<u8>) -> Self {
        Self::Whole(Zeroizing::new(bytes), 0)
    }

    /// The next piece, or `None` after the last.
    pub(super) fn next_piece(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>, SealError> {
        Ok(match self {
            Self::Sealed(reader) => reader.next_chunk()?.map(Zeroizing::new),
            Self::Whole(bytes, at) => {
                let piece = &bytes[*at..bytes.len().min(*at + sealed_file::CHUNK_LEN)];
                *at += piece.len();
                (!piece.is_empty()).then(|| Zeroizing::new(piece.to_vec()))
            }
        })
    }
}

fn beside(store: &Store) -> Option<&Path> {
    store.path().and_then(Path::parent)
}

impl MediaPlace {
    /// `blob_cache` is Android's `filesDir/media`: each file there is the blob as the server
    /// served it, opened with the key in its message. It is read and never written: Android
    /// deletes from it whatever does not open.
    ///
    /// # Errors
    /// The key is not 32 bytes.
    pub fn new(key: &[u8], blob_cache: Option<PathBuf>) -> Result<Self, SealError> {
        Ok(Self {
            key: Zeroizing::new(
                key.try_into()
                    .map_err(|_| SealError::InvalidKey(key.len()))?,
            ),
            blob_cache,
        })
    }

    /// A new file to seal a blob into; `None` when the finished file is there already.
    pub(super) fn begin(
        &self,
        store: &Store,
        media_id: &str,
    ) -> Result<Option<SealedMediaFile>, SealError> {
        let dir = beside(store)
            .ok_or_else(|| std::io::Error::other("a store in memory keeps no media"))?;
        match SealedMediaFile::begin(dir, media_id, &self.key[..], self.blob_cache.as_deref()) {
            Err(SealError::AlreadyPresent) => Ok(None),
            begun => begun.map(Some),
        }
    }

    /// About how many clear bytes `media_id` has here, without opening it: exact for a sealed
    /// file, and the padded size of a server blob. `None`: this device has no such file.
    pub(super) fn size(&self, store: &Store, media_id: &str) -> Option<u64> {
        let len = |path: PathBuf| std::fs::metadata(path).ok().map(|m| m.len());
        self.sealed(store, media_id)
            .and_then(len)
            .and_then(sealed_file::plaintext_len)
            .or_else(|| self.blob(media_id).and_then(len))
    }

    /// Which of `media` are here or `elsewhere`, small first: the photos are there long before the
    /// videos.
    pub(super) fn measure(
        &self,
        store: &Store,
        media: HashMap<String, MediaRef>,
        elsewhere: &HashMap<String, u64>,
    ) -> MeasuredMedia {
        let mut measured = MeasuredMedia::default();
        let mut sized = Vec::with_capacity(media.len());
        for media in media.into_values() {
            let size = self
                .size(store, &media.id)
                .or_else(|| elsewhere.get(&media.id).copied());
            match size {
                Some(size) if size > MAX_BLOB_BYTES => measured.too_large += 1,
                Some(size) => {
                    measured.bytes += size;
                    sized.push((size, media));
                }
                None => measured.missing += 1,
            }
        }
        sized.sort_by(|(a, m), (b, n)| (a, &m.id).cmp(&(b, &n.id)));
        measured.found = sized.into_iter().map(|(_, media)| media).collect();
        measured
    }

    /// The file and its exact clear length. `None` when this device has no copy that opens from
    /// end to end: the length is announced before the bytes, so a file that broke off in the
    /// middle would end the whole transfer.
    pub(super) fn open(&self, store: &Store, media: &MediaRef) -> Option<(ClearMedia, u64)> {
        self.open_sealed(store, &media.id).or_else(|| {
            let blob = std::fs::read(self.blob(&media.id)?).ok()?;
            let clear = media::open_media(media.key.expose(), &blob).ok()?;
            let len = clear.len() as u64;
            Some((ClearMedia::whole(clear), len))
        })
    }

    fn open_sealed(&self, store: &Store, media_id: &str) -> Option<(ClearMedia, u64)> {
        let path = self.sealed(store, media_id)?;
        let open = || SealedReader::open(&path, &self.key[..], &media_context(media_id)).ok();
        // Opened before the check: the bytes checked are the bytes sent, even if the file is
        // deleted meanwhile.
        let reader = open()?;
        let mut check = open()?;
        let mut len = 0;
        while let Some(chunk) = check.next_chunk().ok()? {
            len += Zeroizing::new(chunk).len() as u64;
        }
        Some((ClearMedia::Sealed(reader), len))
    }

    fn sealed(&self, store: &Store, media_id: &str) -> Option<PathBuf> {
        sealed_file::sealed_media_path(beside(store)?, media_id).ok()
    }

    fn blob(&self, media_id: &str) -> Option<PathBuf> {
        // The id becomes a file name here too.
        sealed_file::is_media_id(media_id)
            .then(|| Some(self.blob_cache.as_ref()?.join(media_id.to_lowercase())))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Android names the files of its cache in lower case, and only a server id names one. A path
    /// and not a read: the disk of a Mac does not tell the cases apart.
    #[test]
    fn a_cached_blob_is_named_in_lower_case() {
        let place = MediaPlace::new(&[0; 32], Some("cache".into())).unwrap();
        assert_eq!(
            place.blob("00000000-0000-4000-8000-0000000000AB"),
            Some("cache/00000000-0000-4000-8000-0000000000ab".into())
        );
        assert_eq!(place.blob("../construct.db"), None);
    }
}
