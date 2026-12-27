//! CTS1, the at-rest file Apple already writes (`SealedFile`).
//!
//! ```text
//! CTS1 ‖ file nonce(8) ‖ chunk₀ ‖ chunk₁ ‖ …
//! chunk = AES-256-GCM(key, nonce = file nonce ‖ index BE, aad, plaintext) ‖ tag(16)
//! aad   = context UTF-8 ‖ index BE ‖ final(1 or 0)
//! ```
//!
//! Chunks are 64 KiB. The last chunk is always present and flagged, including for an empty file.
//! A chunk moved to another id or position does not open. This is not the server media blob
//! (`construct_core::media`): that file has no magic, and Android deletes `files/media/<id>` when
//! that blob does not open. A CTS1 file therefore lives beside the database and is refused if that
//! path is the legacy cache.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};
use rand::RngCore;
use thiserror::Error;
use zeroize::Zeroizing;

/// `CTS1`.
pub const MAGIC: &[u8; 4] = b"CTS1";
/// Magic plus the file nonce.
pub const HEADER_LEN: usize = 12;
/// Clear bytes in every chunk but the last.
pub const CHUNK_LEN: usize = 64 * 1024;
/// AES-GCM tag.
pub const TAG_LEN: usize = 16;
/// AES-256 key.
pub const KEY_LEN: usize = 32;
const FILE_NONCE_LEN: usize = 8;

/// Directory beside the database. The same relative name Apple uses under Application Support.
pub const MEDIA_DIR: &str = "media";
const PART_MARK: &str = ".history-part";

/// Why a CTS1 file was not sealed or opened.
#[derive(Debug, Error)]
pub enum SealError {
    /// The key is not 32 bytes.
    #[error("sealed-file key must be {KEY_LEN} bytes, got {0}")]
    InvalidKey(usize),
    /// The id is not a dashed server media id, so it is not a safe file name.
    #[error("media id is not a server id")]
    BadId,
    /// A finished file is already there. Import does not replace it.
    #[error("sealed file is already present")]
    AlreadyPresent,
    /// The destination is the cache an old Android build opens and deletes.
    #[error("sealed file would land in the legacy server-blob cache")]
    LegacyCache,
    /// The bytes are not CTS1.
    #[error("not a CTS1 file")]
    NotSealed,
    /// The file ends before a chunk's tag.
    #[error("sealed file is cut short")]
    Truncated,
    /// The key, context, position or final flag does not match.
    #[error("sealed file does not open")]
    Corrupt,
    /// More chunks than a `u32` index can name.
    #[error("sealed file is too large")]
    TooLarge,
    /// The filesystem refused the part file or the finished name.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

/// A server media id: `8-4-4-4-12` hex, either case. The history gate uses this same check.
#[must_use]
pub fn is_media_id(id: &str) -> bool {
    construct_rules::media::id::is_media_id(id)
}

/// Associated data for a media file: `media/<id>`. Apple's `MediaManager.sealContext`.
#[must_use]
pub fn media_context(media_id: &str) -> String {
    format!("media/{media_id}")
}

/// Clear size of a sealed file of `file_size` bytes, without opening it.
#[must_use]
pub fn plaintext_len(file_size: u64) -> Option<u64> {
    let header = u64::try_from(HEADER_LEN + TAG_LEN).ok()?;
    if file_size < header {
        return None;
    }
    let body = file_size - u64::try_from(HEADER_LEN).ok()?;
    let full = u64::try_from(CHUNK_LEN + TAG_LEN).ok()?;
    let chunks = body.div_ceil(full);
    Some(body - chunks * u64::try_from(TAG_LEN).ok()?)
}

/// The file beside `database_dir`, never a path the caller can steer with the id.
pub fn sealed_media_path(database_dir: &Path, media_id: &str) -> Result<PathBuf, SealError> {
    if !is_media_id(media_id) {
        return Err(SealError::BadId);
    }
    Ok(database_dir.join(MEDIA_DIR).join(media_id))
}

/// `filesDir/media/<id>`: the pre-CTS1 Android cache. Opening failure deletes this file.
pub fn legacy_android_cache_path(files_dir: &Path, media_id: &str) -> Result<PathBuf, SealError> {
    if !is_media_id(media_id) {
        return Err(SealError::BadId);
    }
    Ok(files_dir.join(MEDIA_DIR).join(media_id))
}

/// Seal `plaintext` under a fresh file nonce.
///
/// # Errors
/// The key is the wrong length, or the plaintext needs more chunks than the index can name.
pub fn seal(plaintext: &[u8], key: &[u8], context: &str) -> Result<Vec<u8>, SealError> {
    let mut nonce = [0u8; FILE_NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    seal_with_nonce(plaintext, key, context, &nonce)
}

/// Open a complete CTS1 value. A server blob is [`SealError::NotSealed`], not a failed decrypt.
///
/// # Errors
/// The key is the wrong length, the bytes are not CTS1, or a chunk does not authenticate.
pub fn open(sealed: &[u8], key: &[u8], context: &str) -> Result<Vec<u8>, SealError> {
    if sealed.len() < HEADER_LEN + TAG_LEN || &sealed[..4] != MAGIC {
        return Err(SealError::NotSealed);
    }
    let key = key_array(key)?;
    let mut file_nonce = [0u8; FILE_NONCE_LEN];
    file_nonce.copy_from_slice(&sealed[4..HEADER_LEN]);
    let mut out = Vec::new();
    let mut offset = HEADER_LEN;
    let mut index = 0u32;
    loop {
        let remain = sealed.len() - offset;
        if remain < TAG_LEN {
            return Err(SealError::Truncated);
        }
        let end = offset + remain.min(CHUNK_LEN + TAG_LEN);
        let plain = open_chunk(
            &key,
            &file_nonce,
            context,
            index,
            end == sealed.len(),
            &sealed[offset..end],
        )?;
        out.extend_from_slice(&plain);
        if end == sealed.len() {
            return Ok(out);
        }
        offset = end;
        index = index.checked_add(1).ok_or(SealError::TooLarge)?;
    }
}

/// A CTS1 file that appears under its name only after the last chunk. Dropping it removes the
/// part file. Nothing in the clear is written.
#[must_use = "dropping the writer deletes the unfinished file"]
pub struct SealedMediaFile {
    writer: ChunkWriter,
    file: Option<File>,
    part: PathBuf,
    final_path: PathBuf,
    committed: bool,
}

impl SealedMediaFile {
    /// Start `database_dir/media/<id>`. `forbidden_cache` is Android's `filesDir/media`, `None`
    /// elsewhere; the file is refused when it would land in that directory, including through a
    /// symlink.
    ///
    /// # Errors
    /// The id or key is unusable, the destination is the legacy cache, a finished file is already
    /// present, or the part file cannot be created.
    pub fn begin(
        database_dir: &Path,
        media_id: &str,
        key: &[u8],
        forbidden_cache: Option<&Path>,
    ) -> Result<Self, SealError> {
        let final_path = sealed_media_path(database_dir, media_id)?;
        if let Some(cache) = forbidden_cache
            && collides_with_cache(&final_path, cache, media_id)?
        {
            return Err(SealError::LegacyCache);
        }
        let dir = final_path.parent().ok_or(SealError::BadId)?;
        fs::create_dir_all(dir)?;
        let part = dir.join(format!(".{media_id}{PART_MARK}"));
        let _ = fs::remove_file(&part);
        if final_path.exists() {
            return Err(SealError::AlreadyPresent);
        }
        let mut file = create_part(&part)?;
        let writer = ChunkWriter::new(key, media_context(media_id))?;
        file.write_all(&writer.header())?;
        Ok(Self {
            writer,
            file: Some(file),
            part,
            final_path,
            committed: false,
        })
    }

    /// Seal the next clear bytes. Only finished non-final chunks are written.
    ///
    /// # Errors
    /// The chunk could not be sealed or written.
    pub fn push(&mut self, plaintext: &[u8]) -> Result<(), SealError> {
        let sealed = self.writer.push(plaintext)?;
        self.file
            .as_mut()
            .ok_or(SealError::Truncated)?
            .write_all(&sealed)?;
        Ok(())
    }

    /// Flag the last chunk and publish the file. An existing final name is left untouched.
    ///
    /// # Errors
    /// The last chunk or the rename failed. The part file is removed either way.
    pub fn commit(mut self) -> Result<(), SealError> {
        let tail = self.writer.finish()?;
        let file = self.file.as_mut().ok_or(SealError::Truncated)?;
        file.write_all(&tail)?;
        file.sync_all()?;
        self.file.take();
        // Not a hard link, which would refuse a file that is there by itself: Android lets no app
        // make one.
        if self.final_path.exists() {
            return Err(SealError::AlreadyPresent);
        }
        fs::rename(&self.part, &self.final_path)?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for SealedMediaFile {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        self.file.take();
        let _ = fs::remove_file(&self.part);
    }
}

/// Read a finished CTS1 file one chunk at a time.
pub struct SealedReader {
    file: File,
    key: Zeroizing<[u8; KEY_LEN]>,
    context: String,
    file_nonce: [u8; FILE_NONCE_LEN],
    index: u32,
    remaining: u64,
    done: bool,
}

impl SealedReader {
    /// Open the sealed copy beside the database, if this device has one.
    ///
    /// `None` means the file is not there, so the caller keeps its server-blob cache. The key is
    /// checked when a chunk is read; a failed chunk is an error and the file is left in place.
    /// The legacy cache is refused before any read.
    ///
    /// # Errors
    /// The id, key or destination is unusable, or the file is not a CTS1 value this key opens.
    pub fn open_local(
        database_dir: &Path,
        media_id: &str,
        key: &[u8],
        forbidden_cache: &Path,
    ) -> Result<Option<Self>, SealError> {
        let path = sealed_media_path(database_dir, media_id)?;
        if collides_with_cache(&path, forbidden_cache, media_id)? {
            return Err(SealError::LegacyCache);
        }
        match Self::open(&path, key, &media_context(media_id)) {
            Err(SealError::Io(error)) if error.kind() == ErrorKind::NotFound => Ok(None),
            other => other.map(Some),
        }
    }

    /// Open a finished file. A missing magic is [`SealError::NotSealed`]; the file is not deleted.
    ///
    /// # Errors
    /// The path cannot be read, the key is the wrong length, or the header is not CTS1.
    pub fn open(path: &Path, key: &[u8], context: &str) -> Result<Self, SealError> {
        let mut file = File::open(path)?;
        let len = file.metadata()?.len();
        if len < (HEADER_LEN + TAG_LEN) as u64 {
            return Err(SealError::NotSealed);
        }
        let mut header = [0u8; HEADER_LEN];
        file.read_exact(&mut header)?;
        if &header[..4] != MAGIC {
            return Err(SealError::NotSealed);
        }
        let mut file_nonce = [0u8; FILE_NONCE_LEN];
        file_nonce.copy_from_slice(&header[4..]);
        Ok(Self {
            file,
            key: key_array(key)?,
            context: context.to_owned(),
            file_nonce,
            index: 0,
            remaining: len - HEADER_LEN as u64,
            done: false,
        })
    }

    /// The next clear chunk, or `None` after the flagged chunk.
    ///
    /// # Errors
    /// The file is cut short or a chunk does not authenticate. The file is left in place.
    pub fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, SealError> {
        if self.done {
            return Ok(None);
        }
        if self.remaining < TAG_LEN as u64 {
            return Err(SealError::Truncated);
        }
        let take = usize::try_from(self.remaining.min((CHUNK_LEN + TAG_LEN) as u64))
            .map_err(|_| SealError::TooLarge)?;
        let mut chunk = vec![0u8; take];
        self.file.read_exact(&mut chunk)?;
        self.remaining -= take as u64;
        let final_chunk = self.remaining == 0;
        let plain = open_chunk(
            &self.key,
            &self.file_nonce,
            &self.context,
            self.index,
            final_chunk,
            &chunk,
        )?;
        self.index = self.index.checked_add(1).ok_or(SealError::TooLarge)?;
        self.done = final_chunk;
        Ok(Some(plain.to_vec()))
    }
}

/// Remove crash leftovers named `.{id}.history-part`. A finished media file is not a match.
///
/// # Errors
/// The media directory could not be read.
pub fn remove_incomplete(database_dir: &Path) -> Result<usize, SealError> {
    let dir = database_dir.join(MEDIA_DIR);
    let entries = match fs::read_dir(&dir) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(0),
        other => other?,
    };
    let mut removed = 0;
    for entry in entries {
        let path = entry?.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if incomplete_name(name) {
            fs::remove_file(&path)?;
            removed += 1;
        }
    }
    Ok(removed)
}

struct ChunkWriter {
    key: Zeroizing<[u8; KEY_LEN]>,
    context: String,
    file_nonce: [u8; FILE_NONCE_LEN],
    index: u32,
    pending: Zeroizing<Vec<u8>>,
    finished: bool,
}

impl ChunkWriter {
    fn new(key: &[u8], context: String) -> Result<Self, SealError> {
        let mut file_nonce = [0u8; FILE_NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut file_nonce);
        Ok(Self {
            key: key_array(key)?,
            context,
            file_nonce,
            index: 0,
            pending: Zeroizing::new(Vec::new()),
            finished: false,
        })
    }

    fn header(&self) -> [u8; HEADER_LEN] {
        let mut header = [0u8; HEADER_LEN];
        header[..4].copy_from_slice(MAGIC);
        header[4..].copy_from_slice(&self.file_nonce);
        header
    }

    fn push(&mut self, data: &[u8]) -> Result<Vec<u8>, SealError> {
        if self.finished {
            return Err(SealError::Truncated);
        }
        self.pending.extend_from_slice(data);
        let mut out = Vec::new();
        while self.pending.len() > CHUNK_LEN {
            let mut chunk = Zeroizing::new(vec![0u8; CHUNK_LEN]);
            chunk.copy_from_slice(&self.pending[..CHUNK_LEN]);
            self.pending.drain(..CHUNK_LEN);
            out.extend(seal_chunk(
                &self.key,
                &self.file_nonce,
                &self.context,
                self.index,
                false,
                &chunk,
            )?);
            self.index = self.index.checked_add(1).ok_or(SealError::TooLarge)?;
        }
        Ok(out)
    }

    fn finish(&mut self) -> Result<Vec<u8>, SealError> {
        if self.finished {
            return Err(SealError::Truncated);
        }
        let pending = Zeroizing::new(std::mem::take(&mut *self.pending));
        let sealed = seal_chunk(
            &self.key,
            &self.file_nonce,
            &self.context,
            self.index,
            true,
            &pending,
        )?;
        self.finished = true;
        Ok(sealed)
    }
}

fn seal_with_nonce(
    plaintext: &[u8],
    key: &[u8],
    context: &str,
    file_nonce: &[u8; FILE_NONCE_LEN],
) -> Result<Vec<u8>, SealError> {
    let key = key_array(key)?;
    let mut out = Vec::with_capacity(HEADER_LEN + plaintext.len() + TAG_LEN);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(file_nonce);
    let mut offset = 0;
    let mut index = 0u32;
    loop {
        let end = (offset + CHUNK_LEN).min(plaintext.len());
        out.extend(seal_chunk(
            &key,
            file_nonce,
            context,
            index,
            end == plaintext.len(),
            &plaintext[offset..end],
        )?);
        if end == plaintext.len() {
            return Ok(out);
        }
        offset = end;
        index = index.checked_add(1).ok_or(SealError::TooLarge)?;
    }
}

fn seal_chunk(
    key: &[u8; KEY_LEN],
    file_nonce: &[u8; FILE_NONCE_LEN],
    context: &str,
    index: u32,
    final_chunk: bool,
    plaintext: &[u8],
) -> Result<Vec<u8>, SealError> {
    let cipher = Aes256Gcm::new(key.into());
    let nonce = chunk_nonce(file_nonce, index);
    cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: plaintext,
                aad: &associated_data(context, index, final_chunk),
            },
        )
        .map_err(|_| SealError::Corrupt)
}

fn open_chunk(
    key: &[u8; KEY_LEN],
    file_nonce: &[u8; FILE_NONCE_LEN],
    context: &str,
    index: u32,
    final_chunk: bool,
    chunk: &[u8],
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    if chunk.len() < TAG_LEN {
        return Err(SealError::Truncated);
    }
    let cipher = Aes256Gcm::new(key.into());
    let nonce = chunk_nonce(file_nonce, index);
    cipher
        .decrypt(
            (&nonce).into(),
            Payload {
                msg: chunk,
                aad: &associated_data(context, index, final_chunk),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| SealError::Corrupt)
}

fn associated_data(context: &str, index: u32, final_chunk: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(context.len() + 5);
    aad.extend_from_slice(context.as_bytes());
    aad.extend_from_slice(&index.to_be_bytes());
    aad.push(u8::from(final_chunk));
    aad
}

fn chunk_nonce(file_nonce: &[u8; FILE_NONCE_LEN], index: u32) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..FILE_NONCE_LEN].copy_from_slice(file_nonce);
    nonce[FILE_NONCE_LEN..].copy_from_slice(&index.to_be_bytes());
    nonce
}

fn key_array(key: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>, SealError> {
    let bytes: [u8; KEY_LEN] = key
        .try_into()
        .map_err(|_| SealError::InvalidKey(key.len()))?;
    Ok(Zeroizing::new(bytes))
}

fn collides_with_cache(
    destination: &Path,
    forbidden_cache: &Path,
    media_id: &str,
) -> Result<bool, SealError> {
    if forbidden_cache.as_os_str().is_empty() {
        return Err(SealError::LegacyCache);
    }
    let destination = identity(destination);
    let legacy = identity(&forbidden_cache.join(media_id));
    let cache = identity(forbidden_cache);
    Ok(destination == legacy || is_within(&destination, &cache))
}

fn incomplete_name(name: &str) -> bool {
    let Some(id) = name
        .strip_prefix('.')
        .and_then(|rest| rest.strip_suffix(PART_MARK))
    else {
        return false;
    };
    is_media_id(id)
}

fn create_part(path: &Path) -> Result<File, SealError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    Ok(options.open(path)?)
}

fn is_within(path: &Path, root: &Path) -> bool {
    path.starts_with(root) && path != root
}

/// Canonicalize the longest existing ancestor, so a symlink to the legacy cache is still refused
/// before the destination directory is created.
fn identity(path: &Path) -> PathBuf {
    let mut suffix = Vec::new();
    let mut cursor = path.to_path_buf();
    loop {
        if let Ok(canonical) = cursor.canonicalize() {
            let mut out = canonical;
            for part in suffix.iter().rev() {
                out.push(part);
            }
            return out;
        }
        let Some(name) = cursor.file_name() else {
            return normalize(path);
        };
        suffix.push(name.to_os_string());
        let Some(parent) = cursor.parent() else {
            return normalize(path);
        };
        if parent == cursor {
            return normalize(path);
        }
        cursor = parent.to_path_buf();
    }
}

fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "00000000-0000-4000-8000-000000000078";
    const KEY: [u8; 32] = [0x11; 32];
    const NONCE: [u8; 8] = [0x22; 8];

    fn context() -> String {
        media_context(ID)
    }

    fn fixture(name: &str) -> Vec<u8> {
        match name {
            "empty" => include_bytes!("../fixtures/cts1/empty.bin").to_vec(),
            "short" => include_bytes!("../fixtures/cts1/short.bin").to_vec(),
            "chunk" => include_bytes!("../fixtures/cts1/chunk.bin").to_vec(),
            "over" => include_bytes!("../fixtures/cts1/over.bin").to_vec(),
            _ => unreachable!(),
        }
    }

    fn plain(name: &str) -> Vec<u8> {
        match name {
            "empty" => Vec::new(),
            "short" => b"konstruct".to_vec(),
            "chunk" => vec![0xAB; CHUNK_LEN],
            "over" => vec![0xCD; CHUNK_LEN + 1],
            _ => unreachable!(),
        }
    }

    /// CryptoKit sealed these bytes. Mutation: drop the final flag — a full chunk no longer opens.
    #[test]
    fn swift_bytes_open_and_seal_back() {
        for name in ["empty", "short", "chunk", "over"] {
            let sealed = fixture(name);
            let expected = plain(name);
            assert_eq!(open(&sealed, &KEY, &context()).unwrap(), expected, "{name}");
            assert_eq!(
                seal_with_nonce(&expected, &KEY, &context(), &NONCE).unwrap(),
                sealed,
                "{name}"
            );
            assert_eq!(
                plaintext_len(sealed.len() as u64),
                Some(expected.len() as u64)
            );
        }
    }

    /// Streaming keeps one byte back, as `SealedFile.Writer` does. Mutation: seal a full chunk early.
    #[test]
    fn streamed_chunks_match_the_swift_file() {
        let expected = plain("over");
        let mut writer = ChunkWriter {
            key: Zeroizing::new(KEY),
            context: context(),
            file_nonce: NONCE,
            index: 0,
            pending: Zeroizing::new(Vec::new()),
            finished: false,
        };
        let mut out = writer.header().to_vec();
        for piece in expected.chunks(1000) {
            out.extend(writer.push(piece).unwrap());
        }
        out.extend(writer.finish().unwrap());
        assert_eq!(out, fixture("over"));

        let mut exact = ChunkWriter {
            key: Zeroizing::new(KEY),
            context: context(),
            file_nonce: NONCE,
            index: 0,
            pending: Zeroizing::new(Vec::new()),
            finished: false,
        };
        let mut exact_out = exact.header().to_vec();
        exact_out.extend(exact.push(&plain("chunk")).unwrap());
        exact_out.extend(exact.finish().unwrap());
        assert_eq!(exact_out, fixture("chunk"));
    }

    #[test]
    fn a_moved_or_cut_file_does_not_open() {
        let sealed = fixture("short");
        assert!(matches!(
            open(&sealed, &KEY, "media/other"),
            Err(SealError::Corrupt)
        ));
        assert!(matches!(
            open(&sealed, &[0x12; 32], &context()),
            Err(SealError::Corrupt)
        ));
        assert!(matches!(
            open(&sealed[..sealed.len() - 1], &KEY, &context()),
            Err(SealError::Corrupt)
        ));
        let mut cut = fixture("over");
        cut.truncate(HEADER_LEN + CHUNK_LEN + TAG_LEN);
        assert!(matches!(
            open(&cut, &KEY, &context()),
            Err(SealError::Corrupt)
        ));
        assert!(matches!(
            open(b"not-cts1-at-all-padding!!", &KEY, &context()),
            Err(SealError::NotSealed)
        ));
    }

    /// The old cache deletes a file it cannot open. Mutation: skip the collision check.
    #[test]
    fn cts1_is_refused_in_the_legacy_cache_and_a_drop_leaves_nothing() {
        let root = tempfile::tempdir().unwrap();
        let files_dir = root.path().join("files");
        let cache = files_dir.join(MEDIA_DIR);
        fs::create_dir_all(&cache).unwrap();
        let store_dir = root.path().join("noBackup");
        fs::create_dir_all(&store_dir).unwrap();
        let linked = root.path().join("linked-files");
        std::os::unix::fs::symlink(&files_dir, &linked).unwrap();

        assert!(matches!(
            SealedMediaFile::begin(&files_dir, ID, &KEY, Some(&cache)),
            Err(SealError::LegacyCache)
        ));
        assert!(matches!(
            SealedMediaFile::begin(&linked, ID, &KEY, Some(&cache)),
            Err(SealError::LegacyCache)
        ));
        assert!(sealed_media_path(&store_dir, "../escape").is_err());

        let mut writer = SealedMediaFile::begin(&store_dir, ID, &KEY, Some(&cache)).unwrap();
        writer.push(b"cleartext-must-not-hit-disk").unwrap();
        drop(writer);
        let media = store_dir.join(MEDIA_DIR);
        let names: Vec<_> = fs::read_dir(&media)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert!(names.is_empty(), "{names:?}");
        let dumped = fs::read_dir(&media).unwrap().count();
        assert_eq!(dumped, 0);
        assert!(
            !fs::read_dir(&cache)
                .unwrap()
                .any(|e| e.unwrap().path().exists())
        );
    }

    /// A finished file is what the reader opens, and a second import does not replace it.
    #[test]
    fn commit_publishes_one_file_the_reader_opens_offline() {
        let root = tempfile::tempdir().unwrap();
        let store_dir = root.path().join("db");
        let cache = root.path().join("files").join(MEDIA_DIR);
        fs::create_dir_all(&cache).unwrap();
        let mut clear = b"cleartext-must-not-hit-disk-".to_vec();
        clear.resize(CHUNK_LEN + 1, 0xCD);
        let mut writer = SealedMediaFile::begin(&store_dir, ID, &KEY, Some(&cache)).unwrap();
        for piece in clear.chunks(4096) {
            writer.push(piece).unwrap();
        }
        writer.commit().unwrap();

        let path = sealed_media_path(&store_dir, ID).unwrap();
        let bytes = fs::read(&path).unwrap();
        assert!(
            !bytes
                .windows(26)
                .any(|window| window == b"cleartext-must-not-hit-disk"),
            "the file at rest is not the clear bytes"
        );
        assert_eq!(&bytes[..4], MAGIC);
        assert!(!cache.join(ID).exists());
        let mut reader = SealedReader::open(&path, &KEY, &media_context(ID)).unwrap();
        let mut opened = Vec::new();
        while let Some(chunk) = reader.next_chunk().unwrap() {
            opened.extend(chunk);
        }
        assert_eq!(opened, clear);
        assert!(matches!(
            SealedMediaFile::begin(&store_dir, ID, &KEY, Some(&cache)),
            Err(SealError::AlreadyPresent)
        ));
        assert_eq!(fs::read(&path).unwrap(), bytes, "the first file stays");

        let other = "00000000-0000-4000-8000-000000000079";
        let mut raced = SealedMediaFile::begin(&store_dir, other, &KEY, Some(&cache)).unwrap();
        let raced_path = sealed_media_path(&store_dir, other).unwrap();
        fs::write(&raced_path, b"held-local-file").unwrap();
        raced.push(b"imported").unwrap();
        assert!(matches!(raced.commit(), Err(SealError::AlreadyPresent)));
        assert_eq!(fs::read(&raced_path).unwrap(), b"held-local-file");
    }

    #[test]
    fn a_crash_part_is_named_and_removed_without_touching_the_file() {
        let root = tempfile::tempdir().unwrap();
        let store_dir = root.path().join("db");
        let cache = root.path().join("files/media");
        fs::create_dir_all(&cache).unwrap();
        let mut writer = SealedMediaFile::begin(&store_dir, ID, &KEY, Some(&cache)).unwrap();
        writer.push(b"kept").unwrap();
        writer.commit().unwrap();
        let part = store_dir.join(MEDIA_DIR).join(format!(".{ID}{PART_MARK}"));
        fs::write(&part, b"CTS1 leftover").unwrap();
        assert_eq!(remove_incomplete(&store_dir).unwrap(), 1);
        assert!(!part.exists());
        assert!(sealed_media_path(&store_dir, ID).unwrap().exists());
        fs::write(store_dir.join(MEDIA_DIR).join("notes.txt"), b"no").unwrap();
        assert_eq!(remove_incomplete(&store_dir).unwrap(), 0);
    }

    /// Anything that is not a dashed `8-4-4-4-12` id is refused by both path builders; the id
    /// becomes a file name, so a length-only check would let `../` out of the media directory.
    #[test]
    fn both_path_builders_refuse_an_id_that_is_not_a_server_id() {
        let root = tempfile::tempdir().unwrap();
        for id in ["../escape", "00000000-0000-4000-8000-00000000007"] {
            assert!(
                matches!(sealed_media_path(root.path(), id), Err(SealError::BadId)),
                "sealed media path for {id}"
            );
            assert!(
                matches!(
                    legacy_android_cache_path(root.path(), id),
                    Err(SealError::BadId)
                ),
                "legacy cache path for {id}"
            );
        }
        assert!(sealed_media_path(root.path(), ID).is_ok());
        assert!(legacy_android_cache_path(root.path(), ID).is_ok());
    }

    /// An empty file is still one final chunk: `HEADER_LEN + TAG_LEN` bytes is the shortest value
    /// that opens. Treating that length as too short rejects every empty media file.
    #[test]
    fn an_empty_sealed_file_is_valid_at_the_minimum_length() {
        let sealed = fixture("empty");
        assert_eq!(sealed.len(), HEADER_LEN + TAG_LEN);
        assert_eq!(open(&sealed, &KEY, &context()).unwrap(), Vec::<u8>::new());
        assert!(matches!(
            open(&sealed[..sealed.len() - 1], &KEY, &context()),
            Err(SealError::NotSealed)
        ));

        let root = tempfile::tempdir().unwrap();
        let store_dir = root.path().join("db");
        let cache = root.path().join("files").join(MEDIA_DIR);
        fs::create_dir_all(&cache).unwrap();
        let writer = SealedMediaFile::begin(&store_dir, ID, &KEY, Some(&cache)).unwrap();
        writer.commit().unwrap();
        let path = sealed_media_path(&store_dir, ID).unwrap();
        assert_eq!(fs::read(&path).unwrap().len(), HEADER_LEN + TAG_LEN);
        let mut reader = SealedReader::open_local(&store_dir, ID, &KEY, &cache)
            .unwrap()
            .expect("the shortest file is a file, not absence");
        assert_eq!(reader.next_chunk().unwrap(), Some(Vec::new()));
        assert_eq!(reader.next_chunk().unwrap(), None);
    }

    /// A tail shorter than a tag is a cut file: `Truncated`, not a final short chunk and not a
    /// silent end. The first, complete chunk still reads.
    #[test]
    fn a_tail_shorter_than_a_tag_is_truncated() {
        let root = tempfile::tempdir().unwrap();
        let store_dir = root.path().join("db");
        let cache = root.path().join("files").join(MEDIA_DIR);
        fs::create_dir_all(&cache).unwrap();
        let sealed = fixture("over");
        let path = sealed_media_path(&store_dir, ID).unwrap();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let cut = &sealed[..HEADER_LEN + CHUNK_LEN + TAG_LEN + 5];
        fs::write(&path, cut).unwrap();

        let mut reader = SealedReader::open_local(&store_dir, ID, &KEY, &cache)
            .unwrap()
            .expect("the header is present");
        assert_eq!(reader.next_chunk().unwrap().unwrap(), vec![0xCD; CHUNK_LEN]);
        assert!(matches!(reader.next_chunk(), Err(SealError::Truncated)));
    }

    /// A missing sealed copy is absent, not a deleted cache file. Mutation: treat not-found as corrupt.
    #[test]
    fn a_missing_local_file_is_absent_and_a_bad_open_leaves_it() {
        let root = tempfile::tempdir().unwrap();
        let store_dir = root.path().join("db");
        let cache = root.path().join("files").join(MEDIA_DIR);
        fs::create_dir_all(&cache).unwrap();
        let legacy = cache.join(ID);
        fs::write(&legacy, b"server-blob").unwrap();
        assert!(
            SealedReader::open_local(&store_dir, ID, &KEY, &cache)
                .unwrap()
                .is_none()
        );
        assert_eq!(fs::read(&legacy).unwrap(), b"server-blob");

        let mut writer = SealedMediaFile::begin(&store_dir, ID, &KEY, Some(&cache)).unwrap();
        writer.push(b"konstruct").unwrap();
        writer.commit().unwrap();
        let path = sealed_media_path(&store_dir, ID).unwrap();
        let before = fs::read(&path).unwrap();
        let mut wrong = SealedReader::open_local(&store_dir, ID, &[0x12; 32], &cache)
            .unwrap()
            .expect("a CTS1 header is present; the key is checked per chunk");
        assert!(matches!(wrong.next_chunk(), Err(SealError::Corrupt)));
        assert_eq!(fs::read(&path).unwrap(), before);
        assert!(matches!(
            SealedReader::open_local(&cache, ID, &KEY, &cache),
            Err(SealError::LegacyCache)
        ));
        let mut reader = SealedReader::open_local(&store_dir, ID, &KEY, &cache)
            .unwrap()
            .expect("the sealed copy is there");
        assert_eq!(reader.next_chunk().unwrap().unwrap(), b"konstruct");
        assert!(reader.next_chunk().unwrap().is_none());
    }
}
