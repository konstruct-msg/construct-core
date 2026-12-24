//! The durable handoff from an outgoing photo upload to the ordinary message outbox.

use std::collections::HashSet;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use rusqlite::{OptionalExtension, TransactionBehavior, params};
use uuid::Uuid;

use crate::error::{Result, StoreError};
use crate::model::{Message, delivery};
use crate::observer::Table;
use crate::payload::Payload;

use super::Store;
use super::messages::insert_message_in;

/// One upload the process can start again. The checkpoint is a core-owned CFE blob, not a
/// photo. It is opaque here because the store is below the core's format registry.
#[derive(Clone, PartialEq, Eq)]
pub struct PendingPhotoUpload {
    pub checkpoint: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

impl fmt::Debug for PendingPhotoUpload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingPhotoUpload").finish_non_exhaustive()
    }
}

impl Store {
    /// Register the placeholder and upload permission together, after publishing its sealed
    /// file and before asking the server for a token. False if the id is already held, or its
    /// chat no longer exists or permits a send.
    pub fn stage_photo_upload(
        &self,
        placeholder: &Message,
        checkpoint: &[u8],
        ciphertext: &[u8],
    ) -> Result<bool> {
        if !canonical_id(&placeholder.id)
            || !placeholder.is_sent_by_me
            || placeholder.delivery_status != delivery::SENDING
            || checkpoint.is_empty()
            || ciphertext.is_empty()
        {
            return Err(StoreError::InvalidPhotoUpload);
        }
        let dir = photo_dir(self.path().ok_or(StoreError::PhotoStoreInMemory)?);
        {
            let mut conn = self.lock();
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let allowed = tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM chats c JOIN contacts p ON p.id = c.peer_id
                 WHERE c.id = ?1 AND p.id = ?2 AND p.is_blocked = 0)",
                params![placeholder.chat_id, placeholder.to_user_id],
                |row| row.get::<_, bool>(0),
            )?;
            if !allowed || !insert_message_in(&tx, placeholder, None)? {
                return Ok(false);
            }
            tx.execute(
                "INSERT INTO photo_outbox (message_id, checkpoint) VALUES (?1, ?2)",
                params![placeholder.id, checkpoint],
            )?;
            // File publication precedes the DB commit. A crash here leaves an orphan file,
            // never a committed job with no file. The same writer lock protects its sweep.
            publish(&dir, &placeholder.id, ciphertext)?;
            tx.commit()?;
        }
        self.notify(Table::Messages, vec![placeholder.id.clone()]);
        Ok(true)
    }

    /// IDs of jobs not yet handed to the message outbox, in transcript order. One for an account
    /// the chat was with before waits until the chat is with it again.
    pub fn pending_photo_ids(&self) -> Result<Vec<String>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT p.message_id FROM photo_outbox p JOIN messages m ON m.id = p.message_id
             WHERE p.checkpoint IS NOT NULL AND m.past_account IS NULL
             ORDER BY m.order_key, m.id",
        )?;
        Ok(stmt
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    }

    /// Read the checkpoint and exact sealed bytes of one active upload. Cancellation and handoff
    /// remove permission to read for upload; a missing file for an active job is an I/O error.
    pub fn load_photo_upload(&self, id: &str) -> Result<Option<PendingPhotoUpload>> {
        if !canonical_id(id) {
            return Err(StoreError::InvalidPhotoUpload);
        }
        let dir = photo_dir(self.path().ok_or(StoreError::PhotoStoreInMemory)?);
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let checkpoint = tx.query_row(
            "SELECT checkpoint FROM photo_outbox WHERE message_id = ?1 AND checkpoint IS NOT NULL",
            [id],
            |row| row.get(0),
        ).optional()?;
        let Some(checkpoint) = checkpoint else {
            return Ok(None);
        };
        let ciphertext = fs::read(dir.join(id))?;
        tx.commit()?;
        Ok(Some(PendingPhotoUpload {
            checkpoint,
            ciphertext,
        }))
    }

    /// Remove files without a durable owner: cancelled or sent photos, and interrupted staging
    /// writes. The write lock also excludes a publisher on another connection.
    pub fn collect_photo_files(&self) -> Result<u64> {
        let dir = photo_dir(self.path().ok_or(StoreError::PhotoStoreInMemory)?);
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let owned = {
            let mut stmt = tx.prepare("SELECT message_id FROM photo_outbox")?;
            stmt.query_map([], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<HashSet<_>>>()?
        };
        let files = match fs::read_dir(dir) {
            Ok(files) => files,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e.into()),
        };
        let mut removed = 0;
        for entry in files {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let is_orphan = canonical_id(name) && !owned.contains(name);
            let is_partial = name.strip_suffix(".part").is_some_and(canonical_id);
            if is_orphan || is_partial {
                fs::remove_file(entry.path())?;
                removed += 1;
            }
        }
        tx.commit()?;
        Ok(removed)
    }

    /// Record the upload ACK as the ready CTM1 wire-content body and queue the same message in
    /// one transaction. The old upload checkpoint (including its key) is replaced, not duplicated.
    /// False for an already-applied ACK or a job cancelled while waiting for the server. When the
    /// chat went on with another account meanwhile, the message is failed instead of queued.
    pub fn complete_photo_upload(
        &self,
        id: &str,
        body: &[u8],
        search_text: Option<&str>,
    ) -> Result<bool> {
        if !matches!(Payload::decode(body), Payload::MessageContent(content) if !content.is_empty())
        {
            return Err(StoreError::InvalidPhotoUpload);
        }
        {
            let mut conn = self.lock();
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let stage = tx.query_row(
                "SELECT m.delivery_status FROM photo_outbox p JOIN messages m ON m.id = p.message_id
                 WHERE p.message_id = ?1 AND p.checkpoint IS NOT NULL",
                [id],
                |row| row.get::<_, i16>(0),
            ).optional()?;
            if !matches!(stage, Some(delivery::SENDING | delivery::FAILED)) {
                return Ok(false);
            }
            tx.execute(
                "UPDATE messages SET body = ?2, retry_count = 0,
                     delivery_status = CASE WHEN past_account IS NULL THEN ?3 ELSE ?4 END
                 WHERE id = ?1",
                params![id, body, delivery::QUEUED, delivery::FAILED],
            )?;
            // The placeholder had no search entry. Index the caption, not the CFE or media key.
            if let Some(text) = search_text.filter(|text| !text.is_empty()) {
                tx.execute(
                    "INSERT INTO message_search (rowid, text) SELECT rowid, ?2 FROM messages WHERE id = ?1",
                    params![id, text],
                )?;
            }
            tx.execute(
                "UPDATE photo_outbox SET checkpoint = NULL WHERE message_id = ?1",
                [id],
            )?;
            tx.commit()?;
        }
        self.notify(Table::Messages, vec![id.to_string()]);
        Ok(true)
    }
}

fn canonical_id(id: &str) -> bool {
    Uuid::parse_str(id).is_ok_and(|parsed| parsed.to_string() == id)
}

pub(super) fn photo_dir(database: &Path) -> PathBuf {
    let mut name = database.as_os_str().to_os_string();
    name.push(".photo-outbox");
    PathBuf::from(name)
}

fn publish(dir: &Path, id: &str, ciphertext: &[u8]) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let partial = dir.join(format!("{id}.part"));
    match fs::remove_file(&partial) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let result = (|| {
        let mut file: File = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&partial)?;
        file.write_all(ciphertext)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&partial, dir.join(id))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&partial);
    }
    result
}
