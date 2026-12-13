//! Delivery bookkeeping: server ids, deduplication, chunk assembly, and resends.

use rusqlite::{OptionalExtension, Row, params};

use crate::error::Result;
use crate::model::{PendingChunk, PendingResend};

use super::Store;

impl Store {
    // MARK: - Server message ids

    /// Remember that the server named our message `local_id` as `server_id`. Ids compare
    /// case-insensitively (UUID text), so both are kept lowercase. A server id recorded again
    /// takes the new message: the server never reuses one, so that is a correction.
    pub fn record_server_message_id(
        &self,
        server_id: &str,
        local_id: &str,
        recorded_at: i64,
    ) -> Result<()> {
        self.lock().execute(
            "INSERT INTO server_message_ids (server_id, local_id, recorded_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(server_id) DO UPDATE SET local_id = excluded.local_id,
                                                  recorded_at = excluded.recorded_at",
            params![
                server_id.to_ascii_lowercase(),
                local_id.to_ascii_lowercase(),
                recorded_at
            ],
        )?;
        Ok(())
    }

    /// Our message id for a server id, if we sent under it.
    pub fn local_message_id(&self, server_id: &str) -> Result<Option<String>> {
        Ok(self
            .lock()
            .query_row(
                "SELECT local_id FROM server_message_ids WHERE server_id = ?1",
                [server_id.to_ascii_lowercase()],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Forget ids recorded before `cutoff` (ms); returns how many.
    pub fn forget_server_message_ids_before(&self, cutoff: i64) -> Result<u64> {
        Ok(self.lock().execute(
            "DELETE FROM server_message_ids WHERE recorded_at < ?1",
            [cutoff],
        )? as u64)
    }

    // MARK: - Processed messages

    /// Remember that the envelope `message_id` was processed, so a redelivery is not processed
    /// again. Ids are the server's envelope ids, compared exactly. One already here keeps its
    /// first time. Returns whether it was new.
    pub fn mark_processed(
        &self,
        message_id: &str,
        sender_id: &str,
        processed_at: i64,
    ) -> Result<bool> {
        Ok(self.lock().execute(
            "INSERT OR IGNORE INTO processed_messages (message_id, sender_id, processed_at)
             VALUES (?1, ?2, ?3)",
            params![message_id, sender_id, processed_at],
        )? == 1)
    }

    pub fn is_processed(&self, message_id: &str) -> Result<bool> {
        Ok(self.lock().query_row(
            "SELECT EXISTS(SELECT 1 FROM processed_messages WHERE message_id = ?1)",
            [message_id],
            |row| row.get(0),
        )?)
    }

    /// Every id held — to warm an in-memory cache at launch.
    pub fn processed_message_ids(&self) -> Result<Vec<String>> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT message_id FROM processed_messages")?;
        let ids = stmt
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(ids)
    }

    /// Forget envelopes processed before `cutoff` (ms) — past the server's redelivery window.
    pub fn forget_processed_before(&self, cutoff: i64) -> Result<u64> {
        Ok(self.lock().execute(
            "DELETE FROM processed_messages WHERE processed_at < ?1",
            [cutoff],
        )? as u64)
    }

    // MARK: - Pending chunks

    /// Keep a decrypted chunk. A redelivered chunk keeps the copy already held. Returns whether
    /// it was new.
    pub fn add_pending_chunk(&self, chunk: &PendingChunk) -> Result<bool> {
        Ok(self.lock().execute(
            "INSERT OR IGNORE INTO pending_chunks (sender_id, message_id, chunk_index,
                total_chunks, plaintext_length, content_type, payload, envelope_id, received_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                chunk.sender_id,
                chunk.message_id,
                chunk.chunk_index,
                chunk.total_chunks,
                chunk.plaintext_length,
                chunk.content_type,
                chunk.payload,
                chunk.envelope_id,
                chunk.received_at
            ],
        )? == 1)
    }

    /// The chunks held of one sender's message, by index.
    pub fn pending_chunks(&self, sender_id: &str, message_id: &str) -> Result<Vec<PendingChunk>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT {PENDING_CHUNK_COLUMNS} FROM pending_chunks
             WHERE sender_id = ?1 AND message_id = ?2 ORDER BY chunk_index"
        ))?;
        let rows = stmt
            .query_map([sender_id, message_id], pending_chunk_row)?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    /// How many chunks of one sender's message are held — whether it is complete, without
    /// reading the payloads.
    pub fn pending_chunk_count(&self, sender_id: &str, message_id: &str) -> Result<u32> {
        Ok(self.lock().query_row(
            "SELECT COUNT(*) FROM pending_chunks WHERE sender_id = ?1 AND message_id = ?2",
            [sender_id, message_id],
            |row| row.get(0),
        )?)
    }

    /// Every message with chunks held, as (sender, message) — to resume or expire at launch.
    pub fn pending_chunk_messages(&self) -> Result<Vec<(String, String)>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT sender_id, message_id FROM pending_chunks
             GROUP BY sender_id, message_id ORDER BY MIN(received_at), sender_id, message_id",
        )?;
        let rows = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    /// Drop one sender's message — assembled, or given up on.
    pub fn delete_pending_chunks(&self, sender_id: &str, message_id: &str) -> Result<()> {
        self.lock().execute(
            "DELETE FROM pending_chunks WHERE sender_id = ?1 AND message_id = ?2",
            [sender_id, message_id],
        )?;
        Ok(())
    }

    /// Forget chunks received before `cutoff` (ms); returns how many.
    pub fn forget_pending_chunks_before(&self, cutoff: i64) -> Result<u64> {
        Ok(self.lock().execute(
            "DELETE FROM pending_chunks WHERE received_at < ?1",
            [cutoff],
        )? as u64)
    }

    // MARK: - Pending resends

    /// Queue a resend. A second request for the same copy keeps the first row, its age and its
    /// attempts. Returns whether it was new.
    pub fn queue_resend(&self, resend: &PendingResend) -> Result<bool> {
        Ok(self.lock().execute(
            "INSERT OR IGNORE INTO pending_resends
                (message_id, device_id, account_id, created_at, attempts)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                resend.message_id,
                resend.device_id,
                resend.account_id,
                resend.created_at,
                resend.attempts
            ],
        )? == 1)
    }

    /// Every queued resend, oldest first.
    pub fn pending_resends(&self) -> Result<Vec<PendingResend>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT message_id, device_id, account_id, created_at, attempts FROM pending_resends
             ORDER BY created_at, message_id, device_id",
        )?;
        let rows = stmt
            .query_map([], |row| {
                Ok(PendingResend {
                    message_id: row.get(0)?,
                    device_id: row.get(1)?,
                    account_id: row.get(2)?,
                    created_at: row.get(3)?,
                    attempts: row.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    /// One more failed try; returns the attempts now, or `None` when the resend is not queued.
    pub fn count_resend_attempt(&self, message_id: &str, device_id: &str) -> Result<Option<u32>> {
        Ok(self
            .lock()
            .query_row(
                "UPDATE pending_resends SET attempts = attempts + 1
                 WHERE message_id = ?1 AND device_id = ?2 RETURNING attempts",
                [message_id, device_id],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// The copy was sent, or will never be.
    pub fn delete_resend(&self, message_id: &str, device_id: &str) -> Result<()> {
        self.lock().execute(
            "DELETE FROM pending_resends WHERE message_id = ?1 AND device_id = ?2",
            [message_id, device_id],
        )?;
        Ok(())
    }

    /// Forget resends queued before `cutoff` (ms); returns how many.
    pub fn forget_resends_before(&self, cutoff: i64) -> Result<u64> {
        Ok(self.lock().execute(
            "DELETE FROM pending_resends WHERE created_at < ?1",
            [cutoff],
        )? as u64)
    }
}

const PENDING_CHUNK_COLUMNS: &str = "sender_id, message_id, chunk_index, total_chunks,
    plaintext_length, content_type, payload, envelope_id, received_at";

fn pending_chunk_row(row: &Row<'_>) -> rusqlite::Result<PendingChunk> {
    Ok(PendingChunk {
        sender_id: row.get(0)?,
        message_id: row.get(1)?,
        chunk_index: row.get(2)?,
        total_chunks: row.get(3)?,
        plaintext_length: row.get(4)?,
        content_type: row.get(5)?,
        payload: row.get(6)?,
        envelope_id: row.get(7)?,
        received_at: row.get(8)?,
    })
}
