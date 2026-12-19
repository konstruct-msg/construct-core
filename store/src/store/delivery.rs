//! Delivery bookkeeping: server ids, deduplication, messages that come in parts, receipts, and
//! resends.

use construct_rules::chat::message_order;
use construct_rules::receiving::delivery_receipt::{self, Named};
use construct_rules::receiving::message_parts::{self, Part, Step, Whole};
use rusqlite::{Connection, OptionalExtension, params};

use crate::error::Result;
use crate::model::{LostMessage, Message, MessagePart, PartOutcome, PendingResend, delivery};
use crate::observer::Table;

use super::Store;

mod held;
mod opened;

pub use opened::OpenedAgain;

/// See `Store::record_server_message_id`.
fn record_server_id(
    conn: &Connection,
    server_id: &str,
    local_id: &str,
    recorded_at: i64,
) -> Result<()> {
    conn.execute(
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
        record_server_id(&self.lock(), server_id, local_id, recorded_at)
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

    // MARK: - Parts of a message

    /// Take one decrypted part of a message from `sender_id`, as `receiving::message_parts`
    /// decides. What it answers is committed: a part that waits is on disk, so its envelope is
    /// handled. A message given out complete keeps its parts until it is handled too
    /// (`Store::opened_handled`): taken any earlier, a crash before its row would lose them all
    /// (todo 428). Any of its parts again gives it out again.
    pub fn accept_message_part(
        &self,
        sender_id: &str,
        part: MessagePart,
        received_at: i64,
    ) -> Result<PartOutcome> {
        let arriving = Part {
            of: Whole {
                content_type: part.content_type,
                total: part.total,
                length: part.length,
            },
            index: part.index,
        };
        // Nothing held changes the answer for a message in one part: the store is not asked.
        match message_parts::accept(arriving, &[]) {
            Step::TakeWhole => return Ok(PartOutcome::Complete(part.body)),
            Step::Refuse => return Ok(PartOutcome::Refused),
            Step::Keep | Step::StartOver | Step::Join => {}
        }

        let key = [sender_id, part.message_id.as_str()];
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let step = message_parts::accept(arriving, &held_parts(&tx, key)?);
        if step == Step::StartOver {
            delete_parts(&tx, key)?;
        }
        tx.execute(
            "INSERT OR IGNORE INTO pending_chunks (sender_id, message_id, chunk_index,
                total_chunks, plaintext_length, content_type, payload, received_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                sender_id,
                part.message_id,
                part.index,
                part.total,
                part.length,
                part.content_type,
                part.body,
                received_at
            ],
        )?;
        let outcome = if step == Step::Join {
            match joined(&tx, key, arriving.of)? {
                Some(body) => PartOutcome::Complete(body),
                None => {
                    delete_parts(&tx, key)?;
                    PartOutcome::Refused
                }
            }
        } else {
            PartOutcome::Waiting
        };
        tx.commit()?;
        Ok(outcome)
    }

    /// Give up the messages whose other parts did not come in time
    /// (`message_parts::RETENTION_MS`), oldest first. Each is a message the person never sees, so
    /// the caller reports it.
    pub fn give_up_message_parts(&self, now: i64) -> Result<Vec<LostMessage>> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let lost = {
            let mut stmt = tx.prepare(
                "SELECT sender_id, message_id, COUNT(*), MAX(total_chunks) FROM pending_chunks
                 WHERE (sender_id, message_id) IN
                    (SELECT sender_id, message_id FROM pending_chunks WHERE received_at < ?1)
                 GROUP BY sender_id, message_id ORDER BY MIN(received_at), sender_id, message_id",
            )?;
            stmt.query_map([message_parts::given_up_before_ms(now)], |row| {
                Ok(LostMessage {
                    sender_id: row.get(0)?,
                    message_id: row.get(1)?,
                    held: row.get(2)?,
                    total: row.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
        };
        for message in &lost {
            delete_parts(&tx, [&message.sender_id, &message.message_id])?;
        }
        tx.commit()?;
        Ok(lost)
    }

    // MARK: - Delivery receipts

    /// Take the end-to-end receipt of account `peer_id` for `message_ids`, as
    /// `receiving::delivery_receipt` decides: ours become delivered, and one not here yet is
    /// remembered for `insert_message`. A delivered row still waiting for its server order takes
    /// its own time, since nothing else will place it. Returns the rows that changed.
    pub fn record_delivery_receipt(
        &self,
        peer_id: &str,
        message_ids: &[String],
        received_at: i64,
    ) -> Result<Vec<String>> {
        let changed = {
            let mut conn = self.lock();
            let tx = conn.transaction()?;
            tx.execute(
                "DELETE FROM early_receipts WHERE received_at < ?1",
                [delivery_receipt::forgotten_before_ms(received_at)],
            )?;
            let mut changed = Vec::new();
            for id in message_ids {
                let row = receipted_row(&tx, id)?;
                let named = row.as_ref().map(|r| Named {
                    sent_by_me: r.sent_by_me,
                    to: &r.to,
                });
                match (delivery_receipt::read(peer_id, id, named), row) {
                    (delivery_receipt::Step::Deliver, Some(row)) => {
                        if deliver(&tx, &row)? {
                            changed.push(row.id);
                        }
                    }
                    (delivery_receipt::Step::Hold, _) => {
                        tx.execute(
                            "INSERT OR IGNORE INTO early_receipts (message_id, peer_id, received_at)
                             VALUES (?1, ?2, ?3)",
                            params![
                                id.to_ascii_lowercase(),
                                peer_id.to_ascii_lowercase(),
                                received_at
                            ],
                        )?;
                    }
                    _ => {}
                }
            }
            tx.execute(
                "DELETE FROM early_receipts WHERE peer_id = ?1 AND rowid NOT IN
                    (SELECT rowid FROM early_receipts WHERE peer_id = ?1
                     ORDER BY received_at DESC, rowid DESC LIMIT ?2)",
                params![
                    peer_id.to_ascii_lowercase(),
                    delivery_receipt::MAX_HELD_PER_PEER
                ],
            )?;
            tx.commit()?;
            changed
        };
        if !changed.is_empty() {
            self.notify(Table::Messages, changed.clone());
        }
        Ok(changed)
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

/// What a receipt needs of the message it names.
struct Receipted {
    id: String,
    sent_by_me: bool,
    to: String,
    timestamp: i64,
    order_key: String,
}

/// The message a receipt names: by our id, whatever its case, or by the id the server gave a
/// sealed copy of it.
fn receipted_row(conn: &Connection, named: &str) -> Result<Option<Receipted>> {
    let lower = named.to_ascii_lowercase();
    Ok(conn
        .query_row(
            "SELECT id, is_sent_by_me, to_user_id, timestamp, order_key FROM messages
             WHERE id IN (?1, ?2, ?3,
                (SELECT local_id FROM server_message_ids WHERE server_id = ?2),
                (SELECT upper(local_id) FROM server_message_ids WHERE server_id = ?2))
             LIMIT 1",
            params![named, lower, named.to_ascii_uppercase()],
            |row| {
                Ok(Receipted {
                    id: row.get(0)?,
                    sent_by_me: row.get(1)?,
                    to: row.get(2)?,
                    timestamp: row.get(3)?,
                    order_key: row.get(4)?,
                })
            },
        )
        .optional()?)
}

fn deliver(conn: &Connection, row: &Receipted) -> Result<bool> {
    let order_key = if row.order_key.starts_with(message_order::pending_prefix()) {
        message_order::local(row.timestamp, &row.id)
    } else {
        row.order_key.clone()
    };
    Ok(conn.execute(
        "UPDATE messages SET delivery_status = ?2, order_key = ?3
         WHERE id = ?1 AND (delivery_status != ?2 OR order_key != ?3)",
        params![row.id, delivery::DELIVERED, order_key],
    )? > 0)
}

/// Apply the receipts that came before `m`, just inserted, and forget them.
pub(super) fn apply_early_receipts(conn: &Connection, m: &Message) -> rusqlite::Result<()> {
    let from = {
        let mut stmt = conn
            .prepare_cached("DELETE FROM early_receipts WHERE message_id = ?1 RETURNING peer_id")?;
        stmt.query_map([m.id.to_ascii_lowercase()], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    let named = Named {
        sent_by_me: m.is_sent_by_me,
        to: &m.to_user_id,
    };
    if from.iter().any(|peer| {
        delivery_receipt::read(peer, &m.id, Some(named)) == delivery_receipt::Step::Deliver
    }) {
        conn.execute(
            "UPDATE messages SET delivery_status = ?2 WHERE id = ?1",
            params![m.id, delivery::DELIVERED],
        )?;
    }
    Ok(())
}

/// The parts held of one message, `key` being its sender and id, without their bytes.
fn held_parts(conn: &Connection, key: [&str; 2]) -> Result<Vec<Part>> {
    let mut stmt = conn.prepare(
        "SELECT chunk_index, total_chunks, plaintext_length, content_type FROM pending_chunks
         WHERE sender_id = ?1 AND message_id = ?2",
    )?;
    let held = stmt
        .query_map(key, |row| {
            Ok(Part {
                index: row.get(0)?,
                of: Whole {
                    total: row.get(1)?,
                    length: row.get(2)?,
                    content_type: row.get(3)?,
                },
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(held)
}

/// The held parts in order, cut to the length they declare; `None` when they fall short of it. A
/// part kept by a build before 0.26 may end in padding, or be shorter than the core allows now.
fn joined(conn: &Connection, key: [&str; 2], of: Whole) -> Result<Option<Vec<u8>>> {
    let mut stmt = conn.prepare(
        "SELECT payload FROM pending_chunks
         WHERE sender_id = ?1 AND message_id = ?2 AND chunk_index < ?3 ORDER BY chunk_index",
    )?;
    let mut rows = stmt.query(params![key[0], key[1], of.total])?;
    let mut body = Vec::new();
    while let Some(row) = rows.next()? {
        body.append(&mut row.get(0)?);
    }
    let Ok(length) = usize::try_from(of.length) else {
        return Ok(None);
    };
    if body.len() < length {
        return Ok(None);
    }
    body.truncate(length);
    Ok(Some(body))
}

fn delete_parts(conn: &Connection, key: [&str; 2]) -> Result<()> {
    conn.execute(
        "DELETE FROM pending_chunks WHERE sender_id = ?1 AND message_id = ?2",
        key,
    )?;
    Ok(())
}
