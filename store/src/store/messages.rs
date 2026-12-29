//! Message rows, delivery state, and full-text search.

use rusqlite::{Connection, OptionalExtension, Row, ToSql, params};

use crate::error::Result;
use crate::model::{DeliveryStatus, Message, SearchHit, delivery};
use crate::observer::Table;

use super::delivery::apply_early_receipts;
use super::reactions::delete_reactions_on;
use super::sql::phrase;
use super::{Insert, Store};

/// The search index holds trigrams, so it answers nothing shorter.
const INDEXED_CHARS: usize = 3;

impl Store {
    /// Add a message unless one with its id is there. `search_text` — what the message says, as
    /// the client extracted it from the body — goes into the full-text index; `None` for bodies
    /// with nothing to find (media, control). One whose receipt came first goes in delivered
    /// (`record_delivery_receipt`).
    pub fn insert_message(&self, m: &Message, search_text: Option<&str>) -> Result<Insert> {
        let inserted = {
            let mut conn = self.lock();
            let tx = conn.transaction()?;
            let added = insert_message_in(&tx, m, search_text)?;
            tx.commit()?;
            added
        };
        if inserted {
            self.notify(Table::Messages, vec![m.id.clone()]);
            Ok(Insert::Inserted)
        } else {
            Ok(Insert::AlreadyPresent)
        }
    }

    /// `insert_message` for each, in one transaction: a history import lands thousands at once,
    /// and one commit each is one sync each. Returns the ids added, in order; a message already
    /// held is kept. One failure writes none of them.
    pub fn insert_messages(&self, messages: &[(Message, Option<String>)]) -> Result<Vec<String>> {
        let added = {
            let mut conn = self.lock();
            let tx = conn.transaction()?;
            let mut added = Vec::new();
            for (m, search_text) in messages {
                if insert_message_in(&tx, m, search_text.as_deref())? {
                    added.push(m.id.clone());
                }
            }
            tx.commit()?;
            added
        };
        if !added.is_empty() {
            self.notify(Table::Messages, added.clone());
        }
        Ok(added)
    }

    /// An edit: the body and its search text replaced, the message marked edited.
    pub fn edit_message(
        &self,
        id: &str,
        body: &[u8],
        search_text: Option<&str>,
        edited_at: i64,
    ) -> Result<bool> {
        self.replace_body(id, body, search_text, Some(edited_at))
    }

    /// The body and its search text replaced, the message **not** marked edited: what it said all
    /// along, read late — a message stored undecryptable whose sender sent it again under the same
    /// id. False when there is no such message.
    pub fn set_message_body(
        &self,
        id: &str,
        body: &[u8],
        search_text: Option<&str>,
    ) -> Result<bool> {
        self.replace_body(id, body, search_text, None)
    }

    /// One path for both: the body and the full-text row in one transaction, `edited_at` marking
    /// an edit when given.
    fn replace_body(
        &self,
        id: &str,
        body: &[u8],
        search_text: Option<&str>,
        edited_at: Option<i64>,
    ) -> Result<bool> {
        let changed = {
            let mut conn = self.lock();
            let tx = conn.transaction()?;
            let changed = match edited_at {
                Some(at) => tx.execute(
                    "UPDATE messages SET body = ?2, is_edited = 1, edited_at = ?3 WHERE id = ?1",
                    params![id, body, at],
                )?,
                None => tx.execute(
                    "UPDATE messages SET body = ?2 WHERE id = ?1",
                    params![id, body],
                )?,
            };
            if changed > 0 {
                tx.execute(
                    "DELETE FROM message_search WHERE rowid = (SELECT rowid FROM messages WHERE id = ?1)",
                    [id],
                )?;
                if let Some(text) = search_text.filter(|t| !t.is_empty()) {
                    tx.execute(
                        "INSERT INTO message_search (rowid, text)
                         SELECT rowid, ?2 FROM messages WHERE id = ?1",
                        params![id, text],
                    )?;
                }
            }
            tx.commit()?;
            changed > 0
        };
        if changed {
            self.notify(Table::Messages, vec![id.to_string()]);
        }
        Ok(changed)
    }

    /// Write `status` unless the stored one is stronger evidence (`delivery::evidence_rank`): a
    /// slower writer arriving with a weaker fact is refused, and that is the normal outcome, not
    /// an error. False also when nothing changed or there is no such message. Until 0.37.0 this
    /// wrote any status; the rule was the iOS app's.
    pub fn set_delivery_status(&self, id: &str, status: DeliveryStatus) -> Result<bool> {
        self.update_message(
            id,
            "delivery_status = ?1",
            &format!(
                "AND delivery_status != ?1 AND {} <= ?2",
                RANK_OF_STORED_STATUS
            ),
            &[&status, &delivery::evidence_rank(status)],
        )
    }

    /// The session an outgoing message was encrypted under was archived: keep it (the peer
    /// confirmed), queue it again, or give up when `max_retries` is spent. This is the one write
    /// that may lower the evidence — `SENT` stops meaning anything once the peer can no longer
    /// decrypt — and `Keep` is the branch that protects `DELIVERED`. One written to an account the
    /// chat was with before has no attempts left. `None` when there is no such message.
    pub fn apply_session_archive(
        &self,
        id: &str,
        max_retries: i16,
    ) -> Result<Option<delivery::ArchiveOutcome>> {
        let (outcome, changed) = {
            let mut conn = self.lock();
            let tx = conn.transaction()?;
            let Some((status, retry_count, past)) = tx
                .query_row(
                    "SELECT delivery_status, retry_count, past_account IS NOT NULL
                     FROM messages WHERE id = ?1",
                    [id],
                    |row| {
                        Ok((
                            row.get::<_, DeliveryStatus>(0)?,
                            row.get::<_, i16>(1)?,
                            row.get::<_, bool>(2)?,
                        ))
                    },
                )
                .optional()?
            else {
                return Ok(None);
            };
            let max_retries = if past { 0 } else { max_retries };
            let outcome = delivery::after_session_archive(status, retry_count, max_retries);
            let target = match outcome {
                delivery::ArchiveOutcome::Keep => None,
                delivery::ArchiveOutcome::Resend => Some(delivery::QUEUED),
                delivery::ArchiveOutcome::GiveUp => Some(delivery::FAILED),
            };
            let changed = match target {
                Some(t) if t != status => {
                    tx.execute(
                        "UPDATE messages SET delivery_status = ?2 WHERE id = ?1",
                        params![id, t],
                    )? > 0
                }
                _ => false,
            };
            tx.commit()?;
            (outcome, changed)
        };
        if changed {
            self.notify(Table::Messages, vec![id.to_string()]);
        }
        Ok(Some(outcome))
    }

    /// Each write below changes its named fields of one message in one statement, is announced
    /// after it commits, and reports false when there is no such message or nothing changed.
    pub fn set_retry_count(&self, id: &str, count: i16) -> Result<bool> {
        self.update_message(id, "retry_count = ?1", "AND retry_count != ?1", &[&count])
    }

    /// One more attempt, counted in the store rather than read, changed and written back — two
    /// retries at once would otherwise count as one. The new count, or `None` for no message.
    pub fn increment_retry_count(&self, id: &str) -> Result<Option<i16>> {
        let count = self
            .lock()
            .query_row(
                "UPDATE messages SET retry_count = retry_count + 1 WHERE id = ?1
                 RETURNING retry_count",
                [id],
                |row| row.get::<_, i16>(0),
            )
            .optional()?;
        if count.is_some() {
            self.notify(Table::Messages, vec![id.to_string()]);
        }
        Ok(count)
    }

    /// The server's order for a message we placed optimistically.
    pub fn set_order_key(&self, id: &str, order_key: &str) -> Result<bool> {
        self.update_message(id, "order_key = ?1", "AND order_key != ?1", &[&order_key])
    }

    /// A voice or video note's transcript; all `None` clears it.
    pub fn set_transcript(
        &self,
        id: &str,
        text: Option<&str>,
        language: Option<&str>,
        generated_at: Option<i64>,
    ) -> Result<bool> {
        self.update_message(
            id,
            "transcript_text = ?1, transcript_language = ?2, transcript_generated_at = ?3",
            "AND (transcript_text IS NOT ?1 OR transcript_language IS NOT ?2
                  OR transcript_generated_at IS NOT ?3)",
            &[&text, &language, &generated_at],
        )
    }

    pub fn message(&self, id: &str) -> Result<Option<Message>> {
        Ok(self
            .lock()
            .query_row(
                &format!("SELECT {MESSAGE_COLUMNS} FROM messages WHERE id = ?1"),
                [id],
                message_row,
            )
            .optional()?)
    }

    /// Up to `limit` messages of a chat just before `before` — `(order_key, id)` of the oldest
    /// message the client holds, `None` for the newest page — oldest first.
    pub fn messages_before(
        &self,
        chat_id: &str,
        before: Option<(&str, &str)>,
        limit: u32,
    ) -> Result<Vec<Message>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT {MESSAGE_COLUMNS} FROM messages
             WHERE chat_id = ?1 AND (?2 IS NULL OR (order_key, id) < (?2, ?3))
             ORDER BY order_key DESC, id DESC LIMIT ?4"
        ))?;
        let (key, id) = before.unzip();
        let mut rows = stmt
            .query_map(params![chat_id, key, id, limit], message_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.reverse();
        Ok(rows)
    }

    /// Up to `limit` messages of a chat from `from` — `(order_key, id)`, included — onwards,
    /// oldest first: the window a transcript already holds, read again forwards.
    pub fn messages_from(
        &self,
        chat_id: &str,
        from: (&str, &str),
        limit: u32,
    ) -> Result<Vec<Message>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT {MESSAGE_COLUMNS} FROM messages
             WHERE chat_id = ?1 AND (order_key, id) >= (?2, ?3)
             ORDER BY order_key, id LIMIT ?4"
        ))?;
        let rows = stmt
            .query_map(params![chat_id, from.0, from.1, limit], message_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Our messages waiting to be sent: queued, or failed with attempts left under
    /// `retry_ceiling`; in one chat, or in every chat for `None`. Transcript order. None written
    /// to an account the chat was with before: a chat's messages go to its peer.
    pub fn pending_sends(
        &self,
        chat_id: Option<&str>,
        retry_ceiling: i16,
        limit: u32,
    ) -> Result<Vec<Message>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT {MESSAGE_COLUMNS} FROM messages
             WHERE is_sent_by_me = 1 AND (?1 IS NULL OR chat_id = ?1)
               AND (delivery_status = ?2 OR (delivery_status = ?3 AND retry_count < ?4))
               AND past_account IS NULL AND {NOT_WAITING_FOR_PHOTO_UPLOAD}
             ORDER BY order_key, id LIMIT ?5"
        ))?;
        let rows = stmt
            .query_map(
                params![
                    chat_id,
                    delivery::QUEUED,
                    delivery::FAILED,
                    retry_ceiling,
                    limit
                ],
                message_row,
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Our messages in `status`, every chat, transcript order. Photo jobs before upload ACK
    /// belong to their own worker, not to the normal message restart or retry pass; what was
    /// written to a chat's past account belongs to neither.
    pub fn own_messages_in_status(
        &self,
        status: DeliveryStatus,
        limit: u32,
    ) -> Result<Vec<Message>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT {MESSAGE_COLUMNS} FROM messages
             WHERE is_sent_by_me = 1 AND delivery_status = ?1 AND past_account IS NULL
               AND {NOT_WAITING_FOR_PHOTO_UPLOAD}
             ORDER BY order_key, id LIMIT ?2"
        ))?;
        let rows = stmt
            .query_map(params![status, limit], message_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// How many messages a chat holds — the activity a contact is ranked by.
    pub fn chat_message_count(&self, chat_id: &str) -> Result<u64> {
        let count: i64 = self.lock().query_row(
            "SELECT COUNT(*) FROM messages WHERE chat_id = ?1",
            [chat_id],
            |row| row.get(0),
        )?;
        Ok(count.unsigned_abs())
    }

    pub fn message_count(&self) -> Result<u64> {
        let count: i64 = self
            .lock()
            .query_row("SELECT COUNT(*) FROM messages", [], |row| row.get(0))?;
        Ok(count.unsigned_abs())
    }

    /// Every message of every chat after `after` — `(order_key, id)`, `None` for the start — in
    /// `(order_key, id)` order, a page at a time: what a history snapshot reads.
    pub fn all_messages_after(
        &self,
        after: Option<(&str, &str)>,
        limit: u32,
    ) -> Result<Vec<Message>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT {MESSAGE_COLUMNS} FROM messages
             WHERE ?1 IS NULL OR (order_key, id) > (?1, ?2)
             ORDER BY order_key, id LIMIT ?3"
        ))?;
        let (key, id) = after.unzip();
        let rows = stmt
            .query_map(params![key, id, limit], message_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn delete_message(&self, id: &str) -> Result<()> {
        let removed = {
            let mut conn = self.lock();
            let tx = conn.transaction()?;
            let removed = tx.execute("DELETE FROM messages WHERE id = ?1", [id])?;
            delete_reactions_on(&tx, std::slice::from_ref(&id.to_string()))?;
            tx.commit()?;
            removed
        };
        if removed > 0 {
            self.notify(Table::Messages, vec![id.to_string()]);
        }
        Ok(())
    }

    /// Messages of every chat whose text contains `query`, newest first by their own time. The
    /// query is text, never FTS syntax: a user's quote or `OR` is not an operator.
    pub fn search(&self, query: &str, limit: u32) -> Result<Vec<SearchHit>> {
        find(
            &self.lock(),
            query,
            None,
            "m.timestamp DESC, m.id DESC",
            limit,
        )
    }

    /// The same in one chat, newest first in the transcript's order: stepping through the matches
    /// goes up the screen.
    pub fn search_chat(&self, chat_id: &str, query: &str, limit: u32) -> Result<Vec<SearchHit>> {
        find(
            &self.lock(),
            query,
            Some(chat_id),
            "m.order_key DESC, m.id DESC",
            limit,
        )
    }

    fn update_message(
        &self,
        id: &str,
        set: &str,
        and: &str,
        values: &[&dyn ToSql],
    ) -> Result<bool> {
        let mut args = values.to_vec();
        args.push(&id);
        let sql = format!("UPDATE messages SET {set} WHERE id = ?{} {and}", args.len());
        let changed = self.lock().execute(&sql, args.as_slice())? > 0;
        if changed {
            self.notify(Table::Messages, vec![id.to_string()]);
        }
        Ok(changed)
    }
}

/// A query too short for the index is looked for in every text: two characters are a whole word in
/// Japanese, and one is.
fn find(
    conn: &Connection,
    query: &str,
    chat_id: Option<&str>,
    order: &str,
    limit: u32,
) -> Result<Vec<SearchHit>> {
    if query.is_empty() {
        return Ok(Vec::new());
    }
    if query.chars().count() >= INDEXED_CHARS {
        let mut stmt = conn.prepare(&format!(
            "SELECT m.id, m.chat_id, m.timestamp FROM message_search s
             JOIN messages m ON m.rowid = s.rowid
             WHERE message_search MATCH ?1 AND (?2 IS NULL OR m.chat_id = ?2)
             ORDER BY {order} LIMIT ?3"
        ))?;
        let hits = stmt
            .query_map(params![phrase(query), chat_id, limit], hit)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        return Ok(hits);
    }
    let query = query.to_lowercase();
    let mut stmt = conn.prepare(&format!(
        "SELECT m.id, m.chat_id, m.timestamp, s.text FROM messages m
         JOIN message_search s ON s.rowid = m.rowid
         WHERE ?1 IS NULL OR m.chat_id = ?1
         ORDER BY {order}"
    ))?;
    let mut rows = stmt.query([chat_id])?;
    let mut hits = Vec::new();
    while hits.len() < limit as usize
        && let Some(row) = rows.next()?
    {
        let text: String = row.get(3)?;
        if text.to_lowercase().contains(&query) {
            hits.push(hit(row)?);
        }
    }
    Ok(hits)
}

fn hit(row: &Row<'_>) -> rusqlite::Result<SearchHit> {
    Ok(SearchHit {
        message_id: row.get(0)?,
        chat_id: row.get(1)?,
        timestamp: row.get(2)?,
    })
}

/// One message and its search text, unless a message with its id is held; whether it was added.
pub(super) fn insert_message_in(
    tx: &rusqlite::Transaction<'_>,
    m: &Message,
    search_text: Option<&str>,
) -> rusqlite::Result<bool> {
    let added = tx.execute(
        &format!(
            "INSERT OR IGNORE INTO messages ({MESSAGE_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)"
        ),
        params![
            m.id, m.chat_id, m.from_user_id, m.to_user_id, m.is_sent_by_me, m.timestamp,
            m.order_key, m.body, m.content_type, m.delivery_status, m.retry_count,
            m.suite_id, m.is_edited, m.edited_at, m.reply_to_message_id,
            m.reply_to_content, m.transcript_text, m.transcript_language,
            m.transcript_generated_at, m.past_account, m.copied_from
        ],
    )? > 0;
    if added && let Some(text) = search_text.filter(|t| !t.is_empty()) {
        tx.execute(
            "INSERT INTO message_search (rowid, text)
             SELECT rowid, ?2 FROM messages WHERE id = ?1",
            params![m.id, text],
        )?;
    }
    if added {
        apply_early_receipts(tx, m)?;
    }
    Ok(added)
}

/// `delivery::evidence_rank` of the stored status, in SQL — kept beside the Rust one and checked
/// against it by `the_status_rule_is_one_rule`.
const RANK_OF_STORED_STATUS: &str = "(CASE delivery_status WHEN 2 THEN 2 WHEN 1 THEN 1 ELSE 0 END)";

const NOT_WAITING_FOR_PHOTO_UPLOAD: &str = "NOT EXISTS (SELECT 1 FROM photo_outbox p
    WHERE p.message_id = messages.id AND p.checkpoint IS NOT NULL)";

pub(super) const MESSAGE_COLUMNS: &str =
    "id, chat_id, from_user_id, to_user_id, is_sent_by_me, timestamp,
    order_key, body, content_type, delivery_status, retry_count, suite_id, is_edited, edited_at,
    reply_to_message_id, reply_to_content, transcript_text, transcript_language,
    transcript_generated_at, past_account, copied_from";

pub(super) fn message_row(row: &Row<'_>) -> rusqlite::Result<Message> {
    Ok(Message {
        id: row.get(0)?,
        chat_id: row.get(1)?,
        from_user_id: row.get(2)?,
        to_user_id: row.get(3)?,
        is_sent_by_me: row.get(4)?,
        timestamp: row.get(5)?,
        order_key: row.get(6)?,
        body: row.get(7)?,
        content_type: row.get(8)?,
        delivery_status: row.get(9)?,
        retry_count: row.get(10)?,
        suite_id: row.get(11)?,
        is_edited: row.get(12)?,
        edited_at: row.get(13)?,
        reply_to_message_id: row.get(14)?,
        reply_to_content: row.get(15)?,
        transcript_text: row.get(16)?,
        transcript_language: row.get(17)?,
        transcript_generated_at: row.get(18)?,
        past_account: row.get(19)?,
        copied_from: row.get(20)?,
    })
}
