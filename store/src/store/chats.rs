//! Chat rows and per-chat state, including previews and unread counts.

use rusqlite::{Connection, OptionalExtension, Row, ToSql, params};

use crate::error::Result;
use crate::model::{Chat, Contact, MessagePlace};
use crate::observer::Table;

use super::contacts::{CONTACT_INSERT, contact_params};
use super::reactions::delete_reactions_on;
use super::sql::ids_where;
use super::{Insert, Store};

impl Store {
    /// The whole row, replacing one with the same id. A second chat for a peer that has one is
    /// refused (`Sqlite` constraint error): one chat per peer.
    pub fn upsert_chat(&self, c: &Chat) -> Result<()> {
        self.lock().execute(
            "INSERT INTO chats (id, peer_id, last_message_text, last_message_time, is_pinned,
                 unread_count)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
                 peer_id = excluded.peer_id, last_message_text = excluded.last_message_text,
                 last_message_time = excluded.last_message_time, is_pinned = excluded.is_pinned,
                 unread_count = excluded.unread_count",
            params![
                c.id,
                c.peer_id,
                c.last_message_text,
                c.last_message_time,
                c.is_pinned,
                c.unread_count
            ],
        )?;
        self.notify(Table::Chats, vec![c.id.clone()]);
        Ok(())
    }

    /// Adds the chat unless its id or its peer already has one; the chat to use then is
    /// `chat_for_peer`. Two writers opening a chat with the same person at once get one chat.
    pub fn insert_chat(&self, c: &Chat) -> Result<Insert> {
        let added = self.lock().execute(
            "INSERT INTO chats (id, peer_id, last_message_text, last_message_time, is_pinned,
                 unread_count)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT DO NOTHING",
            params![
                c.id,
                c.peer_id,
                c.last_message_text,
                c.last_message_time,
                c.is_pinned,
                c.unread_count
            ],
        )?;
        if added > 0 {
            self.notify(Table::Chats, vec![c.id.clone()]);
            Ok(Insert::Inserted)
        } else {
            Ok(Insert::AlreadyPresent)
        }
    }

    pub fn chat_for_peer(&self, peer_id: &str) -> Result<Option<Chat>> {
        Ok(self
            .lock()
            .query_row(
                &format!("SELECT {CHAT_COLUMNS} FROM chats WHERE peer_id = ?1"),
                [peer_id],
                chat_row,
            )
            .optional()?)
    }

    pub fn chat(&self, id: &str) -> Result<Option<Chat>> {
        Ok(self
            .lock()
            .query_row(
                &format!("SELECT {CHAT_COLUMNS} FROM chats WHERE id = ?1"),
                [id],
                chat_row,
            )
            .optional()?)
    }

    /// The chat list: pinned first, then the most recent; a chat with no message last.
    pub fn chats(&self) -> Result<Vec<Chat>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT {CHAT_COLUMNS} FROM chats
             ORDER BY is_pinned DESC, last_message_time IS NULL, last_message_time DESC, id"
        ))?;
        let rows = stmt
            .query_map([], chat_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Removes the chat and its messages; their search entries go with them (trigger).
    pub fn delete_chat(&self, id: &str) -> Result<()> {
        let (removed, messages) = {
            let mut conn = self.lock();
            let tx = conn.transaction()?;
            let messages = ids_where(&tx, "SELECT id FROM messages WHERE chat_id = ?1", [id])?;
            let removed = tx.execute("DELETE FROM chats WHERE id = ?1", [id])?;
            delete_reactions_on(&tx, &messages)?;
            tx.commit()?;
            (removed, messages)
        };
        if removed > 0 {
            self.notify(Table::Chats, vec![id.to_string()]);
            self.notify(Table::Messages, messages);
        }
        Ok(())
    }

    // Each write below changes the named fields of one existing chat in one statement, like the
    // contact writes. The preview and the unread count are written by every arriving message, from
    // whichever thread received it: a read, a change and a write back would lose one of two.

    /// Sets the preview whatever it was; both `None` when no message is left. Which message it
    /// shows is the client's to say: the transcript's last, in the server's order. Until
    /// 2026-10-20 there was also `advance_chat_preview`, which moved it only when a message's own
    /// time was not older — the sender's clock — and so kept a message the server placed later
    /// out of the list. No client called it any more.
    pub fn set_chat_preview(
        &self,
        id: &str,
        text: Option<&str>,
        time: Option<i64>,
    ) -> Result<bool> {
        self.update_chat(
            id,
            "last_message_text = ?1, last_message_time = ?2",
            "",
            &[&text, &time],
        )
    }

    /// One more unread message.
    pub fn increment_unread(&self, id: &str) -> Result<bool> {
        self.update_chat(id, "unread_count = unread_count + 1", "", &[])
    }

    /// Zero when the chat is read.
    pub fn set_unread(&self, id: &str, count: i32) -> Result<bool> {
        self.update_chat(id, "unread_count = ?1", "", &[&count])
    }

    /// The oldest message the chat's unread count covers, `None` when nothing is unread: where the
    /// "new messages" line stands (construct-docs todo 454). No message is marked read here, so it
    /// is found by the count, among what raises it: what came in and is shown, and of the calls
    /// only the missed — an answered one between them is not one of the unread.
    ///
    /// Asked before the count is set to zero.
    pub fn first_unread(&self, id: &str) -> Result<Option<MessagePlace>> {
        Ok(self
            .lock()
            .query_row(
                &format!(
                    "SELECT id, order_key FROM (
                         SELECT m.id, m.order_key FROM messages m
                         WHERE m.chat_id = ?1 AND {RAISES_UNREAD}
                         ORDER BY m.order_key DESC, m.id DESC
                         LIMIT ifnull((SELECT max(0, unread_count) FROM chats WHERE id = ?1), 0)
                     ) ORDER BY order_key, id LIMIT 1"
                ),
                [id],
                |row| {
                    Ok(MessagePlace {
                        message_id: row.get(0)?,
                        order_key: row.get(1)?,
                    })
                },
            )
            .optional()?)
    }

    /// How many messages of the chat that raise its unread count stand after `after`, all of them
    /// for `None`: the number on an open chat's "down" button, where `after` is the last one the
    /// reader has had on screen. The chat's own count is zero by then.
    pub fn incoming_after(&self, chat_id: &str, after: Option<&MessagePlace>) -> Result<u32> {
        let after = after.map_or(("", ""), |p| (&p.order_key, &p.message_id));
        Ok(self.lock().query_row(
            &format!(
                "SELECT count(*) FROM messages m
                 WHERE m.chat_id = ?1 AND (m.order_key, m.id) > (?2, ?3) AND {RAISES_UNREAD}"
            ),
            params![chat_id, after.0, after.1],
            |row| row.get(0),
        )?)
    }

    pub fn set_chat_pinned(&self, id: &str, pinned: bool) -> Result<bool> {
        self.update_chat(id, "is_pinned = ?1", "", &[&pinned])
    }

    fn update_chat(&self, id: &str, set: &str, and: &str, values: &[&dyn ToSql]) -> Result<bool> {
        let mut args = values.to_vec();
        args.push(&id);
        let sql = format!("UPDATE chats SET {set} WHERE id = ?{} {and}", args.len());
        let changed = self.lock().execute(&sql, args.as_slice())? > 0;
        if changed {
            self.notify(Table::Chats, vec![id.to_string()]);
        }
        Ok(changed)
    }

    /// The chat's "save received media to Photos". False when there is no such chat.
    pub fn set_chat_auto_save_media(&self, id: &str, on: bool) -> Result<bool> {
        self.update_chat(id, "auto_save_media = ?1", "", &[&on])
    }

    /// Off for a chat that is not there.
    pub fn chat_auto_save_media(&self, id: &str) -> Result<bool> {
        Ok(self
            .lock()
            .query_row(
                "SELECT auto_save_media FROM chats WHERE id = ?1",
                [id],
                |row| row.get::<_, bool>(0),
            )
            .optional()?
            .unwrap_or(false))
    }
}

/// A message `m` that counted as unread when it came: it came in and is shown, and of the calls
/// only a missed one (`status` 1).
const RAISES_UNREAD: &str = "m.is_sent_by_me = 0 AND m.content_type IN (0, 3, 4)
    AND NOT EXISTS (SELECT 1 FROM calls c
        WHERE m.content_type = 3 AND c.status <> 1 AND m.id = 'call-' || lower(c.id))";

pub(super) const CHAT_COLUMNS: &str =
    "id, peer_id, last_message_text, last_message_time, is_pinned, unread_count";

pub(super) fn chat_row(row: &Row<'_>) -> rusqlite::Result<Chat> {
    Ok(Chat {
        id: row.get(0)?,
        peer_id: row.get(1)?,
        last_message_text: row.get(2)?,
        last_message_time: row.get(3)?,
        is_pinned: row.get(4)?,
        unread_count: row.get(5)?,
    })
}

/// A placeholder contact for an account there is no row for. Whether it was added.
pub(super) fn ensure_contact_in(conn: &Connection, id: &str) -> rusqlite::Result<bool> {
    let contact = Contact {
        id: id.to_owned(),
        ..Default::default()
    };
    Ok(conn.execute(
        &format!("{CONTACT_INSERT} ON CONFLICT(id) DO NOTHING"),
        contact_params(&contact).as_slice(),
    )? > 0)
}

/// A new chat with `peer_id`, who has none, and a placeholder contact if there is no row for them.
/// The chat's id, and whether the contact was added.
pub(super) fn open_chat_in(
    conn: &Connection,
    peer_id: &str,
    pin: bool,
) -> rusqlite::Result<(String, bool)> {
    let added = ensure_contact_in(conn, peer_id)?;
    let chat_id = uuid::Uuid::new_v4().to_string();
    conn.execute(
        "INSERT INTO chats (id, peer_id, is_pinned) VALUES (?1, ?2, ?3)",
        params![chat_id, peer_id, pin],
    )?;
    Ok((chat_id, added))
}
