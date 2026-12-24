//! A chat that goes on with another account of the same person: they lost the phone and the
//! recovery phrase and made a new account. Only the person whose store this is can say so; the
//! store never concludes it (construct-docs `decisions/a-chat-continues-with-a-new-account.md`).

use rusqlite::{Connection, OptionalExtension, params};

use crate::error::Result;
use crate::model::{Chat, ChatContinuation, ChatContinued, MessagePlace, SeparatedChats, delivery};
use crate::observer::Table;

use super::Store;
use super::chats::{CHAT_COLUMNS, chat_row, open_chat_in};
use super::sql::ids_where;

impl Store {
    /// From now on the chat is with `account_id`. It keeps its id, its messages and its settings;
    /// a chat that account already had is merged into it, in transcript order. Each message keeps
    /// the account it was exchanged with, and what was not sent to the past one yet is failed, not
    /// sent to the next. A later message from the past account opens a chat of its own.
    pub fn continue_chat(
        &self,
        chat_id: &str,
        account_id: &str,
        at_ms: i64,
    ) -> Result<ChatContinued> {
        let (chats, messages) = {
            let mut conn = self.lock();
            let tx = conn.transaction()?;
            let Some(past) = peer_of(&tx, chat_id)? else {
                return Ok(ChatContinued::Missing);
            };
            if past == account_id {
                return Ok(ChatContinued::SameAccount);
            }
            let known: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM contacts WHERE id = ?1)",
                [account_id],
                |row| row.get(0),
            )?;
            if !known {
                return Ok(ChatContinued::Missing);
            }

            tx.execute(
                "UPDATE messages SET delivery_status = ?2
                 WHERE chat_id = ?1 AND past_account IS NULL AND is_sent_by_me = 1
                   AND delivery_status IN (?3, ?4)",
                params![
                    chat_id,
                    delivery::FAILED,
                    delivery::SENDING,
                    delivery::QUEUED
                ],
            )?;
            // The chat may be coming back to an account it was with: those messages are the
            // peer's again. One statement, so neither half sees the other's result.
            let mut messages = ids_where(
                &tx,
                "UPDATE messages SET past_account = CASE WHEN past_account IS NULL THEN ?2 END
                 WHERE chat_id = ?1 AND (past_account IS NULL OR past_account = ?3)
                 RETURNING id",
                [chat_id, &past, account_id],
            )?;

            let mut chats = vec![chat_id.to_string()];
            let other: Option<String> = tx
                .query_row(
                    "SELECT id FROM chats WHERE peer_id = ?1",
                    [account_id],
                    |row| row.get(0),
                )
                .optional()?;
            if let Some(other) = other {
                messages.extend(merge_in(&tx, chat_id, &other)?);
                chats.push(other);
            }
            tx.execute(
                "UPDATE chats SET peer_id = ?2 WHERE id = ?1",
                [chat_id, account_id],
            )?;
            tx.execute(
                "DELETE FROM chat_continuations WHERE chat_id = ?1 AND account_id = ?2",
                [chat_id, account_id],
            )?;
            tx.execute(
                "INSERT OR REPLACE INTO chat_continuations
                     (chat_id, account_id, next_account_id, continued_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![chat_id, past, account_id, at_ms],
            )?;
            tx.commit()?;
            (chats, messages)
        };
        self.notify(Table::Chats, chats);
        self.notify(Table::Messages, messages);
        Ok(ChatContinued::Continued)
    }

    /// Takes `past_account` out of the chat again, with the accounts that had led to it: their
    /// messages go to the chat with it, a new one unless it has opened its own since. `None` when
    /// the chat was never with that account.
    ///
    /// Both previews are left without a text: which message one shows is the client's to say
    /// (`set_chat_preview`).
    pub fn undo_chat_continuation(
        &self,
        chat_id: &str,
        past_account: &str,
    ) -> Result<Option<SeparatedChats>> {
        let (separated, contact_added, messages) = {
            let mut conn = self.lock();
            let tx = conn.transaction()?;
            let leaving = ids_where(
                &tx,
                "WITH RECURSIVE leaving(id) AS (
                     SELECT account_id FROM chat_continuations
                     WHERE chat_id = ?1 AND account_id = ?2
                     UNION
                     SELECT c.account_id FROM chat_continuations c
                     JOIN leaving l ON c.next_account_id = l.id
                     WHERE c.chat_id = ?1
                 ) SELECT id FROM leaving",
                [chat_id, past_account],
            )?;
            if leaving.is_empty() {
                return Ok(None);
            }
            let own: Option<String> = tx
                .query_row(
                    "SELECT id FROM chats WHERE peer_id = ?1",
                    [past_account],
                    |row| row.get(0),
                )
                .optional()?;
            let (past_chat_id, contact_added) = match own {
                Some(id) => (id, false),
                None => open_chat_in(&tx, past_account, false)?,
            };
            let mut messages = Vec::new();
            for account in &leaving {
                messages.extend(ids_where(
                    &tx,
                    "UPDATE messages SET chat_id = ?2, past_account = nullif(past_account, ?4)
                     WHERE chat_id = ?1 AND past_account = ?3 RETURNING id",
                    [chat_id, &past_chat_id, account, past_account],
                )?);
                if account != past_account {
                    tx.execute(
                        "INSERT OR IGNORE INTO chat_continuations
                             (chat_id, account_id, next_account_id, continued_at)
                         SELECT ?2, account_id, next_account_id, continued_at
                         FROM chat_continuations WHERE chat_id = ?1 AND account_id = ?3",
                        [chat_id, &past_chat_id, account],
                    )?;
                }
                tx.execute(
                    "DELETE FROM chat_continuations WHERE chat_id = ?1 AND account_id = ?2",
                    [chat_id, account],
                )?;
            }
            for chat in [chat_id, &past_chat_id] {
                tx.execute(
                    "UPDATE chats SET last_message_text = NULL, last_message_time = (
                         SELECT timestamp FROM messages WHERE chat_id = ?1
                         ORDER BY order_key DESC, id DESC LIMIT 1)
                     WHERE id = ?1",
                    [chat],
                )?;
            }
            tx.commit()?;
            let separated = SeparatedChats {
                past_chat_id,
                chat_id: chat_id.to_string(),
            };
            (separated, contact_added, messages)
        };
        if contact_added {
            self.notify(Table::Contacts, vec![past_account.to_string()]);
        }
        self.notify(
            Table::Chats,
            vec![separated.chat_id.clone(), separated.past_chat_id.clone()],
        );
        self.notify(Table::Messages, messages);
        Ok(Some(separated))
    }

    /// The accounts the chat was with before, the earliest continuation first.
    pub fn chat_continuations(&self, chat_id: &str) -> Result<Vec<ChatContinuation>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT c.account_id, c.next_account_id, c.continued_at, m.id, m.order_key
             FROM chat_continuations c
             JOIN chats h ON h.id = c.chat_id
             LEFT JOIN messages m ON m.id = (
                 SELECT f.id FROM messages f
                 WHERE f.chat_id = c.chat_id
                   AND ifnull(f.past_account, h.peer_id) = c.next_account_id
                 ORDER BY f.order_key, f.id LIMIT 1)
             WHERE c.chat_id = ?1
             ORDER BY c.continued_at, c.account_id",
        )?;
        let rows = stmt
            .query_map([chat_id], |row| {
                let message_id: Option<String> = row.get(3)?;
                let order_key: Option<String> = row.get(4)?;
                Ok(ChatContinuation {
                    account_id: row.get(0)?,
                    next_account_id: row.get(1)?,
                    continued_at: row.get(2)?,
                    starts: message_id
                        .zip(order_key)
                        .map(|(message_id, order_key)| MessagePlace {
                            message_id,
                            order_key,
                        }),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// The chat to show for an account: its own, or the one that went on from it with another
    /// account — then `peer_id` is not `account_id`, and nothing may be sent there for it.
    pub fn chat_of_account(&self, account_id: &str) -> Result<Option<Chat>> {
        Ok(chat_of_account_in(&self.lock(), account_id)?)
    }
}

pub(super) fn chat_of_account_in(
    conn: &Connection,
    account_id: &str,
) -> rusqlite::Result<Option<Chat>> {
    conn.query_row(
        &format!(
            "SELECT {CHAT_COLUMNS} FROM chats h WHERE peer_id = ?1
                 OR id IN (SELECT chat_id FROM chat_continuations WHERE account_id = ?1)
             ORDER BY peer_id = ?1 DESC, (SELECT continued_at FROM chat_continuations
                 WHERE chat_id = h.id AND account_id = ?1) DESC LIMIT 1"
        ),
        [account_id],
        chat_row,
    )
    .optional()
}

fn peer_of(conn: &Connection, chat_id: &str) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT peer_id FROM chats WHERE id = ?1",
        [chat_id],
        |row| row.get(0),
    )
    .optional()
}

/// Moves everything of the chat `other` into `chat_id` and removes it. The ids of its messages.
fn merge_in(conn: &Connection, chat_id: &str, other: &str) -> Result<Vec<String>> {
    let last: Option<String> = conn
        .query_row(
            "SELECT chat_id FROM messages WHERE chat_id IN (?1, ?2)
             ORDER BY order_key DESC, id DESC LIMIT 1",
            [chat_id, other],
            |row| row.get(0),
        )
        .optional()?;
    if last.as_deref() == Some(other) {
        conn.execute(
            "UPDATE chats SET (last_message_text, last_message_time) =
                 (SELECT last_message_text, last_message_time FROM chats WHERE id = ?2)
             WHERE id = ?1",
            [chat_id, other],
        )?;
    }
    conn.execute(
        "UPDATE chats SET (is_pinned, unread_count) =
             (SELECT max(chats.is_pinned, o.is_pinned), chats.unread_count + o.unread_count
              FROM chats o WHERE o.id = ?2)
         WHERE id = ?1",
        [chat_id, other],
    )?;
    let moved = ids_where(
        conn,
        "UPDATE messages SET chat_id = ?1 WHERE chat_id = ?2 RETURNING id",
        [chat_id, other],
    )?;
    // An account both chats were with keeps the way it went on in the chat that stays.
    conn.execute(
        "UPDATE OR IGNORE chat_continuations SET chat_id = ?1 WHERE chat_id = ?2",
        [chat_id, other],
    )?;
    conn.execute("DELETE FROM chats WHERE id = ?1", [other])?;
    Ok(moved)
}
