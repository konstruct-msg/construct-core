//! A chat that goes on with another account of the same person: they lost the phone and the
//! recovery phrase and made a new account. Only the person whose store this is can say so, on this
//! device or on another of theirs; the store never concludes it (construct-docs
//! `decisions/a-chat-continues-with-a-new-account.md`, `joined-chats-reach-own-devices.md`).
//!
//! `chat_joins` is what the person said, alike on all their devices; `chat_continuations` is what
//! became of the chats here. A past account is in one chat at most.

use std::collections::BTreeMap;

use construct_rules::chat::joins::{Join, Joins};
use rusqlite::{Connection, OptionalExtension, params};

use crate::error::Result;
use crate::model::{Chat, ChatContinuation, ChatContinued, MessagePlace, SeparatedChats, delivery};
use crate::observer::Table;

use super::Store;
use super::chats::{CHAT_COLUMNS, chat_row, ensure_contact_in, open_chat_in};
use super::sql::ids_where;

/// The `store_meta` key that is there while our other devices need no list from this one. A store
/// that has never sent one has no such key, so a new device sends its own, even empty, and gets the
/// others' in return.
const SETTLED_KEY: &str = "chat_joins:settled";

/// The rows a transaction touched, to be announced once it has committed.
#[derive(Default)]
struct Touched {
    contacts: Vec<String>,
    chats: Vec<String>,
    messages: Vec<String>,
}

impl Store {
    /// From now on the chat is with `account_id`. It keeps its id, its messages and its settings;
    /// a chat that account already had is merged into it, in transcript order. Each message keeps
    /// the account it was exchanged with, and what was not sent to the past one yet is failed, not
    /// sent to the next. A later message from the past account opens a chat of its own.
    ///
    /// When `account_id` has no chat because it went on with somebody itself, the chat goes there.
    /// When the past account was in another chat already, its messages come over from it.
    pub fn continue_chat(
        &self,
        chat_id: &str,
        account_id: &str,
        at_ms: i64,
    ) -> Result<ChatContinued> {
        let touched = {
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

            let before = joins_in(&tx)?;
            let mut joins = before.clone();
            joins.go_on(&past, account_id, at_ms);
            let mut touched = Touched::default();
            let was = before.went_on();
            let is = joins.went_on();
            for account in was.keys().filter(|a| was.get(*a) != is.get(*a)) {
                for other in chats_after(&tx, account)? {
                    // Of this very chat it is the peer again, which `go_on_in` sees to in place.
                    if other != chat_id {
                        take_out_in(&tx, &other, account, &mut touched)?;
                    }
                }
            }
            go_on_in(&tx, chat_id, &is, account_id, at_ms, &mut touched)?;
            write_joins(&tx, &before, &joins)?;
            tx.commit()?;
            touched
        };
        self.announce(touched);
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
        let (separated, touched) = {
            let mut conn = self.lock();
            let tx = conn.transaction()?;
            if !chats_after(&tx, past_account)?.contains(&chat_id.to_owned()) {
                return Ok(None);
            }
            let mut touched = Touched::default();
            let past_chat_id = match chat_with(&tx, past_account)? {
                Some(id) => id,
                None => open_chat_for(&tx, past_account, &mut touched)?,
            };
            take_out_in(&tx, chat_id, past_account, &mut touched)?;
            for chat in [chat_id, &past_chat_id] {
                tx.execute(
                    "UPDATE chats SET last_message_text = NULL WHERE id = ?1",
                    [chat],
                )?;
            }
            let before = joins_in(&tx)?;
            let mut joins = before.clone();
            joins.separate(past_account);
            write_joins(&tx, &before, &joins)?;
            tx.commit()?;
            let separated = SeparatedChats {
                past_chat_id,
                chat_id: chat_id.to_string(),
            };
            (separated, touched)
        };
        self.announce(touched);
        Ok(Some(separated))
    }

    /// Takes the list another device of the person holds and does to the chats here what they did
    /// there: only what is news, so an account that wrote again since keeps its own chat. No chat
    /// is opened for it. The chats whose preview has to be set anew (`set_chat_preview`).
    ///
    /// The caller has made sure the list is from a device of this account.
    pub fn take_chat_joins(&self, received: &Joins) -> Result<Vec<String>> {
        let (touched, unsaid) = {
            let mut conn = self.lock();
            let tx = conn.transaction()?;
            let before = joins_in(&tx)?;
            let mut joins = before.clone();
            let is_owed = joins.take(received);
            let mut touched = Touched::default();
            let was = before.went_on();
            let is = joins.went_on();
            for account in was.keys().filter(|a| was.get(*a) != is.get(*a)) {
                for chat in chats_after(&tx, account)? {
                    take_out_in(&tx, &chat, account, &mut touched)?;
                }
            }
            for account in is.keys().filter(|a| was.get(*a) != is.get(*a)) {
                let at_ms = joins.get(account).map_or(0, |j| j.continued_at_ms);
                if let Some(chat) = chat_with(&tx, account)? {
                    let next = is.get(account).copied().unwrap_or_default();
                    go_on_in(&tx, &chat, &is, next, at_ms, &mut touched)?;
                } else if let (Some(chat), steps) = chat_ahead(&tx, &is, account)? {
                    write_steps(&tx, &chat, &steps, &joins)?;
                    touched.chats.push(chat);
                }
            }
            write_joins(&tx, &before, &joins)?;
            set_settled(&tx, !is_owed)?;
            tx.commit()?;
            let conn = &*conn;
            touched.chats.sort();
            touched.chats.dedup();
            let mut unsaid = Vec::new();
            for chat in &touched.chats {
                let row = conn
                    .query_row(
                        "SELECT last_message_text IS NULL AND EXISTS(
                             SELECT 1 FROM messages WHERE chat_id = chats.id)
                         FROM chats WHERE id = ?1",
                        [chat],
                        |row| row.get::<_, bool>(0),
                    )
                    .optional()?;
                if row == Some(true) {
                    unsaid.push(chat.clone());
                }
            }
            (touched, unsaid)
        };
        self.announce(touched);
        Ok(unsaid)
    }

    /// The list our other devices are to be sent, whole; `None` while they need none.
    pub fn chat_joins_to_send(&self) -> Result<Option<Joins>> {
        let conn = self.lock();
        let settled: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM store_meta WHERE key = ?1)",
            [SETTLED_KEY],
            |row| row.get(0),
        )?;
        Ok(if settled {
            None
        } else {
            Some(joins_in(&conn)?)
        })
    }

    /// `sent` has gone to our other devices. If the list changed meanwhile it is still to be sent.
    pub fn chat_joins_sent(&self, sent: &Joins) -> Result<()> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        if joins_in(&tx)? == *sent {
            set_settled(&tx, true)?;
            tx.commit()?;
        }
        Ok(())
    }

    fn announce(&self, touched: Touched) {
        for (table, mut ids) in [
            (Table::Contacts, touched.contacts),
            (Table::Chats, touched.chats),
            (Table::Messages, touched.messages),
        ] {
            ids.sort();
            ids.dedup();
            self.notify(table, ids);
        }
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

fn joins_in(conn: &Connection) -> rusqlite::Result<Joins> {
    conn.prepare("SELECT past_account, next_account, revision, continued_at FROM chat_joins")?
        .query_map([], |row| {
            Ok(Join {
                past_account: row.get(0)?,
                next_account: row.get(1)?,
                revision: row.get(2)?,
                continued_at_ms: row.get(3)?,
            })
        })?
        .collect()
}

/// Writes what differs. Anything new here is new to our other devices.
fn write_joins(conn: &Connection, before: &Joins, after: &Joins) -> rusqlite::Result<()> {
    for join in after.records() {
        if before.get(&join.past_account) == Some(join) {
            continue;
        }
        conn.execute(
            "INSERT OR REPLACE INTO chat_joins (past_account, next_account, revision, continued_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                join.past_account,
                join.next_account,
                join.revision,
                join.continued_at_ms
            ],
        )?;
        set_settled(conn, false)?;
    }
    Ok(())
}

fn set_settled(conn: &Connection, settled: bool) -> rusqlite::Result<()> {
    let sql = if settled {
        "INSERT OR REPLACE INTO store_meta (key, value) VALUES (?1, x'01')"
    } else {
        "DELETE FROM store_meta WHERE key = ?1"
    };
    conn.execute(sql, [SETTLED_KEY]).map(drop)
}

/// The account's own chat.
fn chat_with(conn: &Connection, account: &str) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT id FROM chats WHERE peer_id = ?1",
        [account],
        |row| row.get(0),
    )
    .optional()
}

/// The chats that were with the account before. One at most, but for a store from before
/// `chat_joins`.
fn chats_after(conn: &Connection, account: &str) -> Result<Vec<String>> {
    ids_where(
        conn,
        "SELECT chat_id FROM chat_continuations WHERE account_id = ?1 ORDER BY chat_id",
        [account],
    )
}

fn open_chat_for(conn: &Connection, account: &str, touched: &mut Touched) -> Result<String> {
    let (chat, contact_added) = open_chat_in(conn, account, false)?;
    if contact_added {
        touched.contacts.push(account.to_owned());
    }
    touched.chats.push(chat.clone());
    Ok(chat)
}

/// One account and whom it went on with.
type Step = (String, String);

/// Where an account without a chat is: the first chat ahead of it by what the person said, and the
/// steps to it. Without one the last step leads to the account the chat would be with.
pub(super) fn chat_ahead(
    conn: &Connection,
    went_on: &BTreeMap<&str, &str>,
    account: &str,
) -> Result<(Option<String>, Vec<Step>)> {
    let mut steps = Vec::new();
    let mut at = account;
    while let Some(&next) = went_on.get(at) {
        steps.push((at.to_owned(), next.to_owned()));
        if let Some(chat) = chat_of_account_in(conn, next)? {
            return Ok((Some(chat.id), steps));
        }
        at = next;
    }
    Ok((None, steps))
}

fn write_steps(conn: &Connection, chat_id: &str, steps: &[Step], joins: &Joins) -> Result<()> {
    for (account, next) in steps {
        let at_ms = joins.get(account).map_or(0, |j| j.continued_at_ms);
        conn.execute(
            "INSERT OR REPLACE INTO chat_continuations
                 (chat_id, account_id, next_account_id, continued_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![chat_id, account, next, at_ms],
        )?;
    }
    Ok(())
}

/// The chat a message of `account`, which has none, belongs to by what the person said, or `None`
/// when they said nothing of it. Opened if there is none yet.
pub(super) fn chat_by_joins_in(
    conn: &Connection,
    account: &str,
) -> Result<Option<(String, Option<String>)>> {
    let joins = joins_in(conn)?;
    let (chat, steps) = chat_ahead(conn, &joins.went_on(), account)?;
    let Some((_, last)) = steps.last() else {
        return Ok(None);
    };
    let (chat, added) = match chat {
        Some(chat) => (chat, None),
        None => {
            let (chat, added) = open_chat_in(conn, last, false)?;
            (chat, added.then(|| last.clone()))
        }
    };
    write_steps(conn, &chat, &steps, &joins)?;
    Ok(Some((chat, added)))
}

/// The chat goes on with `next`, or with whom that one went on when it has no chat of its own.
fn go_on_in(
    conn: &Connection,
    chat_id: &str,
    went_on: &BTreeMap<&str, &str>,
    next: &str,
    at_ms: i64,
    touched: &mut Touched,
) -> Result<()> {
    let Some(past) = peer_of(conn, chat_id)? else {
        return Ok(());
    };
    let comes_back = chats_after(conn, next)?.contains(&chat_id.to_owned());
    let mut peer = next.to_owned();
    if !comes_back && chat_with(conn, next)?.is_none() {
        if let Some(chat) = chat_of_account_in(conn, next)? {
            peer = chat.peer_id;
        } else {
            let (chat, steps) = chat_ahead(conn, went_on, next)?;
            write_steps(conn, chat_id, &steps, &joins_in(conn)?)?;
            if let Some(chat) = chat {
                peer = peer_of(conn, &chat)?.unwrap_or(peer);
            } else if let Some((_, last)) = steps.last() {
                peer.clone_from(last);
            }
        }
    }
    if ensure_contact_in(conn, &peer)? {
        touched.contacts.push(peer.clone());
    }

    conn.execute(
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
    // The chat may be coming back to an account it was with: those messages are the peer's again.
    // One statement, so neither half sees the other's result.
    touched.messages.extend(ids_where(
        conn,
        "UPDATE messages SET past_account = CASE WHEN past_account IS NULL THEN ?2 END
         WHERE chat_id = ?1 AND (past_account IS NULL OR past_account = ?3)
         RETURNING id",
        [chat_id, &past, &peer],
    )?);
    touched.chats.push(chat_id.to_owned());
    if let Some(other) = chat_with(conn, &peer)? {
        touched.messages.extend(merge_in(conn, chat_id, &other)?);
        touched.chats.push(other);
    }
    conn.execute(
        "UPDATE chats SET peer_id = ?2 WHERE id = ?1",
        [chat_id, &peer],
    )?;
    conn.execute(
        "DELETE FROM chat_continuations WHERE chat_id = ?1 AND account_id = ?2",
        [chat_id, &peer],
    )?;
    conn.execute(
        "INSERT OR REPLACE INTO chat_continuations
             (chat_id, account_id, next_account_id, continued_at)
         VALUES (?1, ?2, ?3, ?4)",
        params![chat_id, past, next, at_ms],
    )?;
    Ok(())
}

/// Takes `past_account` out of the chat with the accounts that had led to it, into its own chat;
/// one is opened only for messages. A preview whose message left loses its text.
fn take_out_in(
    conn: &Connection,
    chat_id: &str,
    past_account: &str,
    touched: &mut Touched,
) -> Result<()> {
    let leaving = ids_where(
        conn,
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
    let mut has_messages = false;
    for account in &leaving {
        has_messages |= conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM messages WHERE chat_id = ?1 AND past_account = ?2)",
            [chat_id, account],
            |row| row.get::<_, bool>(0),
        )?;
    }
    let own = match chat_with(conn, past_account)? {
        None if has_messages => Some(open_chat_for(conn, past_account, touched)?),
        own => own,
    };
    let last_before = last_message(conn, chat_id)?;
    let own_last_before = own
        .as_deref()
        .map(|own| last_message(conn, own))
        .transpose()?;
    for account in &leaving {
        if let Some(own) = &own {
            touched.messages.extend(ids_where(
                conn,
                "UPDATE messages SET chat_id = ?2, past_account = nullif(past_account, ?4)
                 WHERE chat_id = ?1 AND past_account = ?3 RETURNING id",
                [chat_id, own, account, past_account],
            )?);
            if account != past_account {
                conn.execute(
                    "INSERT OR IGNORE INTO chat_continuations
                         (chat_id, account_id, next_account_id, continued_at)
                     SELECT ?2, account_id, next_account_id, continued_at
                     FROM chat_continuations WHERE chat_id = ?1 AND account_id = ?3",
                    [chat_id, own, account],
                )?;
            }
        }
        conn.execute(
            "DELETE FROM chat_continuations WHERE chat_id = ?1 AND account_id = ?2",
            [chat_id, account],
        )?;
    }
    settle_preview(conn, chat_id, last_before.as_deref())?;
    touched.chats.push(chat_id.to_owned());
    if let (Some(own), Some(last)) = (own, own_last_before) {
        settle_preview(conn, &own, last.as_deref())?;
        touched.chats.push(own);
    }
    Ok(())
}

fn last_message(conn: &Connection, chat_id: &str) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT id FROM messages WHERE chat_id = ?1 ORDER BY order_key DESC, id DESC LIMIT 1",
        [chat_id],
        |row| row.get(0),
    )
    .optional()
}

/// The preview of a chat whose last message was `before` and is another now.
fn settle_preview(conn: &Connection, chat_id: &str, before: Option<&str>) -> rusqlite::Result<()> {
    if last_message(conn, chat_id)?.as_deref() == before {
        return Ok(());
    }
    conn.execute(
        "UPDATE chats SET last_message_text = NULL, last_message_time = (
             SELECT timestamp FROM messages WHERE chat_id = ?1
             ORDER BY order_key DESC, id DESC LIMIT 1)
         WHERE id = ?1",
        [chat_id],
    )
    .map(drop)
}
