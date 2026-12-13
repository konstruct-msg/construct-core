//! Live reactions and the row binding shared with history imports.

use rusqlite::{Connection, ToSql};

use crate::error::Result;
use crate::model::Reaction;
use crate::observer::Table;

use super::Store;

impl Store {
    /// One reaction per person per message; a new one replaces theirs.
    pub fn upsert_reaction(&self, r: &Reaction) -> Result<()> {
        self.lock().execute(
            &format!(
                "{REACTION_INSERT}
             ON CONFLICT(target_message_id, reactor_user_id) DO UPDATE SET
                 emoji = excluded.emoji, timestamp_ms = excluded.timestamp_ms,
                 received_at = excluded.received_at"
            ),
            reaction_params(r).as_slice(),
        )?;
        self.notify(Table::Reactions, vec![r.target_message_id.clone()]);
        Ok(())
    }

    pub fn reactions(&self, target_message_id: &str) -> Result<Vec<Reaction>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT target_message_id, reactor_user_id, emoji, timestamp_ms, received_at
             FROM reactions WHERE target_message_id = ?1 ORDER BY timestamp_ms, reactor_user_id",
        )?;
        let rows = stmt
            .query_map([target_message_id], |row| {
                Ok(Reaction {
                    target_message_id: row.get(0)?,
                    reactor_user_id: row.get(1)?,
                    emoji: row.get(2)?,
                    timestamp_ms: row.get(3)?,
                    received_at: row.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn delete_reaction(&self, target_message_id: &str, reactor_user_id: &str) -> Result<()> {
        let removed = self.lock().execute(
            "DELETE FROM reactions WHERE target_message_id = ?1 AND reactor_user_id = ?2",
            [target_message_id, reactor_user_id],
        )?;
        if removed > 0 {
            self.notify(Table::Reactions, vec![target_message_id.to_string()]);
        }
        Ok(())
    }

    /// Every reaction, oldest first: what a history snapshot reads.
    pub fn all_reactions(&self) -> Result<Vec<Reaction>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT target_message_id, reactor_user_id, emoji, timestamp_ms, received_at
             FROM reactions ORDER BY timestamp_ms, target_message_id, reactor_user_id",
        )?;
        let rows = stmt
            .query_map([], |row| {
                Ok(Reaction {
                    target_message_id: row.get(0)?,
                    reactor_user_id: row.get(1)?,
                    emoji: row.get(2)?,
                    timestamp_ms: row.get(3)?,
                    received_at: row.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Forget reactions whose message is not here and that were received at or before `cutoff`
    /// (ms) — a reaction that arrived before its message waits for it that long, then goes. A
    /// reaction on a message the store holds is never expired, however old; one with no receipt
    /// time (ours, or from a history snapshot) is kept. How many went.
    ///
    /// Until 0.39.0 this dropped every reaction older than the cutoff, message or not — on a
    /// client calling it, all reactions would have gone after the window. The rule is the clients'
    /// own (iOS `ReactionReducer.shouldEvictOrphan`); the message is matched without case, as
    /// theirs is.
    pub fn expire_reactions(&self, cutoff: i64) -> Result<u32> {
        let targets = {
            let mut conn = self.lock();
            let tx = conn.transaction()?;
            let targets = {
                let mut stmt = tx.prepare(
                    "DELETE FROM reactions
                     WHERE received_at IS NOT NULL AND received_at <= ?1
                       AND NOT EXISTS (SELECT 1 FROM messages m WHERE m.id = reactions.target_message_id)
                       AND NOT EXISTS (SELECT 1 FROM messages m
                                       WHERE m.id = reactions.target_message_id COLLATE NOCASE)
                     RETURNING target_message_id",
                )?;
                stmt.query_map([cutoff], |row| row.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?
            };
            tx.commit()?;
            targets
        };
        let removed = targets.len() as u32;
        if !targets.is_empty() {
            let mut ids = targets;
            ids.sort();
            ids.dedup();
            self.notify(Table::Reactions, ids);
        }
        Ok(removed)
    }

    /// Every reaction on the messages of a chat, by message then time — one query for a
    /// transcript instead of one per message. A reaction is matched to its message by the
    /// message's id lowercased, the form clients store reaction targets in.
    pub fn reactions_in_chat(&self, chat_id: &str) -> Result<Vec<Reaction>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT r.target_message_id, r.reactor_user_id, r.emoji, r.timestamp_ms, r.received_at
             FROM messages m JOIN reactions r ON r.target_message_id = lower(m.id)
             WHERE m.chat_id = ?1
             ORDER BY r.target_message_id, r.timestamp_ms, r.reactor_user_id",
        )?;
        let rows = stmt
            .query_map([chat_id], |row| {
                Ok(Reaction {
                    target_message_id: row.get(0)?,
                    reactor_user_id: row.get(1)?,
                    emoji: row.get(2)?,
                    timestamp_ms: row.get(3)?,
                    received_at: row.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }
}

/// A reaction row; live updates and history imports differ only in conflict policy.
pub(super) const REACTION_INSERT: &str =
    "INSERT INTO reactions (target_message_id, reactor_user_id, emoji, timestamp_ms, received_at)
     VALUES (?1, ?2, ?3, ?4, ?5)";

pub(super) fn reaction_params(r: &Reaction) -> [&dyn ToSql; 5] {
    [
        &r.target_message_id,
        &r.reactor_user_id,
        &r.emoji,
        &r.timestamp_ms,
        &r.received_at,
    ]
}

/// The reactions on `message_ids`, whichever case their target was stored in (`reactions_in_chat`
/// joins on `lower(m.id)`; the other paths match exactly).
pub(super) fn delete_reactions_on(conn: &Connection, message_ids: &[String]) -> Result<()> {
    for id in message_ids {
        conn.execute(
            "DELETE FROM reactions WHERE lower(target_message_id) = lower(?1)",
            [id],
        )?;
    }
    Ok(())
}
