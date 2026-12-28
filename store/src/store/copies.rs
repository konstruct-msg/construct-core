//! Messages a contact handed over from the chat they had with a past account of ours, and the same
//! on the other side: the messages of a chat's past accounts, which are what is handed over
//! (construct-docs `decisions/a-contact-hands-over-the-shared-chat.md`).

use rusqlite::params;

use crate::error::Result;
use crate::model::{ChatCopy, Message};
use crate::observer::Table;

use super::Store;
use super::messages::{MESSAGE_COLUMNS, message_row};
use super::reactions::delete_reactions_on;
use super::sql::ids_where;

impl Store {
    /// A page of what the chat exchanged with the accounts it was with before, in transcript order,
    /// from after `(order_key, id)`. Not what somebody handed over: a copy of a copy has nobody to
    /// answer for it.
    pub fn past_messages_after(
        &self,
        chat_id: &str,
        after: Option<(&str, &str)>,
        limit: u32,
    ) -> Result<Vec<Message>> {
        let (key, id) = after.unwrap_or_default();
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT {MESSAGE_COLUMNS} FROM messages
             WHERE chat_id = ?1 AND past_account IS NOT NULL AND copied_from IS NULL
               AND (order_key, id) > (?2, ?3)
             ORDER BY order_key, id LIMIT ?4"
        ))?;
        let rows = stmt
            .query_map(params![chat_id, key, id, limit], message_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Whose copies the chat holds, the earliest message first.
    pub fn chat_copies(&self, chat_id: &str) -> Result<Vec<ChatCopy>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT copied_from, count(*), min(timestamp), max(timestamp) FROM messages
             WHERE chat_id = ?1 AND copied_from IS NOT NULL
             GROUP BY copied_from ORDER BY min(timestamp), copied_from",
        )?;
        let rows = stmt
            .query_map([chat_id], |row| {
                Ok(ChatCopy {
                    from_account: row.get(0)?,
                    messages: row.get(1)?,
                    first_at: row.get(2)?,
                    last_at: row.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// A page of `from_account`'s copy in the chat, in transcript order.
    pub fn copied_messages_after(
        &self,
        chat_id: &str,
        from_account: &str,
        after: Option<(&str, &str)>,
        limit: u32,
    ) -> Result<Vec<Message>> {
        let (key, id) = after.unwrap_or_default();
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT {MESSAGE_COLUMNS} FROM messages
             WHERE chat_id = ?1 AND copied_from = ?2 AND (order_key, id) > (?3, ?4)
             ORDER BY order_key, id LIMIT ?5"
        ))?;
        let rows = stmt
            .query_map(params![chat_id, from_account, key, id, limit], message_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Takes everything `from_account` handed over out of the chat, reactions included; how many
    /// messages. The preview stays: which message it shows is the client's to say
    /// (`set_chat_preview`).
    pub fn delete_copy(&self, chat_id: &str, from_account: &str) -> Result<u32> {
        let removed = {
            let mut conn = self.lock();
            let tx = conn.transaction()?;
            let removed = ids_where(
                &tx,
                "DELETE FROM messages WHERE chat_id = ?1 AND copied_from = ?2 RETURNING id",
                [chat_id, from_account],
            )?;
            delete_reactions_on(&tx, &removed)?;
            tx.commit()?;
            removed
        };
        let count = u32::try_from(removed.len()).unwrap_or(u32::MAX);
        self.notify(Table::Messages, removed);
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Chat, Contact, HistoryReaction, Reaction};

    fn store() -> Store {
        let store = Store::open_in_memory(&[17; 32]).unwrap();
        for id in ["anna", "other"] {
            store
                .insert_contact(&Contact {
                    id: id.into(),
                    ..Default::default()
                })
                .unwrap();
            store
                .insert_chat(&Chat {
                    id: format!("chat-{id}"),
                    peer_id: id.into(),
                    ..Default::default()
                })
                .unwrap();
        }
        store
    }

    fn message(id: &str, chat: &str, at: i64) -> Message {
        Message {
            id: id.into(),
            chat_id: chat.into(),
            timestamp: at,
            order_key: format!("{at:020}"),
            ..Default::default()
        }
    }

    fn put(store: &Store, message: Message, past: Option<&str>, copied: Option<&str>) {
        let message = Message {
            past_account: past.map(Into::into),
            copied_from: copied.map(Into::into),
            ..message
        };
        store.insert_message(&message, Some("words")).unwrap();
    }

    fn ids(messages: &[Message]) -> Vec<&str> {
        messages.iter().map(|m| m.id.as_str()).collect()
    }

    /// Mutations: drop any one of the three conditions; let the place itself back in.
    #[test]
    fn only_a_chats_own_messages_with_a_past_account_are_handed_over() {
        let store = store();
        put(&store, message("1", "chat-anna", 1), Some("old"), None);
        put(&store, message("2", "chat-anna", 2), Some("old"), None);
        put(&store, message("now", "chat-anna", 3), None, None);
        put(
            &store,
            message("copy", "chat-anna", 4),
            Some("old"),
            Some("old"),
        );
        put(&store, message("else", "chat-other", 5), Some("old"), None);

        let all = store.past_messages_after("chat-anna", None, 10).unwrap();
        assert_eq!(ids(&all), ["1", "2"]);
        let first = store.past_messages_after("chat-anna", None, 1).unwrap();
        let place = Some((first[0].order_key.as_str(), "1"));
        let rest = store.past_messages_after("chat-anna", place, 10).unwrap();
        assert_eq!(ids(&rest), ["2"]);
    }

    /// Mutations: count another chat's; take the copy out by the account alone, or by the chat alone;
    /// leave its reactions.
    #[test]
    fn a_copy_is_counted_and_leaves_whole_and_alone() {
        let store = store();
        put(&store, message("b", "chat-anna", 30), None, Some("anna"));
        put(&store, message("a", "chat-anna", 20), None, Some("anna"));
        put(&store, message("own", "chat-anna", 40), None, None);
        put(
            &store,
            message("second", "chat-anna", 10),
            None,
            Some("anna-2"),
        );
        put(
            &store,
            message("there", "chat-other", 50),
            None,
            Some("anna"),
        );
        for id in ["a", "own"] {
            store
                .upsert_reaction(&Reaction {
                    target_message_id: id.into(),
                    reactor_user_id: "anna".into(),
                    ..Default::default()
                })
                .unwrap();
        }

        let copy = |from: &str, messages, first_at, last_at| ChatCopy {
            from_account: from.into(),
            messages,
            first_at,
            last_at,
        };
        assert_eq!(
            store.chat_copies("chat-anna").unwrap(),
            [copy("anna-2", 1, 10, 10), copy("anna", 2, 20, 30)]
        );
        let held = store
            .copied_messages_after("chat-anna", "anna", None, 10)
            .unwrap();
        assert_eq!(ids(&held), ["a", "b"]);

        assert_eq!(store.delete_copy("chat-anna", "anna").unwrap(), 2);
        assert_eq!(
            store.chat_copies("chat-anna").unwrap(),
            [copy("anna-2", 1, 10, 10)]
        );
        for (id, stays) in [
            ("own", true),
            ("second", true),
            ("there", true),
            ("a", false),
        ] {
            assert_eq!(store.message(id).unwrap().is_some(), stays, "{id}");
        }
        let left: Vec<_> = store.all_reactions().unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].target_message_id, "own");
        assert_eq!(store.delete_copy("chat-anna", "anna").unwrap(), 0);
    }

    /// Mutations: attach to any message; to another contact's copy.
    #[test]
    fn a_copied_reaction_stays_inside_its_copy() {
        let store = store();
        put(&store, message("copy", "chat-anna", 1), None, Some("anna"));
        put(&store, message("OLD", "chat-anna", 2), None, Some("anna"));
        put(&store, message("own", "chat-anna", 3), None, None);
        put(
            &store,
            message("second", "chat-anna", 4),
            None,
            Some("anna-2"),
        );
        let attach = |target: &str| {
            store
                .write_history_batch(|batch| {
                    batch.insert_copied_reaction(
                        &Reaction {
                            target_message_id: target.into(),
                            reactor_user_id: "anna".into(),
                            ..Default::default()
                        },
                        "anna",
                    )
                })
                .unwrap()
        };
        assert_eq!(attach("copy"), HistoryReaction::Inserted);
        assert_eq!(attach("old"), HistoryReaction::Inserted);
        assert_eq!(attach("own"), HistoryReaction::MissingMessage);
        assert_eq!(attach("second"), HistoryReaction::MissingMessage);
    }

    /// The mark survives what happens to the chat after: its peer goes on to a new account, and back.
    #[test]
    fn a_copy_stays_one_when_the_chat_goes_on() {
        let store = store();
        put(&store, message("copy", "chat-anna", 1), None, Some("anna"));
        store.continue_chat("chat-anna", "other", 9).unwrap();
        let moved = store.message("copy").unwrap().unwrap();
        assert_eq!(moved.past_account.as_deref(), Some("anna"));
        assert_eq!(moved.copied_from.as_deref(), Some("anna"));
        // Not ours to hand to the new account either.
        assert!(
            store
                .past_messages_after("chat-anna", None, 9)
                .unwrap()
                .is_empty()
        );
    }
}
