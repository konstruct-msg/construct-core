//! One transaction for a verified history batch. The core decodes and projects outside the
//! database; the batch reads and merges the current rows and notifies only after committing.

use rusqlite::{OptionalExtension, Transaction, params};

use crate::error::Result;
use crate::model::{CallRecord, Contact, Message, Reaction};
use crate::observer::Table;

use super::Store;
use super::calls::{CALL_INSERT, call_params};
use super::chats::open_chat_in;
use super::contacts::{CONTACT_COLUMNS, contact_row, upsert_contact_in};
use super::continuation::{chat_by_joins_in, chat_of_account_in};
use super::messages::insert_message_in;
use super::reactions::{REACTION_INSERT, reaction_params};

/// The effect of an imported reaction. History never replaces a reaction this device holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryReaction {
    Inserted,
    Kept,
    MissingMessage,
}

/// Scoped writer for a history batch. Call only its methods from the transaction callback;
/// re-entering the same store would try to take its already-held connection lock.
pub struct HistoryBatch<'connection> {
    tx: Transaction<'connection>,
    contacts: Vec<String>,
    chats: Vec<String>,
    messages: Vec<String>,
    reactions: Vec<String>,
    calls: Vec<String>,
}

impl Store {
    /// Apply a verified batch on the open store. A failed operation rolls back the batch and
    /// emits no observer events. The callback must not perform I/O or call back into this store.
    ///
    /// # Errors
    /// The callback or the database transaction failed.
    pub fn write_history_batch<T>(
        &self,
        apply: impl FnOnce(&mut HistoryBatch<'_>) -> Result<T>,
    ) -> Result<T> {
        let (result, contacts, chats, messages, reactions, calls) = {
            let mut connection = self.lock();
            let mut batch = HistoryBatch {
                tx: connection.transaction()?,
                contacts: Vec::new(),
                chats: Vec::new(),
                messages: Vec::new(),
                reactions: Vec::new(),
                calls: Vec::new(),
            };
            let result = apply(&mut batch)?;
            batch.tx.commit()?;
            batch.reactions.sort_unstable();
            batch.reactions.dedup();
            (
                result,
                batch.contacts,
                batch.chats,
                batch.messages,
                batch.reactions,
                batch.calls,
            )
        };
        self.notify(Table::Contacts, contacts);
        self.notify(Table::Chats, chats);
        self.notify(Table::Messages, messages);
        self.notify(Table::Reactions, reactions);
        self.notify(Table::Calls, calls);
        Ok(result)
    }
}

impl HistoryBatch<'_> {
    /// Merge against the row held in this transaction, never a copy read before it.
    ///
    /// # Errors
    /// The contact could not be read or written.
    pub fn merge_contact(
        &mut self,
        id: &str,
        merge: impl FnOnce(Option<Contact>) -> Contact,
    ) -> Result<()> {
        let held = self
            .tx
            .query_row(
                &format!("SELECT {CONTACT_COLUMNS} FROM contacts WHERE id = ?1"),
                [id],
                contact_row,
            )
            .optional()?;
        let mut row = merge(held);
        row.id = id.to_owned();
        upsert_contact_in(&self.tx, &row)?;
        self.contacts.push(row.id);
        Ok(())
    }

    /// Keep the receiver's chat id, preview and unread count. Pin only when requested. An account
    /// whose chat went on with another one has that chat. A missing chat gets a new local id and,
    /// if necessary, a placeholder contact.
    ///
    /// # Errors
    /// The database could not find or create the required rows.
    pub fn ensure_chat(&mut self, peer_id: &str, pin: bool) -> Result<String> {
        Ok(self.chat_of(peer_id, pin)?.0)
    }

    /// The chat of `peer_id`, and whether it is with another account by now.
    fn chat_of(&mut self, peer_id: &str, pin: bool) -> Result<(String, bool)> {
        if let Some(chat) = chat_of_account_in(&self.tx, peer_id)? {
            if pin && !chat.is_pinned {
                self.tx
                    .execute("UPDATE chats SET is_pinned = 1 WHERE id = ?1", [&chat.id])?;
                self.chats.push(chat.id.clone());
            }
            return Ok((chat.id, chat.peer_id != peer_id));
        }
        // The person joined its chat on another device before any of it was here.
        if let Some((chat_id, contact_added)) = chat_by_joins_in(&self.tx, peer_id)? {
            self.contacts.extend(contact_added);
            self.chats.push(chat_id.clone());
            if pin {
                self.tx
                    .execute("UPDATE chats SET is_pinned = 1 WHERE id = ?1", [&chat_id])?;
            }
            return Ok((chat_id, true));
        }
        let (chat_id, contact_added) = open_chat_in(&self.tx, peer_id, pin)?;
        if contact_added {
            self.contacts.push(peer_id.to_owned());
        }
        self.chats.push(chat_id.clone());
        Ok((chat_id, false))
    }

    /// Insert a message with the receiver's chat id. A held message is left unchanged, even if the
    /// input claims it belongs to a different peer; a duplicate never creates a chat. The chat the
    /// message went into, or `None` for one held already.
    ///
    /// # Errors
    /// The message or its parent rows could not be stored.
    pub fn insert_message(
        &mut self,
        peer_id: &str,
        mut message: Message,
        search_text: Option<&str>,
    ) -> Result<Option<String>> {
        let held: bool = self.tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM messages WHERE id = ?1)",
            [&message.id],
            |row| row.get(0),
        )?;
        if held {
            return Ok(None);
        }
        let (chat_id, past) = self.chat_of(peer_id, false)?;
        message.chat_id = chat_id;
        message.past_account = past.then(|| peer_id.to_owned());
        let inserted = insert_message_in(&self.tx, &message, search_text)?;
        if !inserted {
            return Ok(None);
        }
        self.messages.push(message.id);
        Ok(Some(message.chat_id))
    }

    /// Attach only to a message in this transaction, including a legacy message whose id was
    /// stored in uppercase. Leave any held reaction from the same author verbatim.
    ///
    /// # Errors
    /// The target could not be checked or the reaction could not be inserted.
    pub fn insert_reaction(&mut self, reaction: &Reaction) -> Result<HistoryReaction> {
        self.attach_reaction(reaction, None)
    }

    /// The same, only on a message `from_account` handed over: a copy adds nothing to the messages
    /// this device received itself.
    ///
    /// # Errors
    /// The target could not be checked or the reaction could not be inserted.
    pub fn insert_copied_reaction(
        &mut self,
        reaction: &Reaction,
        from_account: &str,
    ) -> Result<HistoryReaction> {
        self.attach_reaction(reaction, Some(from_account))
    }

    fn attach_reaction(
        &mut self,
        reaction: &Reaction,
        copied_from: Option<&str>,
    ) -> Result<HistoryReaction> {
        let id = &reaction.target_message_id;
        let present: bool = self.tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM messages
                 WHERE id = ?1 AND (?2 IS NULL OR copied_from = ?2))",
            params![id, copied_from],
            |row| row.get(0),
        )?;
        if !present
            && !self.tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM messages
                     WHERE id = ?1 COLLATE NOCASE AND (?2 IS NULL OR copied_from = ?2))",
                params![id, copied_from],
                |row| row.get::<_, bool>(0),
            )?
        {
            return Ok(HistoryReaction::MissingMessage);
        }
        let added = self.tx.execute(
            &format!(
                "{REACTION_INSERT} ON CONFLICT(target_message_id, reactor_user_id) DO NOTHING"
            ),
            reaction_params(reaction).as_slice(),
        )?;
        if added == 0 {
            return Ok(HistoryReaction::Kept);
        }
        self.reactions.push(id.clone());
        Ok(HistoryReaction::Inserted)
    }

    /// Insert a call in the application's call log without replacing a held call. The matching
    /// rule mirrors the chat's call lookup, which compares ids case-insensitively. A new row uses
    /// the receiver's current contact name and does not announce a call; its row in the conversation
    /// is a message of its own.
    ///
    /// # Errors
    /// The call or its contact name could not be read or the call could not be stored.
    pub fn insert_call(&mut self, mut call: CallRecord) -> Result<bool> {
        let held: bool = self.tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM calls WHERE id = ?1 COLLATE NOCASE)",
            [&call.id],
            |row| row.get(0),
        )?;
        if held {
            return Ok(false);
        }
        call.peer_name = self
            .tx
            .query_row(
                "SELECT display_name FROM contacts WHERE id = ?1",
                [&call.peer_user_id],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or_default();
        self.tx
            .execute(CALL_INSERT, call_params(&call).as_slice())?;
        self.calls.push(call.id);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Change, Chat, StoreObserver};
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct Observed(Mutex<Vec<Change>>);

    impl StoreObserver for Observed {
        fn on_change(&self, change: Change) {
            self.0.lock().unwrap().push(change);
        }
    }

    /// A snapshot pins an existing chat and leaves an already pinned one alone. Skipping the
    /// update when the chat is unpinned loses the pin; updating a pinned chat writes for nothing.
    #[test]
    fn ensure_chat_pins_only_an_unpinned_chat_it_finds() {
        let store = Store::open_in_memory(&[17; 32]).unwrap();
        for id in ["peer", "other"] {
            store
                .insert_contact(&Contact {
                    id: id.into(),
                    ..Default::default()
                })
                .unwrap();
        }
        store
            .insert_chat(&Chat {
                id: "held-chat".into(),
                peer_id: "peer".into(),
                ..Default::default()
            })
            .unwrap();

        let id = store
            .write_history_batch(|batch| batch.ensure_chat("peer", true))
            .unwrap();
        assert_eq!(id, "held-chat", "the receiver's chat id is kept");
        assert!(store.chat("held-chat").unwrap().unwrap().is_pinned);
        assert_eq!(
            store.chats().unwrap().len(),
            1,
            "no second chat for the peer"
        );

        store
            .insert_chat(&Chat {
                id: "pinned-chat".into(),
                peer_id: "other".into(),
                is_pinned: true,
                ..Default::default()
            })
            .unwrap();
        let id = store
            .write_history_batch(|batch| batch.ensure_chat("other", true))
            .unwrap();
        assert_eq!(id, "pinned-chat");
        assert!(store.chat("pinned-chat").unwrap().unwrap().is_pinned);
    }

    #[test]
    fn history_rollback_has_no_rows_or_notifications() {
        let store = Store::open_in_memory(&[17; 32]).unwrap();
        let observer = Arc::new(Observed::default());
        store.set_observer(Some(observer.clone()));
        store
            .lock()
            .execute_batch(
                "CREATE TEMP TRIGGER fail_second BEFORE INSERT ON messages
                 WHEN new.id = 'second' BEGIN SELECT RAISE(ABORT, 'test write failure'); END;",
            )
            .unwrap();
        let message = |id: &str| Message {
            id: id.into(),
            order_key: id.into(),
            ..Default::default()
        };

        let reaction = Reaction {
            target_message_id: "first".into(),
            reactor_user_id: "peer".into(),
            emoji: "👍".into(),
            ..Default::default()
        };
        let call = CallRecord {
            id: "call-on-record".into(),
            peer_user_id: "peer".into(),
            ..Default::default()
        };
        let result = store.write_history_batch(|batch| {
            batch.merge_contact("peer", |_| Contact {
                display_name: "in the file".into(),
                ..Default::default()
            })?;
            batch.ensure_chat("peer", true)?;
            batch.insert_message("peer", message("first"), None)?;
            assert_eq!(batch.insert_reaction(&reaction)?, HistoryReaction::Inserted);
            assert!(batch.insert_call(call.clone())?);
            batch.insert_message("peer", message("second"), None)?;
            Ok(())
        });
        assert!(matches!(result, Err(crate::StoreError::Sqlite(_))));
        assert!(store.contact("peer").unwrap().is_none());
        assert!(store.chat_for_peer("peer").unwrap().is_none());
        assert_eq!(store.message_count().unwrap(), 0);
        assert!(store.reactions("first").unwrap().is_empty());
        assert!(store.calls(10).unwrap().is_empty());
        assert!(observer.0.lock().unwrap().is_empty());

        store
            .write_history_batch(|batch| {
                batch.insert_message("peer", message("first"), None)?;
                assert!(batch.insert_call(call.clone())?);
                batch.insert_reaction(&reaction)
            })
            .unwrap();
        assert_eq!(
            store
                .write_history_batch(|batch| batch.insert_reaction(&reaction))
                .unwrap(),
            HistoryReaction::Kept
        );
        assert_eq!(store.message_count().unwrap(), 1);
        assert!(
            !store
                .write_history_batch(|batch| batch.insert_call(call))
                .unwrap()
        );
        let changes = observer.0.lock().unwrap();
        assert_eq!(
            changes
                .iter()
                .map(|change| change.table)
                .collect::<Vec<_>>(),
            [
                Table::Contacts,
                Table::Chats,
                Table::Messages,
                Table::Reactions,
                Table::Calls
            ]
        );
    }
}
