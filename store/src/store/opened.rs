//! Messages the core opened and the client has not handled yet (todo 428,
//! `decisions/opened-message-is-stored-before-its-key-is-spent.md`).
//!
//! A message is written here before the session with its spent key leaves the core, and goes when
//! the client says it handled it. Between the two a crash loses nothing: the next launch hands it
//! out again.
//!
//! Durable against power loss too, under `synchronous = NORMAL`: `wal_autocheckpoint = 1` runs a
//! checkpoint inside each commit, and a checkpoint syncs the log before it copies it.

use rusqlite::{OptionalExtension, Row, params};

use crate::error::Result;
use crate::model::OpenedMessage;

use super::Store;

/// How many launches a message is handed out again on. One that takes the app down each time would
/// otherwise take it down on every launch for good.
const MAX_LAUNCHES: i64 = 5;

/// What a launch finds still unhandled (`Store::opened_again`).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct OpenedAgain {
    /// To handle now, in the order they were opened.
    pub messages: Vec<OpenedMessage>,
    /// Handed out on `MAX_LAUNCHES` launches and never handled: kept, not handed out.
    pub given_up: Vec<String>,
}

const COLUMNS: &str = "message_id, contact_id, frame, account_id, sent_at, order_key, own_copy";

fn opened(row: &Row<'_>) -> rusqlite::Result<OpenedMessage> {
    Ok(OpenedMessage {
        message_id: row.get(0)?,
        contact_id: row.get(1)?,
        frame: row.get(2)?,
        account_id: row.get(3)?,
        sent_at: row.get(4)?,
        order_key: row.get(5)?,
        own_copy: row.get(6)?,
    })
}

impl Store {
    /// Keep `messages` and remember each, and every id in `processed`, as processed — all of it or
    /// none. A message already here stays as it is.
    pub fn keep_opened(
        &self,
        messages: &[OpenedMessage],
        processed: &[String],
        now: i64,
    ) -> Result<()> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        {
            let mut mark = tx.prepare_cached(
                "INSERT OR IGNORE INTO processed_messages (message_id, sender_id, processed_at)
                 VALUES (?1, ?2, ?3)",
            )?;
            for m in messages {
                tx.execute(
                    "INSERT OR IGNORE INTO opened_messages (message_id, contact_id, frame,
                        account_id, sent_at, order_key, own_copy, opened_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![
                        m.message_id,
                        m.contact_id,
                        m.frame,
                        m.account_id,
                        m.sent_at,
                        m.order_key,
                        m.own_copy,
                        now
                    ],
                )?;
                mark.execute(params![m.message_id, m.account_id, now])?;
            }
            for id in processed {
                mark.execute(params![id, "", now])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// The message `message_id`, if it was opened and not handled yet.
    pub fn opened_message(&self, message_id: &str) -> Result<Option<OpenedMessage>> {
        Ok(self
            .lock()
            .query_row(
                &format!("SELECT {COLUMNS} FROM opened_messages WHERE message_id = ?1"),
                [message_id],
                opened,
            )
            .optional()?)
    }

    /// The client handled `message_id`: its row, if it made one, is written. `split`: the message
    /// it brought a part of; its parts go once they are all here, and stay while others are still
    /// to come. Whose they are is not asked: a whole set is only ever held between its join and
    /// this call. Returns whether `message_id` was still here.
    pub fn opened_handled(&self, message_id: &str, split: Option<&str>) -> Result<bool> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let was_here = tx.execute(
            "DELETE FROM opened_messages WHERE message_id = ?1",
            [message_id],
        )? == 1;
        if let Some(split) = split {
            tx.execute(
                "DELETE FROM pending_chunks WHERE message_id = ?1 AND sender_id IN
                    (SELECT sender_id FROM pending_chunks WHERE message_id = ?1
                     GROUP BY sender_id HAVING COUNT(*) >= MAX(total_chunks))",
                [split],
            )?;
        }
        tx.commit()?;
        Ok(was_here)
    }

    /// What an earlier launch opened and did not handle. Counted before it is handed out, so one
    /// that takes the app down is counted too.
    pub fn opened_again(&self) -> Result<OpenedAgain> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        tx.execute("UPDATE opened_messages SET launches = launches + 1", [])?;
        let messages = tx
            .prepare(&format!(
                "SELECT {COLUMNS} FROM opened_messages WHERE launches <= ?1 ORDER BY rowid"
            ))?
            .query_map([MAX_LAUNCHES], opened)?
            .collect::<rusqlite::Result<_>>()?;
        let given_up = tx
            .prepare("SELECT message_id FROM opened_messages WHERE launches > ?1 ORDER BY rowid")?
            .query_map([MAX_LAUNCHES], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        tx.commit()?;
        Ok(OpenedAgain { messages, given_up })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> Store {
        Store::open_in_memory(&[7; crate::KEY_LEN]).unwrap()
    }

    fn message(id: &str) -> OpenedMessage {
        OpenedMessage {
            message_id: id.into(),
            contact_id: "device".into(),
            frame: vec![1, 2, 3],
            account_id: "account".into(),
            sent_at: 1_700_000_000,
            order_key: "k".into(),
            own_copy: true,
        }
    }

    /// Mutations: leave the mark out; leave out the ids that came with no message; keep the row
    /// when it was handled.
    #[test]
    fn a_kept_message_is_processed_and_here_until_it_is_handled() {
        let store = store();
        store
            .keep_opened(&[message("m")], &["unreadable".into()], 5)
            .unwrap();
        assert!(store.is_processed("m").unwrap());
        assert!(store.is_processed("unreadable").unwrap());
        assert_eq!(store.opened_message("m").unwrap(), Some(message("m")));
        assert_eq!(store.opened_message("unreadable").unwrap(), None);

        assert!(store.opened_handled("m", None).unwrap());
        assert!(!store.opened_handled("m", None).unwrap());
        assert_eq!(store.opened_message("m").unwrap(), None);
        assert!(store.is_processed("m").unwrap(), "the mark outlives it");
    }

    /// Mutation: commit each message on its own — the first is kept and marked.
    #[test]
    fn one_that_cannot_be_written_keeps_none() {
        let store = store();
        store
            .lock()
            .execute_batch(
                "CREATE TEMP TRIGGER refuse BEFORE INSERT ON opened_messages
                 WHEN new.message_id = 'bad' BEGIN SELECT RAISE(ABORT, 'full'); END;",
            )
            .unwrap();
        assert!(
            store
                .keep_opened(&[message("good"), message("bad")], &[], 5)
                .is_err()
        );
        assert_eq!(store.opened_message("good").unwrap(), None);
        assert!(!store.is_processed("good").unwrap());
    }

    /// Mutations: order by id; stop counting; count after reading — one launch too many.
    #[test]
    fn it_is_handed_out_again_in_order_and_not_for_ever() {
        let store = store();
        store
            .keep_opened(&[message("b"), message("a")], &[], 5)
            .unwrap();
        for _ in 0..MAX_LAUNCHES {
            let again = store.opened_again().unwrap();
            assert_eq!(again.messages, [message("b"), message("a")]);
            assert_eq!(again.given_up, [""; 0]);
        }
        let again = store.opened_again().unwrap();
        assert_eq!(again.messages, []);
        assert_eq!(again.given_up, ["b", "a"]);
    }
}
