//! The copies of our messages the server has not taken yet, as they were encrypted (todo 435).
//!
//! A copy whose answer was lost may already be in the recipient's mailbox. Sent again as the same
//! bytes it is the same message there; encrypted again it is a second one. So a copy is held from
//! before it is sent until the server takes it, with the id the server will store each frame
//! under — that id is how a receipt or a DECRYPTION_ERROR names our message, and the answer that
//! repeats it may never come.
//!
//! One message is one copy per device of the recipient, each on that device's ratchet, and a copy
//! is one frame or several. The frames are ciphertext: nothing of the message is readable here.

/// How long the server keeps a message in a mailbox, and knows a copy it took as the same one.
use construct_rules::receiving::message_parts::RETENTION_MS as MAILBOX_AGE_MS;
use rusqlite::params;

use crate::error::Result;
use crate::model::HeldFrame;

use super::{Store, record_server_id};

impl Store {
    /// Hold the copy of `message_id` for `device_id`: `frames`, each as the server will name it
    /// and its encrypted bytes, in the order they are sent. All of it or none, in place of any
    /// copy held before: a message encrypted again is what is sent from now on. The ids of the
    /// earlier copy stay known — it may have arrived. Copies older than the mailbox keeps a
    /// message are forgotten on the way.
    pub fn hold_copy(
        &self,
        message_id: &str,
        device_id: &str,
        frames: &[(String, Vec<u8>)],
        now: i64,
    ) -> Result<()> {
        let message_id = message_id.to_ascii_lowercase();
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM held_frames WHERE (message_id = ?1 AND device_id = ?2) OR held_at <= ?3",
            params![message_id, device_id, now - MAILBOX_AGE_MS],
        )?;
        for (index, (server_id, payload)) in frames.iter().enumerate() {
            tx.execute(
                "INSERT INTO held_frames (message_id, device_id, frame_index, payload, held_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![message_id, device_id, index as i64, payload, now],
            )?;
            record_server_id(&tx, server_id, &message_id, now)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// What is still to be sent of the copy of `message_id` for `device_id`, in order. Empty: no
    /// copy is held, or it is too old to send — the server may no longer know it as the same one —
    /// and the message is encrypted again.
    pub fn held_copy(&self, message_id: &str, device_id: &str, now: i64) -> Result<Vec<HeldFrame>> {
        let conn = self.lock();
        let mut rows = conn.prepare_cached(
            "SELECT frame_index, payload FROM held_frames
             WHERE message_id = ?1 AND device_id = ?2 AND held_at > ?3 ORDER BY frame_index",
        )?;
        let frames = rows
            .query_map(
                params![
                    message_id.to_ascii_lowercase(),
                    device_id,
                    now - MAILBOX_AGE_MS
                ],
                |row| {
                    Ok(HeldFrame {
                        index: row.get(0)?,
                        payload: row.get(1)?,
                    })
                },
            )?
            .collect::<rusqlite::Result<_>>()?;
        Ok(frames)
    }

    /// The server took this frame: it is not sent again.
    pub fn held_frame_taken(&self, message_id: &str, device_id: &str, index: u32) -> Result<()> {
        self.lock().execute(
            "DELETE FROM held_frames WHERE message_id = ?1 AND device_id = ?2 AND frame_index = ?3",
            params![message_id.to_ascii_lowercase(), device_id, index],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000_000;

    fn store() -> Store {
        Store::open_in_memory(&[7; 32]).unwrap()
    }

    fn copy(name: &str, frames: u8) -> Vec<(String, Vec<u8>)> {
        (0..frames)
            .map(|i| (format!("{name}-{i}"), vec![name.as_bytes()[0], i]))
            .collect()
    }

    fn held(store: &Store, message: &str, device: &str, now: i64) -> Vec<(u32, Vec<u8>)> {
        let frames = store.held_copy(message, device, now).unwrap();
        frames.into_iter().map(|f| (f.index, f.payload)).collect()
    }

    /// The retry sends what is left, the same bytes in the same order, and only of that copy.
    /// Mutations: drop the device, the message or the index from `held_frame_taken`; drop the
    /// order or the device from `held_copy`; compare ids exactly.
    #[test]
    fn the_rest_of_a_copy_is_sent_again_as_it_was() {
        let store = store();
        store.hold_copy("AA", "d1", &copy("x", 3), NOW).unwrap();
        store.hold_copy("AA", "d2", &copy("y", 2), NOW).unwrap();
        store.hold_copy("BB", "d1", &copy("z", 2), NOW).unwrap();

        store.held_frame_taken("AA", "d1", 0).unwrap();

        assert_eq!(
            held(&store, "aa", "d1", NOW),
            [(1, vec![b'x', 1]), (2, vec![b'x', 2])]
        );
        assert_eq!(held(&store, "aa", "d2", NOW).len(), 2);
        assert_eq!(held(&store, "bb", "d1", NOW).len(), 2);
        assert_eq!(store.local_message_id("x-0").unwrap().unwrap(), "aa");
        assert_eq!(store.local_message_id("Y-1").unwrap().unwrap(), "aa");
        assert_eq!(store.local_message_id("z-1").unwrap().unwrap(), "bb");
    }

    /// A DECRYPTION_ERROR makes the message be encrypted again: the retry must not go back to the
    /// copy the device could not read, and a receipt for either finds the message.
    /// Mutations: keep the earlier frames; drop its ids.
    #[test]
    fn a_message_encrypted_again_replaces_its_copy() {
        let store = store();
        store.hold_copy("m", "d", &copy("x", 3), NOW).unwrap();
        store.hold_copy("m", "d", &copy("y", 1), NOW + 1).unwrap();
        assert_eq!(held(&store, "m", "d", NOW + 1), [(0, vec![b'y', 0])]);
        for id in ["x-2", "y-0"] {
            assert_eq!(store.local_message_id(id).unwrap().unwrap(), "m");
        }
    }

    /// Half a copy held would never be whole at the other end, and an id without its frame would
    /// name a copy that does not exist. Mutation: write outside the transaction.
    #[test]
    fn a_copy_is_held_whole_or_not_at_all() {
        let store = store();
        store.hold_copy("m", "d", &copy("x", 1), NOW).unwrap();
        store
            .lock()
            .execute_batch(
                "CREATE TEMP TRIGGER refuse BEFORE INSERT ON held_frames
                 WHEN new.frame_index = 1 BEGIN SELECT RAISE(ABORT, 'full'); END;",
            )
            .unwrap();
        assert!(store.hold_copy("m", "d", &copy("y", 2), NOW).is_err());
        assert_eq!(held(&store, "m", "d", NOW), [(0, vec![b'x', 0])]);
        assert_eq!(store.local_message_id("y-0").unwrap(), None);
    }

    /// Past the age the mailbox keeps, the server may take the same bytes for a new message.
    /// Mutations: either age comparison off by one; drop the one in `held_copy`; forget nothing
    /// in `hold_copy`.
    #[test]
    fn a_copy_older_than_the_mailbox_is_not_sent_and_is_forgotten() {
        let store = store();
        store.hold_copy("old", "d", &copy("x", 1), NOW).unwrap();
        store.hold_copy("new", "d", &copy("y", 1), NOW + 1).unwrap();
        let late = NOW + MAILBOX_AGE_MS;
        assert_eq!(held(&store, "old", "d", late - 1).len(), 1);
        assert_eq!(held(&store, "old", "d", late), []);

        store.hold_copy("m", "d", &copy("z", 1), late).unwrap();
        let left: i64 = store
            .lock()
            .query_row("SELECT count(*) FROM held_frames", [], |r| r.get(0))
            .unwrap();
        assert_eq!(left, 2, "old is gone, new and m are here");
        assert_eq!(held(&store, "new", "d", late).len(), 1);
    }
}
