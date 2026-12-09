use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};

use rusqlite::{Connection, ErrorCode, OptionalExtension, Row, ToSql, params};
use zeroize::Zeroizing;

use crate::KEY_LEN;
use crate::error::{Result, StoreError};
use crate::migrations;
use crate::model::{
    CallRecord, Chat, ChatMedia, Contact, DeliveryStatus, IdentityKeyPin, IssuedInvite, KvEntry,
    MediaEntry, MediaKind, MediaOwner, Message, Note, NoteMedia, OwnProfile, PeerDevice,
    PendingChunk, PendingResend, Reaction, SearchHit, delivery,
};
use crate::observer::{Change, StoreObserver, Table};
use crate::payload;

mod history;
pub use history::{HistoryBatch, HistoryReaction};

/// Whether a write added a row or found it there already. Deliveries repeat — a stream replay, a
/// history import over live mail — and the caller decides what a repeat means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Insert {
    Inserted,
    AlreadyPresent,
}

/// One open store. `Sync`: the connection sits behind a mutex, so a client may share one `Store`
/// across threads (UniFFI hands it out as an `Arc`).
pub struct Store {
    conn: Mutex<Connection>,
    path: Option<PathBuf>,
    observer: RwLock<Option<Arc<dyn StoreObserver>>>,
}

impl Store {
    /// Open — creating if absent — the store at `path` under `key`. A store the key does not open
    /// is [`StoreError::WrongKey`], never a fresh empty store: minting one over it would orphan
    /// the account's history.
    pub fn open(path: impl AsRef<Path>, key: &[u8]) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let conn = Connection::open(&path)?;
        Self::prepare(conn, key, Some(path))
    }

    /// A store that lives only in memory, under the same encryption code path. Tests, previews.
    pub fn open_in_memory(key: &[u8]) -> Result<Self> {
        Self::prepare(Connection::open_in_memory()?, key, None)
    }

    fn prepare(conn: Connection, key: &[u8], path: Option<PathBuf>) -> Result<Self> {
        if key.len() != KEY_LEN {
            return Err(StoreError::KeyLength {
                expected: KEY_LEN,
                got: key.len(),
            });
        }
        // Raw key: `x'…'` skips SQLCipher's PBKDF2 — the key is already 256 random bits.
        let pragma = Zeroizing::new(format!("PRAGMA key = \"x'{}'\";", hex(key).as_str()));
        conn.execute_batch(&pragma)?;
        // The first read is where a wrong key shows: SQLCipher decrypts page 1 there.
        match conn.query_row("SELECT count(*) FROM sqlite_master", [], |row| {
            row.get::<_, i64>(0)
        }) {
            Ok(_) => {}
            Err(rusqlite::Error::SqliteFailure(e, _)) if e.code == ErrorCode::NotADatabase => {
                return Err(StoreError::WrongKey);
            }
            Err(e) => return Err(e.into()),
        }
        Self::configure(conn, path)
    }

    /// Everything after the key: the pragmas and the schema. Apart so a test can run it over a
    /// plain file and read what a holder of the key would read.
    ///
    /// What is deleted or overwritten leaves the disk with it. The pages are ciphertext, but under
    /// the key the platform keeps beside the file, so whoever images a phone after its first
    /// unlock holds both (2026-10-19, TODO 172). Three places would keep it:
    /// - the freed space in a page, and pages on the freelist: `secure_delete` zeroes them;
    /// - the WAL, which holds every page image written since it was last reset: a checkpoint after
    ///   each commit, and `journal_size_limit = 0` truncating the log at each reset, so nothing
    ///   older than the last commit survives in it;
    /// - the search index: FTS5 marks a deleted row and keeps its terms until a merge; its own
    ///   `secure-delete` (schema step 5) removes them at once.
    fn configure(mut conn: Connection, path: Option<PathBuf>) -> Result<Self> {
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA secure_delete = ON;
             PRAGMA journal_size_limit = 0;
             PRAGMA wal_autocheckpoint = 1;",
        )?;
        migrations::run(&mut conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            path,
            observer: RwLock::new(None),
        })
    }

    /// The schema version this build writes.
    pub fn schema_version() -> i64 {
        migrations::VERSION
    }

    pub fn set_observer(&self, observer: Option<Arc<dyn StoreObserver>>) {
        *self.observer.write().unwrap_or_else(|e| e.into_inner()) = observer;
    }

    /// Where the store's file is; `None` for one in memory.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Close the store and delete its files. The platform deletes the key; without it anything
    /// this misses is ciphertext nobody can open. On an error the connection is closed and the
    /// files that could be removed are gone; `remove_files` on `path()` tries the rest again.
    pub fn wipe(self) -> Result<()> {
        let Self { conn, path, .. } = self;
        let conn = conn.into_inner().unwrap_or_else(|e| e.into_inner());
        conn.close().map_err(|(_, e)| e)?;
        match path {
            Some(path) => Self::remove_files(&path),
            None => Ok(()),
        }
    }

    /// Delete the files of a store at `path` — the database, its WAL, its shared memory and its
    /// rollback journal. Every one is tried; the first error is reported after that, so a retry
    /// has less to do (TODO 196).
    pub fn remove_files(path: &Path) -> Result<()> {
        let mut first_error = None;
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let file = PathBuf::from(format!("{}{suffix}", path.display()));
            match std::fs::remove_file(&file) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    first_error.get_or_insert(e);
                }
            }
        }
        match first_error {
            Some(e) => Err(e.into()),
            None => Ok(()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// After the write committed and the lock is released, so an observer may read the store.
    fn notify(&self, table: Table, ids: Vec<String>) {
        if ids.is_empty() {
            return;
        }
        let observer = self
            .observer
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(observer) = observer {
            observer.on_change(Change { table, ids });
        }
    }

    // MARK: - Contacts

    /// The whole row, created or overwritten.
    pub fn upsert_contact(&self, c: &Contact) -> Result<()> {
        upsert_contact_in(&self.lock(), c)?;
        self.notify(Table::Contacts, vec![c.id.clone()]);
        Ok(())
    }

    /// The whole row, unless one with its id is held — that row is left as it is, which is what
    /// "make sure we hold a row for them" needs: a read and then an upsert would overwrite the
    /// fields another writer set between the two.
    pub fn insert_contact(&self, c: &Contact) -> Result<Insert> {
        let added = self.lock().execute(
            &format!("{CONTACT_INSERT} ON CONFLICT(id) DO NOTHING"),
            contact_params(c).as_slice(),
        )?;
        if added > 0 {
            self.notify(Table::Contacts, vec![c.id.clone()]);
            Ok(Insert::Inserted)
        } else {
            Ok(Insert::AlreadyPresent)
        }
    }

    /// Every field of the row `c.id` set to `c`'s, for a merge the caller already decided (a
    /// history import's); `false` when there is no such row — a row deleted meanwhile stays
    /// deleted, where an upsert would bring it back.
    pub fn replace_contact(&self, c: &Contact) -> Result<bool> {
        let values = contact_params(c);
        self.update_contact(
            &c.id,
            "username = ?2, display_name = ?3, local_alias = ?4, avatar = ?5,
             known_identity_key = ?6, account_address = ?7, is_contact = ?8, is_blocked = ?9,
             is_sharing_with_me = ?10, am_i_sharing_with = ?11, shared_with_me_at = ?12,
             added_at = ?13, kt_status = ?14, security_notice = ?15, profile_edited_at_ms = ?16,
             pending_avatar_ref = ?17, pending_avatar_since = ?18",
            &values,
        )
    }

    pub fn contact(&self, id: &str) -> Result<Option<Contact>> {
        Ok(self
            .lock()
            .query_row(
                &format!("SELECT {CONTACT_COLUMNS} FROM contacts WHERE id = ?1"),
                [id],
                contact_row,
            )
            .optional()?)
    }

    /// People marked as contacts, by the name shown for them.
    pub fn contacts(&self) -> Result<Vec<Contact>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT {CONTACT_COLUMNS} FROM contacts WHERE is_contact = 1
             ORDER BY COALESCE(local_alias, display_name) COLLATE NOCASE, id"
        ))?;
        let rows = stmt
            .query_map([], contact_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Removes the contact and everything of it: its chats and their messages (the foreign-key
    /// cascade), the reactions on those messages, its calls, its devices, the chunks of its
    /// messages still being reassembled and the resends queued to it. Each table is announced as
    /// a direct delete would be. `false` when there was no such row. What stays: the dedup ids
    /// in `processed_messages` and the server ids in `server_message_ids` — opaque ids pruned by
    /// age, and the reason a redelivered copy is still a duplicate. Until 2026-10-20 only the
    /// contact row went, and only the contact was announced (TODO 196).
    pub fn delete_contact(&self, id: &str) -> Result<bool> {
        let (removed, chats, messages, calls, devices) = {
            let mut conn = self.lock();
            let tx = conn.transaction()?;
            let chats = ids_where(&tx, "SELECT id FROM chats WHERE peer_id = ?1", [id])?;
            let mut messages = Vec::new();
            for chat in &chats {
                messages.extend(ids_where(
                    &tx,
                    "SELECT id FROM messages WHERE chat_id = ?1",
                    [chat.as_str()],
                )?);
            }
            let calls = ids_where(&tx, "SELECT id FROM calls WHERE peer_user_id = ?1", [id])?;
            let devices = ids_where(
                &tx,
                "SELECT device_id FROM peer_devices WHERE account_id = ?1",
                [id],
            )?;
            let removed = tx.execute("DELETE FROM contacts WHERE id = ?1", [id])?;
            delete_reactions_on(&tx, &messages)?;
            tx.execute("DELETE FROM calls WHERE peer_user_id = ?1", [id])?;
            tx.execute("DELETE FROM pending_resends WHERE account_id = ?1", [id])?;
            // Chunks are keyed by the sending device; the account id is accepted too, for a
            // client that keys them that way.
            tx.execute("DELETE FROM pending_chunks WHERE sender_id = ?1", [id])?;
            for device in &devices {
                tx.execute(
                    "DELETE FROM pending_chunks WHERE sender_id = ?1",
                    [device.as_str()],
                )?;
            }
            tx.execute("DELETE FROM peer_devices WHERE account_id = ?1", [id])?;
            tx.commit()?;
            (removed, chats, messages, calls, devices)
        };
        if removed > 0 {
            self.notify(Table::Contacts, vec![id.to_string()]);
            self.notify(Table::Chats, chats);
            self.notify(Table::Messages, messages);
            self.notify(Table::Calls, calls);
            self.notify(Table::PeerDevices, devices);
        }
        Ok(removed > 0)
    }

    /// Every row, contacts or not (a peer we hold a key for, a blocked stranger), by id. A row
    /// for our own account, which a client may hold, is left out when `except_account` names it.
    pub fn every_contact(&self, except_account: Option<&str>) -> Result<Vec<Contact>> {
        self.contacts_where("id IS NOT ?1", [except_account])
    }

    /// The people we share our profile with, by id; our own account left out as above.
    pub fn sharing_with(&self, except_account: Option<&str>) -> Result<Vec<String>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id FROM contacts WHERE am_i_sharing_with = 1 AND id IS NOT ?1 ORDER BY id",
        )?;
        let ids = stmt
            .query_map([except_account], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(ids)
    }

    /// Rows with an avatar announced and not yet downloaded, by id.
    pub fn contacts_with_pending_avatar(&self) -> Result<Vec<Contact>> {
        self.contacts_where("pending_avatar_ref IS NOT NULL", [])
    }

    /// Every pinned identity key, by contact id. An empty key pins nothing: it would derive a
    /// device id of its own and answer for it.
    pub fn identity_key_pins(&self) -> Result<Vec<IdentityKeyPin>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, known_identity_key FROM contacts
             WHERE length(known_identity_key) > 0 ORDER BY id",
        )?;
        let pins = stmt
            .query_map([], |row| {
                Ok(IdentityKeyPin {
                    contact_id: row.get(0)?,
                    key: row.get(1)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(pins)
    }

    // Each write below changes the named fields of one existing row and nothing else, in one
    // statement, so two writers of different fields never undo each other — which a read, a
    // change and an `upsert_contact` of the whole row would. `false`: no such row.

    /// A contact from now on; `added_at` is kept if it was set.
    pub fn mark_contact(&self, id: &str, added_at: i64) -> Result<bool> {
        self.update_contact(
            id,
            "is_contact = 1, added_at = COALESCE(added_at, ?1)",
            &[&added_at],
        )
    }

    pub fn set_contact_blocked(&self, id: &str, blocked: bool) -> Result<bool> {
        self.update_contact(id, "is_blocked = ?1", &[&blocked])
    }

    /// The name we gave them; `None` shows theirs again.
    pub fn set_contact_alias(&self, id: &str, alias: Option<&str>) -> Result<bool> {
        self.update_contact(id, "local_alias = ?1", &[&alias])
    }

    /// Whether we share our profile with them.
    pub fn set_sharing_with(&self, id: &str, sharing: bool) -> Result<bool> {
        self.update_contact(id, "am_i_sharing_with = ?1", &[&sharing])
    }

    pub fn set_identity_key(&self, id: &str, key: Option<&[u8]>) -> Result<bool> {
        self.update_contact(id, "known_identity_key = ?1", &[&key])
    }

    pub fn set_kt_status(&self, id: &str, status: i16) -> Result<bool> {
        self.update_contact(id, "kt_status = ?1", &[&status])
    }

    pub fn set_account_address(&self, id: &str, address: Option<&[u8]>) -> Result<bool> {
        self.update_contact(id, "account_address = ?1", &[&address])
    }

    pub fn set_security_notice(&self, id: &str, notice: i16) -> Result<bool> {
        self.update_contact(id, "security_notice = ?1", &[&notice])
    }

    /// The names the server knows them by, as the client resolved them.
    pub fn set_contact_names(&self, id: &str, username: &str, display_name: &str) -> Result<bool> {
        self.update_contact(
            id,
            "username = ?1, display_name = ?2",
            &[&username, &display_name],
        )
    }

    /// A profile they shared with us. Which name and times to write is the client's decision —
    /// whether this edit is newer, whether the name is a generated one.
    pub fn apply_shared_profile(
        &self,
        id: &str,
        display_name: &str,
        shared_with_me_at: i64,
        profile_edited_at_ms: i64,
    ) -> Result<bool> {
        self.update_contact(
            id,
            "is_sharing_with_me = 1, display_name = ?1, shared_with_me_at = ?2,
             profile_edited_at_ms = ?3",
            &[&display_name, &shared_with_me_at, &profile_edited_at_ms],
        )
    }

    /// The avatar, and the one still to download — set together, since a downloaded avatar ends
    /// the wait for it and an announced one replaces what was shown.
    pub fn set_contact_avatar(
        &self,
        id: &str,
        avatar: Option<&[u8]>,
        pending_ref: Option<&[u8]>,
        pending_since: Option<i64>,
    ) -> Result<bool> {
        self.update_contact(
            id,
            "avatar = ?1, pending_avatar_ref = ?2, pending_avatar_since = ?3",
            &[&avatar, &pending_ref, &pending_since],
        )
    }

    /// An avatar announced: the one to download and since when. The avatar shown stays until
    /// the download replaces it.
    pub fn set_pending_avatar(&self, id: &str, pending_ref: &[u8], since: i64) -> Result<bool> {
        self.update_contact(
            id,
            "pending_avatar_ref = ?1, pending_avatar_since = ?2",
            &[&pending_ref, &since],
        )
    }

    /// The avatar alone; an announced one still waiting keeps waiting.
    pub fn set_contact_avatar_keeping_pending(
        &self,
        id: &str,
        avatar: Option<&[u8]>,
    ) -> Result<bool> {
        self.update_contact(id, "avatar = ?1", &[&avatar])
    }

    /// The download of `expected_ref` finished: it becomes the avatar and the wait ends — unless
    /// a newer profile announced another one meanwhile, and then nothing changes (false). One
    /// statement, so no write can fall between the check and the change.
    pub fn complete_pending_avatar(
        &self,
        id: &str,
        expected_ref: &[u8],
        avatar: &[u8],
    ) -> Result<bool> {
        self.update_contact_if(
            id,
            "avatar = ?1, pending_avatar_ref = NULL, pending_avatar_since = NULL",
            "pending_avatar_ref = ?2",
            &[&avatar, &expected_ref],
        )
    }

    /// The wait for `expected_ref` ends without it (gone from the media store, expired); the
    /// avatar shown stays. False, and nothing changes, when another one is announced by now.
    pub fn drop_pending_avatar(&self, id: &str, expected_ref: &[u8]) -> Result<bool> {
        self.update_contact_if(
            id,
            "pending_avatar_ref = NULL, pending_avatar_since = NULL",
            "pending_avatar_ref = ?1",
            &[&expected_ref],
        )
    }

    fn update_contact(&self, id: &str, set: &str, values: &[&dyn ToSql]) -> Result<bool> {
        self.update_contact_if(id, set, "1", values)
    }

    /// `set` on the row `id` when `condition` also holds; both use the placeholders of `values`.
    fn update_contact_if(
        &self,
        id: &str,
        set: &str,
        condition: &str,
        values: &[&dyn ToSql],
    ) -> Result<bool> {
        let mut args = values.to_vec();
        args.push(&id);
        let sql = format!(
            "UPDATE contacts SET {set} WHERE id = ?{} AND ({condition})",
            args.len()
        );
        let changed = self.lock().execute(&sql, args.as_slice())? > 0;
        if changed {
            self.notify(Table::Contacts, vec![id.to_string()]);
        }
        Ok(changed)
    }

    fn contacts_where<P: rusqlite::Params>(&self, filter: &str, args: P) -> Result<Vec<Contact>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT {CONTACT_COLUMNS} FROM contacts WHERE {filter} ORDER BY id"
        ))?;
        let rows = stmt
            .query_map(args, contact_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    // MARK: - Own profile

    pub fn own_profile(&self) -> Result<Option<OwnProfile>> {
        Ok(self
            .lock()
            .query_row(
                "SELECT account_id, username, display_name, avatar, profile_edited_at_ms
                 FROM own_profile WHERE one = 1",
                [],
                |row| {
                    Ok(OwnProfile {
                        account_id: row.get(0)?,
                        username: row.get(1)?,
                        display_name: row.get(2)?,
                        avatar: row.get(3)?,
                        profile_edited_at_ms: row.get(4)?,
                    })
                },
            )
            .optional()?)
    }

    /// Replaces our profile — there is one.
    pub fn set_own_profile(&self, p: &OwnProfile) -> Result<()> {
        self.lock().execute(
            "INSERT INTO own_profile (one, account_id, username, display_name, avatar,
                 profile_edited_at_ms)
             VALUES (1, ?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(one) DO UPDATE SET
                 account_id = excluded.account_id, username = excluded.username,
                 display_name = excluded.display_name, avatar = excluded.avatar,
                 profile_edited_at_ms = excluded.profile_edited_at_ms",
            params![
                p.account_id,
                p.username,
                p.display_name,
                p.avatar,
                p.profile_edited_at_ms
            ],
        )?;
        self.notify(Table::OwnProfile, vec![p.account_id.clone()]);
        Ok(())
    }

    // MARK: - Chats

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

    pub fn set_chat_pinned(&self, id: &str, pinned: bool) -> Result<bool> {
        self.update_chat(id, "is_pinned = ?1", "", &[&pinned])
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

    // MARK: - Messages

    /// Add a message unless one with its id is there. `search_text` — what the message says, as
    /// the client extracted it from the body — goes into the full-text index; `None` for bodies
    /// with nothing to find (media, control).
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
    /// decrypt — and `Keep` is the branch that protects `DELIVERED`. `None` when there is no
    /// such message.
    pub fn apply_session_archive(
        &self,
        id: &str,
        max_retries: i16,
    ) -> Result<Option<delivery::ArchiveOutcome>> {
        let (outcome, changed) = {
            let mut conn = self.lock();
            let tx = conn.transaction()?;
            let Some((status, retry_count)) = tx
                .query_row(
                    "SELECT delivery_status, retry_count FROM messages WHERE id = ?1",
                    [id],
                    |row| Ok((row.get::<_, DeliveryStatus>(0)?, row.get::<_, i16>(1)?)),
                )
                .optional()?
            else {
                return Ok(None);
            };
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
    /// `retry_ceiling`; in one chat, or in every chat for `None`. Transcript order.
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

    /// Our messages in `status`, every chat, transcript order. A launch fails the `SENDING`
    /// ones no send of this process owns; the store cannot know which those are.
    pub fn own_messages_in_status(
        &self,
        status: DeliveryStatus,
        limit: u32,
    ) -> Result<Vec<Message>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT {MESSAGE_COLUMNS} FROM messages
             WHERE is_sent_by_me = 1 AND delivery_status = ?1
             ORDER BY order_key, id LIMIT ?2"
        ))?;
        let rows = stmt
            .query_map(params![status, limit], message_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// How many messages a chat holds — the activity a contact is ranked by.
    pub fn chat_message_count(&self, chat_id: &str) -> Result<u64> {
        Ok(self.lock().query_row(
            "SELECT COUNT(*) FROM messages WHERE chat_id = ?1",
            [chat_id],
            |row| row.get(0),
        )?)
    }

    pub fn message_count(&self) -> Result<u64> {
        Ok(self
            .lock()
            .query_row("SELECT COUNT(*) FROM messages", [], |row| row.get(0))?)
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

    /// Messages whose text contains `query`, newest first. The query is matched as one phrase,
    /// never parsed as FTS syntax — a user's quote or `OR` is text, not an operator. Fewer than
    /// three characters find nothing (trigram index).
    pub fn search(&self, query: &str, limit: u32) -> Result<Vec<SearchHit>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT m.id, m.chat_id, m.timestamp FROM message_search s
             JOIN messages m ON m.rowid = s.rowid
             WHERE message_search MATCH ?1
             ORDER BY m.timestamp DESC LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![phrase(query), limit], |row| {
                Ok(SearchHit {
                    message_id: row.get(0)?,
                    chat_id: row.get(1)?,
                    timestamp: row.get(2)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    // MARK: - Media index (vault todo 327)

    /// The media `message_id` holds, replacing what was indexed for it, and the message marked
    /// indexed — with no entries too, so it is not asked for again. False when there is no such
    /// message. The client calls this after `insert_message` / `set_message_body`, and for the
    /// ids `unindexed_media_messages` returns.
    pub fn set_message_media(&self, message_id: &str, entries: &[MediaEntry]) -> Result<bool> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let exists = tx
            .query_row("SELECT 1 FROM messages WHERE id = ?1", [message_id], |_| {
                Ok(())
            })
            .optional()?
            .is_some();
        if !exists {
            return Ok(false);
        }
        tx.execute("DELETE FROM media WHERE message_id = ?1", [message_id])?;
        for e in entries {
            tx.execute(
                "INSERT OR REPLACE INTO media (message_id, item, media_id, kind, byte_size)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![message_id, e.item, e.media_id, e.kind.code(), e.byte_size],
            )?;
        }
        tx.execute(
            "INSERT OR IGNORE INTO media_indexed (message_id) VALUES (?1)",
            [message_id],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Up to `limit` messages that may hold media and are not indexed yet, oldest first: the rows a
    /// build before the index wrote, and any a crash caught between the insert and the index.
    /// Media is stored under two CTM1 kinds — `MEDIA_ALBUM` (an album iOS sends) and
    /// `MESSAGE_CONTENT` (whatever arrives, and all Android writes: an album, a voice note, or a
    /// text) — and only the client reads what is inside, so both are listed; a text comes back
    /// once and is indexed with no entries.
    pub fn unindexed_media_messages(&self, limit: u32) -> Result<Vec<String>> {
        let prefix =
            |kind: u8| -> Vec<u8> { payload::MAGIC.iter().copied().chain([kind]).collect() };
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT m.id FROM messages m
             WHERE substr(m.body, 1, 5) IN (?1, ?2)
               AND NOT EXISTS (SELECT 1 FROM media_indexed i WHERE i.message_id = m.id)
             ORDER BY m.rowid LIMIT ?3",
        )?;
        let ids = stmt
            .query_map(
                params![
                    prefix(payload::kind::MEDIA_ALBUM),
                    prefix(payload::kind::MESSAGE_CONTENT),
                    limit
                ],
                |row| row.get(0),
            )?
            .collect::<rusqlite::Result<Vec<String>>>()?;
        Ok(ids)
    }

    /// A page of a chat's media of `kinds` (all kinds when empty), newest first. `before` is the
    /// last item of the previous page — `(order_key, message_id, item)` — so an album cut by
    /// `limit` continues where it stopped.
    pub fn chat_media(
        &self,
        chat_id: &str,
        kinds: &[MediaKind],
        before: Option<(&str, &str, u32)>,
        limit: u32,
    ) -> Result<Vec<ChatMedia>> {
        let kind_filter = if kinds.is_empty() {
            String::new()
        } else {
            let codes: Vec<String> = kinds.iter().map(|k| k.code().to_string()).collect();
            format!("AND d.kind IN ({})", codes.join(","))
        };
        let (key, id, item) = match before {
            Some((k, i, n)) => (Some(k), Some(i), Some(n)),
            None => (None, None, None),
        };
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT m.id, d.item, d.media_id, d.kind, d.byte_size, m.timestamp, m.is_sent_by_me,
                    m.order_key
             FROM messages m JOIN media d ON d.message_id = m.id
             WHERE m.chat_id = ?1 {kind_filter}
               AND (?2 IS NULL OR (m.order_key, m.id, d.item) < (?2, ?3, ?4))
             ORDER BY m.order_key DESC, m.id DESC, d.item DESC LIMIT ?5"
        ))?;
        let rows = stmt
            .query_map(params![chat_id, key, id, item, limit], chat_media_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows.into_iter().flatten().collect())
    }

    /// Every media item of a chat in a message older than `before_timestamp` (the messages'
    /// own unit): what "remove this chat's media older than …" removes from the device.
    pub fn chat_media_older_than(
        &self,
        chat_id: &str,
        before_timestamp: i64,
    ) -> Result<Vec<ChatMedia>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT m.id, d.item, d.media_id, d.kind, d.byte_size, m.timestamp, m.is_sent_by_me,
                    m.order_key
             FROM messages m JOIN media d ON d.message_id = m.id
             WHERE m.chat_id = ?1 AND m.timestamp < ?2
             ORDER BY m.order_key, m.id, d.item",
        )?;
        let rows = stmt
            .query_map(params![chat_id, before_timestamp], chat_media_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows.into_iter().flatten().collect())
    }

    /// Which chat and message hold each of `media_ids` — how the client turns the files it
    /// measured on disk into space per chat. Ids nobody holds are left out; an id two messages
    /// share (a forward) is listed for each.
    pub fn media_owners(&self, media_ids: &[String]) -> Result<Vec<MediaOwner>> {
        let conn = self.lock();
        let mut owners = Vec::new();
        for chunk in media_ids.chunks(500) {
            let marks = vec!["?"; chunk.len()].join(",");
            let mut stmt = conn.prepare(&format!(
                "SELECT d.media_id, m.chat_id, m.id
                 FROM media d JOIN messages m ON m.id = d.message_id
                 WHERE d.media_id IN ({marks})
                 ORDER BY d.media_id, m.chat_id, m.id"
            ))?;
            let rows = stmt
                .query_map(rusqlite::params_from_iter(chunk.iter()), |row| {
                    Ok(MediaOwner {
                        media_id: row.get(0)?,
                        chat_id: row.get(1)?,
                        message_id: row.get(2)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            owners.extend(rows);
        }
        Ok(owners)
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

    // MARK: - Notes (vault todo 279)

    /// A new note with what it says (`search_text`, `None` for nothing to find) and the files it
    /// holds. `AlreadyPresent` changes nothing: a move that runs again adds nothing twice.
    pub fn insert_note(
        &self,
        n: &Note,
        search_text: Option<&str>,
        media: &[MediaEntry],
    ) -> Result<Insert> {
        {
            let mut conn = self.lock();
            let tx = conn.transaction()?;
            let added = tx.execute(
                "INSERT INTO notes (id, body, created_at, edited_at, is_pinned, source_name,
                                    source_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) ON CONFLICT(id) DO NOTHING",
                params![
                    n.id,
                    n.body,
                    n.created_at,
                    n.edited_at,
                    n.is_pinned,
                    n.source_name,
                    n.source_at
                ],
            )?;
            if added == 0 {
                return Ok(Insert::AlreadyPresent);
            }
            write_note_parts(&tx, &n.id, search_text, media)?;
            tx.commit()?;
        }
        self.notify(Table::Notes, vec![n.id.clone()]);
        Ok(Insert::Inserted)
    }

    /// What a note says and holds now. Returns the media ids no note holds any more — the files
    /// the client may delete — or `None` when there is no such note. Its time of creation, its
    /// pin and its source stay.
    pub fn edit_note(
        &self,
        id: &str,
        body: &[u8],
        search_text: Option<&str>,
        media: &[MediaEntry],
        edited_at: i64,
    ) -> Result<Option<Vec<String>>> {
        let released = {
            let mut conn = self.lock();
            let tx = conn.transaction()?;
            let held = note_media_ids(&tx, id)?;
            let changed = tx.execute(
                "UPDATE notes SET body = ?2, edited_at = ?3 WHERE id = ?1",
                params![id, body, edited_at],
            )?;
            if changed == 0 {
                return Ok(None);
            }
            write_note_parts(&tx, id, search_text, media)?;
            let released = held_by_no_note(&tx, held)?;
            tx.commit()?;
            released
        };
        self.notify(Table::Notes, vec![id.to_string()]);
        Ok(Some(released))
    }

    /// False when there is no such note.
    pub fn set_note_pinned(&self, id: &str, pinned: bool) -> Result<bool> {
        let changed = self.lock().execute(
            "UPDATE notes SET is_pinned = ?2 WHERE id = ?1",
            params![id, pinned],
        )? > 0;
        if changed {
            self.notify(Table::Notes, vec![id.to_string()]);
        }
        Ok(changed)
    }

    /// Deletes notes in one transaction. Returns the media ids no note holds any more.
    pub fn delete_notes(&self, ids: &[String]) -> Result<Vec<String>> {
        let (deleted, released) = {
            let mut conn = self.lock();
            let tx = conn.transaction()?;
            let mut held = Vec::new();
            let mut deleted = Vec::new();
            for id in ids {
                let media = note_media_ids(&tx, id)?;
                if tx.execute("DELETE FROM notes WHERE id = ?1", [id])? > 0 {
                    held.extend(media);
                    deleted.push(id.clone());
                }
            }
            let released = held_by_no_note(&tx, held)?;
            tx.commit()?;
            (deleted, released)
        };
        self.notify(Table::Notes, deleted);
        Ok(released)
    }

    pub fn note(&self, id: &str) -> Result<Option<Note>> {
        Ok(self
            .lock()
            .query_row(
                &format!("SELECT {NOTE_COLUMNS} FROM notes n WHERE n.id = ?1"),
                [id],
                note_row,
            )
            .optional()?)
    }

    /// A page of notes: pinned first, each part newest first. `before` is the last note of the
    /// previous page — `(is_pinned, created_at, id)`.
    pub fn notes(&self, before: Option<(bool, i64, &str)>, limit: u32) -> Result<Vec<Note>> {
        let (pinned, at, id) = match before {
            Some((p, t, i)) => (Some(p), Some(t), Some(i)),
            None => (None, None, None),
        };
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT {NOTE_COLUMNS} FROM notes n
             WHERE ?1 IS NULL OR (n.is_pinned, n.created_at, n.id) < (?1, ?2, ?3)
             ORDER BY n.is_pinned DESC, n.created_at DESC, n.id DESC LIMIT ?4"
        ))?;
        let rows = stmt
            .query_map(params![pinned, at, id, limit], note_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Notes whose text contains `query`, in the list's order; matched as `search` matches
    /// messages, so fewer than three characters find nothing.
    pub fn search_notes(&self, query: &str, limit: u32) -> Result<Vec<Note>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT {NOTE_COLUMNS} FROM note_search s JOIN notes n ON n.rowid = s.rowid
             WHERE note_search MATCH ?1
             ORDER BY n.is_pinned DESC, n.created_at DESC, n.id DESC LIMIT ?2"
        ))?;
        let rows = stmt
            .query_map(params![phrase(query), limit], note_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Every file notes hold: what a cache limit must leave alone, and the space notes take.
    pub fn notes_media(&self) -> Result<Vec<NoteMedia>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT note_id, item, media_id, kind, byte_size FROM note_media
             ORDER BY note_id, item",
        )?;
        let rows = stmt
            .query_map([], note_media_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows.into_iter().flatten().collect())
    }

    // MARK: - Reactions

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

    // MARK: - Calls

    pub fn upsert_call(&self, c: &CallRecord) -> Result<()> {
        self.lock().execute(
            &format!(
                "{CALL_INSERT} ON CONFLICT(id) DO UPDATE SET
                 peer_user_id = excluded.peer_user_id, peer_name = excluded.peer_name,
                 direction = excluded.direction, status = excluded.status,
                 started_at = excluded.started_at, ended_at = excluded.ended_at,
                 duration_seconds = excluded.duration_seconds"
            ),
            call_params(c).as_slice(),
        )?;
        self.notify(Table::Calls, vec![c.id.clone()]);
        Ok(())
    }

    /// Removes one entry from the call log; false: no such row.
    pub fn delete_call(&self, id: &str) -> Result<bool> {
        let removed = self
            .lock()
            .execute("DELETE FROM calls WHERE id = ?1", [id])?;
        if removed > 0 {
            self.notify(Table::Calls, vec![id.to_string()]);
        }
        Ok(removed > 0)
    }

    /// Empties the call log; how many entries it held. The observer is told the ids removed, once,
    /// and nothing when the log was already empty.
    pub fn delete_all_calls(&self) -> Result<u32> {
        let mut ids = {
            let conn = self.lock();
            let mut stmt = conn.prepare("DELETE FROM calls RETURNING id")?;
            stmt.query_map([], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        let removed = ids.len() as u32;
        ids.sort();
        self.notify(Table::Calls, ids);
        Ok(removed)
    }

    /// The call log, newest first.
    pub fn calls(&self, limit: u32) -> Result<Vec<CallRecord>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, peer_user_id, peer_name, direction, status, started_at, ended_at, duration_seconds
             FROM calls ORDER BY started_at IS NULL, started_at DESC, id LIMIT ?1",
        )?;
        let rows = stmt
            .query_map([limit], |row| {
                Ok(CallRecord {
                    id: row.get(0)?,
                    peer_user_id: row.get(1)?,
                    peer_name: row.get(2)?,
                    direction: row.get(3)?,
                    status: row.get(4)?,
                    started_at: row.get(5)?,
                    ended_at: row.get(6)?,
                    duration_seconds: row.get(7)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    // MARK: - Peer devices

    /// Record a device of an account. An id already known keeps its first account: a server that
    /// later names another account for the same device is not believed (iOS
    /// `SessionAddressing.recordDevices`, "PEER_DEVICE_REHOMED").
    pub fn record_peer_device(&self, d: &PeerDevice) -> Result<Insert> {
        let added = self.lock().execute(
            "INSERT OR IGNORE INTO peer_devices (device_id, account_id, identity_key, first_seen_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![d.device_id, d.account_id, d.identity_key, d.first_seen_at],
        )?;
        if added > 0 {
            self.notify(Table::PeerDevices, vec![d.device_id.clone()]);
            Ok(Insert::Inserted)
        } else {
            Ok(Insert::AlreadyPresent)
        }
    }

    /// An account's devices, oldest first. The device a single-device peer has always had stays
    /// first, and the order is the same on every run: devices recorded from one bundle answer
    /// share a millisecond, so `device_id` breaks the tie rather than the table's row order.
    pub fn peer_devices(&self, account_id: &str) -> Result<Vec<PeerDevice>> {
        self.select_peer_devices(
            "WHERE account_id = ?1 ORDER BY first_seen_at, device_id",
            [account_id],
        )
    }

    /// One device by id, whichever account it was recorded for.
    pub fn peer_device(&self, device_id: &str) -> Result<Option<PeerDevice>> {
        Ok(self
            .select_peer_devices("WHERE device_id = ?1", [device_id])?
            .pop())
    }

    /// Every recorded device of every account, in the per-account order above.
    pub fn all_peer_devices(&self) -> Result<Vec<PeerDevice>> {
        self.select_peer_devices("ORDER BY account_id, first_seen_at, device_id", [])
    }

    fn select_peer_devices<P: rusqlite::Params>(
        &self,
        clause: &str,
        params: P,
    ) -> Result<Vec<PeerDevice>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT device_id, account_id, identity_key, first_seen_at FROM peer_devices {clause}"
        ))?;
        let rows = stmt
            .query_map(params, |row| {
                Ok(PeerDevice {
                    device_id: row.get(0)?,
                    account_id: row.get(1)?,
                    identity_key: row.get(2)?,
                    first_seen_at: row.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Forget an account's devices the server no longer lists. An empty `active` forgets nothing:
    /// it cannot be told from a server that does not send the list (iOS `reconcileDevices`).
    pub fn retain_peer_devices(&self, account_id: &str, active: &[String]) -> Result<Vec<String>> {
        if active.is_empty() {
            return Ok(Vec::new());
        }
        let removed = {
            let mut conn = self.lock();
            let tx = conn.transaction()?;
            let stale: Vec<String> = {
                let mut stmt =
                    tx.prepare("SELECT device_id FROM peer_devices WHERE account_id = ?1")?;
                stmt.query_map([account_id], |row| row.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?
                    .into_iter()
                    .filter(|id| !active.contains(id))
                    .collect()
            };
            for id in &stale {
                tx.execute("DELETE FROM peer_devices WHERE device_id = ?1", [id])?;
            }
            tx.commit()?;
            stale
        };
        self.notify(Table::PeerDevices, removed.clone());
        Ok(removed)
    }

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
        self.lock().execute(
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

    // MARK: - Pending chunks

    /// Keep a decrypted chunk. A redelivered chunk keeps the copy already held. Returns whether
    /// it was new.
    pub fn add_pending_chunk(&self, chunk: &PendingChunk) -> Result<bool> {
        Ok(self.lock().execute(
            "INSERT OR IGNORE INTO pending_chunks (sender_id, message_id, chunk_index,
                total_chunks, plaintext_length, content_type, payload, envelope_id, received_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                chunk.sender_id,
                chunk.message_id,
                chunk.chunk_index,
                chunk.total_chunks,
                chunk.plaintext_length,
                chunk.content_type,
                chunk.payload,
                chunk.envelope_id,
                chunk.received_at
            ],
        )? == 1)
    }

    /// The chunks held of one sender's message, by index.
    pub fn pending_chunks(&self, sender_id: &str, message_id: &str) -> Result<Vec<PendingChunk>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT {PENDING_CHUNK_COLUMNS} FROM pending_chunks
             WHERE sender_id = ?1 AND message_id = ?2 ORDER BY chunk_index"
        ))?;
        let rows = stmt
            .query_map([sender_id, message_id], pending_chunk_row)?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    /// How many chunks of one sender's message are held — whether it is complete, without
    /// reading the payloads.
    pub fn pending_chunk_count(&self, sender_id: &str, message_id: &str) -> Result<u32> {
        Ok(self.lock().query_row(
            "SELECT COUNT(*) FROM pending_chunks WHERE sender_id = ?1 AND message_id = ?2",
            [sender_id, message_id],
            |row| row.get(0),
        )?)
    }

    /// Every message with chunks held, as (sender, message) — to resume or expire at launch.
    pub fn pending_chunk_messages(&self) -> Result<Vec<(String, String)>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT sender_id, message_id FROM pending_chunks
             GROUP BY sender_id, message_id ORDER BY MIN(received_at), sender_id, message_id",
        )?;
        let rows = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    /// Drop one sender's message — assembled, or given up on.
    pub fn delete_pending_chunks(&self, sender_id: &str, message_id: &str) -> Result<()> {
        self.lock().execute(
            "DELETE FROM pending_chunks WHERE sender_id = ?1 AND message_id = ?2",
            [sender_id, message_id],
        )?;
        Ok(())
    }

    /// Forget chunks received before `cutoff` (ms); returns how many.
    pub fn forget_pending_chunks_before(&self, cutoff: i64) -> Result<u64> {
        Ok(self.lock().execute(
            "DELETE FROM pending_chunks WHERE received_at < ?1",
            [cutoff],
        )? as u64)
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

    // MARK: - Issued invites

    /// Record a minted invite, or replace the row of its `jti`.
    pub fn record_issued_invite(&self, invite: &IssuedInvite) -> Result<()> {
        self.lock().execute(
            "INSERT INTO issued_invites (jti, kind, issued_at, ttl_seconds, sitting)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(jti) DO UPDATE SET kind = excluded.kind, issued_at = excluded.issued_at,
                ttl_seconds = excluded.ttl_seconds, sitting = excluded.sitting",
            params![
                invite.jti,
                invite.kind,
                invite.issued_at,
                invite.ttl_seconds,
                invite.sitting
            ],
        )?;
        self.notify(Table::IssuedInvites, vec![invite.jti.clone()]);
        Ok(())
    }

    /// Every invite held, newest first.
    pub fn issued_invites(&self) -> Result<Vec<IssuedInvite>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT jti, kind, issued_at, ttl_seconds, sitting FROM issued_invites
             ORDER BY issued_at DESC, jti",
        )?;
        let rows = stmt
            .query_map([], |row| {
                Ok(IssuedInvite {
                    jti: row.get(0)?,
                    kind: row.get(1)?,
                    issued_at: row.get(2)?,
                    ttl_seconds: row.get(3)?,
                    sitting: row.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    /// Forget invites — revoked, or past their life.
    pub fn delete_issued_invites(&self, jtis: &[String]) -> Result<()> {
        let removed = {
            let mut conn = self.lock();
            let tx = conn.transaction()?;
            let mut removed = Vec::new();
            for jti in jtis {
                if tx.execute("DELETE FROM issued_invites WHERE jti = ?1", [jti])? == 1 {
                    removed.push(jti.clone());
                }
            }
            tx.commit()?;
            removed
        };
        self.notify(Table::IssuedInvites, removed);
        Ok(())
    }

    // MARK: - Small state

    pub fn put(&self, key: &str, value: &[u8]) -> Result<()> {
        self.lock().execute(
            "INSERT INTO kv (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        Ok(self
            .lock()
            .query_row("SELECT value FROM kv WHERE key = ?1", [key], |row| {
                row.get(0)
            })
            .optional()?)
    }

    pub fn remove(&self, key: &str) -> Result<()> {
        self.lock()
            .execute("DELETE FROM kv WHERE key = ?1", [key])?;
        Ok(())
    }

    /// Every entry whose key starts with `prefix`, by key — a family of values kept under one
    /// prefix (`session:<slot>`), read at launch. Compared bytewise: no pattern characters.
    pub fn entries_with_prefix(&self, prefix: &str) -> Result<Vec<KvEntry>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT key, value FROM kv WHERE substr(key, 1, length(?1)) = ?1 ORDER BY key",
        )?;
        let rows = stmt
            .query_map([prefix], |row| {
                Ok(KvEntry {
                    key: row.get(0)?,
                    value: row.get(1)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }
}

// MARK: - Rows

const PENDING_CHUNK_COLUMNS: &str = "sender_id, message_id, chunk_index, total_chunks,
    plaintext_length, content_type, payload, envelope_id, received_at";

fn pending_chunk_row(row: &Row<'_>) -> rusqlite::Result<PendingChunk> {
    Ok(PendingChunk {
        sender_id: row.get(0)?,
        message_id: row.get(1)?,
        chunk_index: row.get(2)?,
        total_chunks: row.get(3)?,
        plaintext_length: row.get(4)?,
        content_type: row.get(5)?,
        payload: row.get(6)?,
        envelope_id: row.get(7)?,
        received_at: row.get(8)?,
    })
}

const CONTACT_COLUMNS: &str = "id, username, display_name, local_alias, avatar,
    known_identity_key, account_address, is_contact, is_blocked, is_sharing_with_me,
    am_i_sharing_with, shared_with_me_at, added_at, kt_status, security_notice,
    profile_edited_at_ms, pending_avatar_ref, pending_avatar_since";

/// One message and its search text, unless a message with its id is held; whether it was added.
fn insert_message_in(
    tx: &rusqlite::Transaction<'_>,
    m: &Message,
    search_text: Option<&str>,
) -> rusqlite::Result<bool> {
    let added = tx.execute(
        &format!(
            "INSERT OR IGNORE INTO messages ({MESSAGE_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)"
        ),
        params![
            m.id, m.chat_id, m.from_user_id, m.to_user_id, m.is_sent_by_me, m.timestamp,
            m.order_key, m.body, m.content_type, m.delivery_status, m.retry_count,
            m.suite_id, m.is_edited, m.edited_at, m.reply_to_message_id,
            m.reply_to_content, m.transcript_text, m.transcript_language,
            m.transcript_generated_at
        ],
    )? > 0;
    if added && let Some(text) = search_text.filter(|t| !t.is_empty()) {
        tx.execute(
            "INSERT INTO message_search (rowid, text)
             SELECT rowid, ?2 FROM messages WHERE id = ?1",
            params![m.id, text],
        )?;
    }
    Ok(added)
}

/// A call row; the call-log writer updates it, while history only inserts absent rows.
const CALL_INSERT: &str = "INSERT INTO calls
    (id, peer_user_id, peer_name, direction, status, started_at, ended_at, duration_seconds)
    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)";

fn call_params(c: &CallRecord) -> [&dyn ToSql; 8] {
    [
        &c.id,
        &c.peer_user_id,
        &c.peer_name,
        &c.direction,
        &c.status,
        &c.started_at,
        &c.ended_at,
        &c.duration_seconds,
    ]
}

/// A reaction row; live updates and history imports differ only in conflict policy.
const REACTION_INSERT: &str =
    "INSERT INTO reactions (target_message_id, reactor_user_id, emoji, timestamp_ms, received_at)
     VALUES (?1, ?2, ?3, ?4, ?5)";

fn reaction_params(r: &Reaction) -> [&dyn ToSql; 5] {
    [
        &r.target_message_id,
        &r.reactor_user_id,
        &r.emoji,
        &r.timestamp_ms,
        &r.received_at,
    ]
}

/// A whole contact row; `contact_params` binds it, the id first.
const CONTACT_INSERT: &str = "INSERT INTO contacts (id, username, display_name, local_alias,
    avatar, known_identity_key, account_address, is_contact, is_blocked, is_sharing_with_me,
    am_i_sharing_with, shared_with_me_at, added_at, kt_status, security_notice,
    profile_edited_at_ms, pending_avatar_ref, pending_avatar_since)
    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)";

fn upsert_contact_in(conn: &Connection, c: &Contact) -> Result<()> {
    conn.execute(
        &format!(
            "{CONTACT_INSERT} ON CONFLICT(id) DO UPDATE SET
             username = excluded.username, display_name = excluded.display_name,
             local_alias = excluded.local_alias, avatar = excluded.avatar,
             known_identity_key = excluded.known_identity_key,
             account_address = excluded.account_address, is_contact = excluded.is_contact,
             is_blocked = excluded.is_blocked, is_sharing_with_me = excluded.is_sharing_with_me,
             am_i_sharing_with = excluded.am_i_sharing_with,
             shared_with_me_at = excluded.shared_with_me_at, added_at = excluded.added_at,
             kt_status = excluded.kt_status, security_notice = excluded.security_notice,
             profile_edited_at_ms = excluded.profile_edited_at_ms,
             pending_avatar_ref = excluded.pending_avatar_ref,
             pending_avatar_since = excluded.pending_avatar_since"
        ),
        contact_params(c).as_slice(),
    )?;
    Ok(())
}

fn contact_params(c: &Contact) -> [&dyn ToSql; 18] {
    [
        &c.id,
        &c.username,
        &c.display_name,
        &c.local_alias,
        &c.avatar,
        &c.known_identity_key,
        &c.account_address,
        &c.is_contact,
        &c.is_blocked,
        &c.is_sharing_with_me,
        &c.am_i_sharing_with,
        &c.shared_with_me_at,
        &c.added_at,
        &c.kt_status,
        &c.security_notice,
        &c.profile_edited_at_ms,
        &c.pending_avatar_ref,
        &c.pending_avatar_since,
    ]
}

fn contact_row(row: &Row<'_>) -> rusqlite::Result<Contact> {
    Ok(Contact {
        id: row.get(0)?,
        username: row.get(1)?,
        display_name: row.get(2)?,
        local_alias: row.get(3)?,
        avatar: row.get(4)?,
        known_identity_key: row.get(5)?,
        account_address: row.get(6)?,
        is_contact: row.get(7)?,
        is_blocked: row.get(8)?,
        is_sharing_with_me: row.get(9)?,
        am_i_sharing_with: row.get(10)?,
        shared_with_me_at: row.get(11)?,
        added_at: row.get(12)?,
        kt_status: row.get(13)?,
        security_notice: row.get(14)?,
        profile_edited_at_ms: row.get(15)?,
        pending_avatar_ref: row.get(16)?,
        pending_avatar_since: row.get(17)?,
    })
}

const CHAT_COLUMNS: &str =
    "id, peer_id, last_message_text, last_message_time, is_pinned, unread_count";

fn chat_row(row: &Row<'_>) -> rusqlite::Result<Chat> {
    Ok(Chat {
        id: row.get(0)?,
        peer_id: row.get(1)?,
        last_message_text: row.get(2)?,
        last_message_time: row.get(3)?,
        is_pinned: row.get(4)?,
        unread_count: row.get(5)?,
    })
}

/// `delivery::evidence_rank` of the stored status, in SQL — kept beside the Rust one and checked
/// against it by `the_status_rule_is_one_rule`.
const RANK_OF_STORED_STATUS: &str = "(CASE delivery_status WHEN 2 THEN 2 WHEN 1 THEN 1 ELSE 0 END)";

const MESSAGE_COLUMNS: &str = "id, chat_id, from_user_id, to_user_id, is_sent_by_me, timestamp,
    order_key, body, content_type, delivery_status, retry_count, suite_id, is_edited, edited_at,
    reply_to_message_id, reply_to_content, transcript_text, transcript_language,
    transcript_generated_at";

/// `query` as one FTS phrase, never parsed as FTS syntax.
fn phrase(query: &str) -> String {
    format!("\"{}\"", query.replace('"', "\"\""))
}

const NOTE_COLUMNS: &str =
    "n.id, n.body, n.created_at, n.edited_at, n.is_pinned, n.source_name, n.source_at";

fn note_row(row: &Row<'_>) -> rusqlite::Result<Note> {
    Ok(Note {
        id: row.get(0)?,
        body: row.get(1)?,
        created_at: row.get(2)?,
        edited_at: row.get(3)?,
        is_pinned: row.get(4)?,
        source_name: row.get(5)?,
        source_at: row.get(6)?,
    })
}

/// `None` for a kind code a later build wrote, which is skipped.
fn note_media_row(row: &Row<'_>) -> rusqlite::Result<Option<NoteMedia>> {
    let Some(kind) = MediaKind::from_code(row.get(3)?) else {
        return Ok(None);
    };
    Ok(Some(NoteMedia {
        note_id: row.get(0)?,
        item: row.get(1)?,
        media_id: row.get(2)?,
        kind,
        byte_size: row.get(4)?,
    }))
}

/// What a note says and holds, replacing what was written for it.
fn write_note_parts(
    tx: &Connection,
    id: &str,
    search_text: Option<&str>,
    media: &[MediaEntry],
) -> Result<()> {
    let rowid: i64 = tx.query_row("SELECT rowid FROM notes WHERE id = ?1", [id], |r| r.get(0))?;
    tx.execute("DELETE FROM note_search WHERE rowid = ?1", [rowid])?;
    if let Some(text) = search_text.filter(|t| !t.is_empty()) {
        tx.execute(
            "INSERT INTO note_search (rowid, text) VALUES (?1, ?2)",
            params![rowid, text],
        )?;
    }
    tx.execute("DELETE FROM note_media WHERE note_id = ?1", [id])?;
    for e in media {
        tx.execute(
            "INSERT OR REPLACE INTO note_media (note_id, item, media_id, kind, byte_size)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id, e.item, e.media_id, e.kind.code(), e.byte_size],
        )?;
    }
    Ok(())
}

fn note_media_ids(tx: &Connection, id: &str) -> Result<Vec<String>> {
    ids_where(
        tx,
        "SELECT DISTINCT media_id FROM note_media WHERE note_id = ?1",
        [id],
    )
}

/// Those of `media_ids` no note holds, each once.
fn held_by_no_note(tx: &Connection, media_ids: Vec<String>) -> Result<Vec<String>> {
    let mut released = Vec::new();
    for media_id in media_ids {
        let held = tx
            .query_row(
                "SELECT 1 FROM note_media WHERE media_id = ?1 LIMIT 1",
                [&media_id],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !held && !released.contains(&media_id) {
            released.push(media_id);
        }
    }
    Ok(released)
}

/// A `chat_media` row; `None` for a kind code a later build wrote, which is skipped.
fn chat_media_row(row: &Row<'_>) -> rusqlite::Result<Option<ChatMedia>> {
    let Some(kind) = MediaKind::from_code(row.get(3)?) else {
        return Ok(None);
    };
    Ok(Some(ChatMedia {
        message_id: row.get(0)?,
        item: row.get(1)?,
        media_id: row.get(2)?,
        kind,
        byte_size: row.get(4)?,
        timestamp: row.get(5)?,
        is_sent_by_me: row.get(6)?,
        order_key: row.get(7)?,
    }))
}

fn message_row(row: &Row<'_>) -> rusqlite::Result<Message> {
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
    })
}

/// The key as hex, in a buffer wiped on drop.
fn hex(bytes: &[u8]) -> Zeroizing<String> {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = Zeroizing::new(String::with_capacity(bytes.len() * 2));
    for b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

/// What a holder of the key reads in the files after a delete or an edit. The store runs over a
/// plain file here — `configure` without `PRAGMA key` — so the bytes on disk are the pages as
/// SQLCipher would decrypt them (TODO 172).
/// The ids one query selects, in its order.
fn ids_where<P: rusqlite::Params>(conn: &Connection, sql: &str, params: P) -> Result<Vec<String>> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt
        .query_map(params, |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// The reactions on `message_ids`, whichever case their target was stored in (`reactions_in_chat`
/// joins on `lower(m.id)`; the other paths match exactly).
fn delete_reactions_on(conn: &Connection, message_ids: &[String]) -> Result<()> {
    for id in message_ids {
        conn.execute(
            "DELETE FROM reactions WHERE lower(target_message_id) = lower(?1)",
            [id],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod residue_tests {
    use super::*;
    use crate::model::{Chat, Contact, Message};

    const BODY: &[u8] = b"body-Residue-Qzxjv";
    const TEXT: &str = "said Qzxjvw once";
    /// A trigram of `TEXT` as the index stores it: folded to lower case, so the body (capital Q)
    /// cannot be what matches it.
    const TERM: &[u8] = b"qzx";

    fn open_plain(path: &Path) -> Store {
        Store::configure(Connection::open(path).unwrap(), Some(path.to_path_buf())).unwrap()
    }

    fn with_message(store: &Store) {
        store
            .upsert_contact(&Contact {
                id: "peer".into(),
                is_contact: true,
                ..Default::default()
            })
            .unwrap();
        store
            .upsert_chat(&Chat {
                id: "c1".into(),
                peer_id: "peer".into(),
                ..Default::default()
            })
            .unwrap();
        store
            .insert_message(
                &Message {
                    id: "m1".into(),
                    chat_id: "c1".into(),
                    order_key: "k1".into(),
                    body: BODY.to_vec(),
                    ..Default::default()
                },
                Some(TEXT),
            )
            .unwrap();
    }

    /// The database and its WAL, as an imaging tool copies them — while the store is open.
    fn on_disk(path: &Path) -> Vec<u8> {
        let mut bytes = std::fs::read(path).unwrap();
        if let Ok(more) = std::fs::read(format!("{}-wal", path.display())) {
            bytes.extend(more);
        }
        bytes
    }

    fn holds(bytes: &[u8], needle: &[u8]) -> bool {
        bytes.windows(needle.len()).any(|w| w == needle)
    }

    /// Mutation: drop `secure_delete` — the body stays in the freed page; drop
    /// `wal_autocheckpoint = 1` or `journal_size_limit = 0` — it stays in the WAL; drop step 5's
    /// `secure-delete` — the index keeps its terms. Each reddens here.
    #[test]
    fn a_deleted_message_leaves_nothing_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.db");
        let store = open_plain(&path);
        with_message(&store);
        assert!(holds(&on_disk(&path), BODY), "the probe sees a live body");
        assert!(holds(&on_disk(&path), TERM), "the probe sees a live term");

        store.delete_message("m1").unwrap();

        assert!(
            !holds(&on_disk(&path), BODY),
            "the deleted body is still in the files"
        );
        assert!(
            !holds(&on_disk(&path), TERM),
            "the deleted text is still in the index"
        );
    }

    /// Mutation: `note_search` without its `secure-delete` — the words stay in the index.
    #[test]
    fn a_deleted_note_leaves_nothing_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.db");
        let store = open_plain(&path);
        let note = Note {
            id: "n1".into(),
            body: BODY.to_vec(),
            created_at: 1,
            ..Default::default()
        };
        let said = String::from_utf8(TERM.to_vec()).unwrap();
        store.insert_note(&note, Some(&said), &[]).unwrap();
        assert!(holds(&on_disk(&path), BODY), "the probe sees a live body");
        assert!(holds(&on_disk(&path), TERM), "the probe sees a live term");

        store.delete_notes(&["n1".into()]).unwrap();

        assert!(!holds(&on_disk(&path), BODY), "the deleted note's body");
        assert!(!holds(&on_disk(&path), TERM), "the deleted note's words");
    }

    /// Mutation: as above — an edit frees the old body exactly as a delete does.
    #[test]
    fn an_edit_leaves_only_the_new_text_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.db");
        let store = open_plain(&path);
        with_message(&store);

        store
            .edit_message("m1", b"body-after", Some("said after"), 2_000)
            .unwrap();

        let bytes = on_disk(&path);
        assert!(holds(&bytes, b"body-after"));
        assert!(
            !holds(&bytes, BODY),
            "the text before the edit is still in the files"
        );
        assert!(
            !holds(&on_disk(&path), TERM),
            "the text before the edit is still in the index"
        );
    }

    /// A long write fills the WAL far past where the next short one ends. The log is reused from
    /// its start after a checkpoint, so without truncation its tail keeps the long write's pages,
    /// the body among them, after the body was deleted.
    ///
    /// Mutation: drop `journal_size_limit = 0` — this reddens.
    #[test]
    fn a_delete_after_a_long_write_leaves_nothing_in_the_log() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.db");
        let store = open_plain(&path);
        with_message(&store);
        store.delete_message("m1").unwrap();
        // The body again, last of a long batch: its page lands deep in the log.
        let filler = vec![b'f'; 3_000];
        let mut batch: Vec<(Message, Option<String>)> = (0..200)
            .map(|i| {
                let m = Message {
                    id: format!("f{i:03}"),
                    chat_id: "c1".into(),
                    order_key: format!("f{i:03}"),
                    body: filler.clone(),
                    ..Default::default()
                };
                (m, None)
            })
            .collect();
        batch.push((
            Message {
                id: "m2".into(),
                chat_id: "c1".into(),
                order_key: "z".into(),
                body: BODY.to_vec(),
                ..Default::default()
            },
            None,
        ));
        store.insert_messages(&batch).unwrap();
        assert!(holds(&on_disk(&path), BODY), "the probe sees the live body");

        store.delete_message("m2").unwrap();

        assert!(
            !holds(&on_disk(&path), BODY),
            "the log's tail still holds the deleted body"
        );
    }

    /// A store written before step 5: its free pages hold everything deleted until then, and its
    /// contentless index the terms of every deleted or edited message.
    ///
    /// Mutation: drop the VACUUM after step 5 — the freed body stays; carry the index over as it
    /// was (skip step 5's rebuild) — the old terms stay. The first assertions prove the old store
    /// kept both, so the test can fail; the searches prove the rebuild lost no live text.
    #[test]
    fn an_older_store_is_rewritten_without_what_it_had_freed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.db");
        {
            // The store as builds before step 5 left it: their pragmas, schema 4.
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch("PRAGMA journal_mode = WAL;").unwrap();
            for step in &migrations::STEPS[..4] {
                conn.execute_batch(step).unwrap();
            }
            conn.pragma_update(None, "user_version", 4).unwrap();
            conn.execute_batch(
                "INSERT INTO contacts (id) VALUES ('peer');
                 INSERT INTO chats (id, peer_id) VALUES ('c1', 'peer');",
            )
            .unwrap();
            let add = |id: &str, body: &[u8], text: &str| {
                conn.execute(
                    "INSERT INTO messages (id, chat_id, from_user_id, to_user_id, is_sent_by_me,
                                           timestamp, order_key, body)
                     VALUES (?1, 'c1', 'a', 'b', 0, 1000, ?1, ?2)",
                    params![id, body],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO message_search (rowid, text)
                     SELECT rowid, ?2 FROM messages WHERE id = ?1",
                    params![id, text],
                )
                .unwrap();
            };
            add("m1", BODY, TEXT);
            add("m2", b"live", "日本語のテキスト Hello");
            add("m3", b"edited", "before Kwyrtx");
            // Deleted, and edited the way builds before step 5 edited: the old row out, the new in.
            conn.execute("DELETE FROM messages WHERE id = 'm1'", [])
                .unwrap();
            conn.execute_batch(
                "DELETE FROM message_search WHERE rowid = (SELECT rowid FROM messages WHERE id = 'm3');
                 INSERT INTO message_search (rowid, text)
                     SELECT rowid, 'after the edit' FROM messages WHERE id = 'm3';",
            )
            .unwrap();
        }
        let before = on_disk(&path);
        assert!(holds(&before, BODY), "the old store kept the deleted body");
        assert!(holds(&before, TERM), "the old index kept the deleted text");
        assert!(
            holds(&before, b"kwy"),
            "the old index kept the text before the edit"
        );

        let store = open_plain(&path);

        assert_eq!(
            store
                .lock()
                .query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            migrations::VERSION
        );
        let after = on_disk(&path);
        assert!(
            !holds(&after, BODY),
            "the upgrade left the freed body in the file"
        );
        assert!(
            !holds(&after, TERM),
            "the upgrade carried the deleted text over"
        );
        assert!(
            !holds(&after, b"kwy"),
            "the upgrade carried the text before the edit over"
        );
        let found = |q: &str| -> Vec<String> {
            store
                .search(q, 10)
                .unwrap()
                .into_iter()
                .map(|h| h.message_id)
                .collect()
        };
        assert_eq!(found("テキスト"), vec!["m2"]);
        assert_eq!(
            found("hello"),
            vec!["m2"],
            "the rebuilt text matches as the old did"
        );
        assert_eq!(found("after the edit"), vec!["m3"]);
        assert!(found("before").is_empty());
        assert!(found("Qzxjvw").is_empty());

        // And from here on a delete takes its terms with it.
        store.delete_message("m2").unwrap();
        assert!(found("テキスト").is_empty());
        assert!(!holds(&on_disk(&path), "テキ".as_bytes()));
    }

    /// The rewrite that takes old free pages out runs until its mark is written, however many
    /// opens that takes — not once per schema version.
    ///
    /// Mutation: key the scrub on `user_version` again — the second open finds the version
    /// current, skips the VACUUM, and the freelist is still there.
    #[test]
    fn the_scrub_runs_until_it_is_marked_done() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("scrub.db");
        let freelist = |store: &Store| -> i64 {
            store
                .lock()
                .query_row("PRAGMA freelist_count", [], |row| row.get(0))
                .unwrap()
        };
        let marked = |store: &Store| -> bool {
            store
                .lock()
                .query_row(
                    "SELECT count(*) FROM store_meta WHERE key = ?1",
                    [migrations::SCRUB_MARK_KEY],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap()
                > 0
        };

        let store = open_plain(&path);
        assert!(marked(&store), "a fresh store is marked");
        with_message(&store);
        store
            .insert_message(
                &Message {
                    id: "big".into(),
                    chat_id: "c1".into(),
                    order_key: "k2".into(),
                    body: vec![0x5a; 512 * 1024],
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        store.delete_message("big").unwrap();
        assert!(freelist(&store) > 0, "the deleted body left free pages");
        // The mark is lost — the crash between the schema step and the VACUUM, in effect.
        store
            .lock()
            .execute(
                "DELETE FROM store_meta WHERE key = ?1",
                [migrations::SCRUB_MARK_KEY],
            )
            .unwrap();
        drop(store);

        let store = open_plain(&path);
        assert_eq!(freelist(&store), 0, "rewritten on open");
        assert!(marked(&store));
        drop(store);

        let store = open_plain(&path);
        assert!(marked(&store), "and stays marked");
    }

    /// A store already scrubbed is not rewritten on the next open: the VACUUM copies the whole
    /// file, and an open runs on every launch.
    ///
    /// Mutation: `count(*) > 0` → `< 0` in `migrations::run` — every open of a held store
    /// VACUUMs and the freelist is gone.
    #[test]
    fn a_marked_store_is_not_rewritten_at_every_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("marked.db");
        let freelist = |store: &Store| -> i64 {
            store
                .lock()
                .query_row("PRAGMA freelist_count", [], |row| row.get(0))
                .unwrap()
        };
        let store = open_plain(&path);
        with_message(&store);
        store
            .insert_message(
                &Message {
                    id: "big".into(),
                    chat_id: "c1".into(),
                    order_key: "k2".into(),
                    body: vec![0x5a; 512 * 1024],
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        store.delete_message("big").unwrap();
        let free = freelist(&store);
        assert!(free > 0, "the deleted body left free pages");
        drop(store);

        let store = open_plain(&path);
        assert_eq!(freelist(&store), free, "not rewritten");
    }

    /// Mutation: `Store::path` → `None`.
    #[test]
    fn a_store_on_disk_knows_its_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("here.db");
        assert_eq!(open_plain(&path).path(), Some(path.as_path()));
        assert_eq!(Store::open_in_memory(&[7; 32]).unwrap().path(), None);
    }
}
