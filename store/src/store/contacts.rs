//! Contact rows, device identity pins, and the local account's profile.

use rusqlite::{Connection, OptionalExtension, Row, ToSql, params};

use crate::error::Result;
use crate::model::{Contact, IdentityKeyPin, OwnProfile};
use crate::observer::Table;

use super::reactions::delete_reactions_on;
use super::sql::ids_where;
use super::{Insert, Store};

impl Store {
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
        let (removed, chats, messages, calls) = {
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
            // The peer's devices stay: their routing cache (device → account + public identity
            // key) is what lets a DECRYPTION_ERROR reach a device that keeps writing on a session
            // we forgot (`decisions/deleting-a-contact-keeps-the-device-routing-cache.md`). The
            // chunks queued for their messages still go — those are message state, not an address.
            let devices = ids_where(
                &tx,
                "SELECT device_id FROM peer_devices WHERE account_id = ?1",
                [id],
            )?;
            let removed = tx.execute("DELETE FROM contacts WHERE id = ?1", [id])?;
            delete_reactions_on(&tx, &messages)?;
            tx.execute("DELETE FROM calls WHERE peer_user_id = ?1", [id])?;
            tx.execute("DELETE FROM pending_resends WHERE account_id = ?1", [id])?;
            tx.execute("DELETE FROM early_receipts WHERE peer_id = ?1", [id])?;
            // Chunks are keyed by the sending device; the account id is accepted too, for a
            // client that keys them that way.
            tx.execute("DELETE FROM pending_chunks WHERE sender_id = ?1", [id])?;
            for device in &devices {
                tx.execute(
                    "DELETE FROM pending_chunks WHERE sender_id = ?1",
                    [device.as_str()],
                )?;
            }
            tx.commit()?;
            (removed, chats, messages, calls)
        };
        if removed > 0 {
            self.notify(Table::Contacts, vec![id.to_string()]);
            self.notify(Table::Chats, chats);
            self.notify(Table::Messages, messages);
            self.notify(Table::Calls, calls);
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
}

pub(super) const CONTACT_COLUMNS: &str = "id, username, display_name, local_alias, avatar,
    known_identity_key, account_address, is_contact, is_blocked, is_sharing_with_me,
    am_i_sharing_with, shared_with_me_at, added_at, kt_status, security_notice,
    profile_edited_at_ms, pending_avatar_ref, pending_avatar_since";

/// A whole contact row; `contact_params` binds it, the id first.
pub(super) const CONTACT_INSERT: &str =
    "INSERT INTO contacts (id, username, display_name, local_alias,
    avatar, known_identity_key, account_address, is_contact, is_blocked, is_sharing_with_me,
    am_i_sharing_with, shared_with_me_at, added_at, kt_status, security_notice,
    profile_edited_at_ms, pending_avatar_ref, pending_avatar_since)
    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)";

pub(super) fn upsert_contact_in(conn: &Connection, c: &Contact) -> Result<()> {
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

pub(super) fn contact_params(c: &Contact) -> [&dyn ToSql; 18] {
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

pub(super) fn contact_row(row: &Row<'_>) -> rusqlite::Result<Contact> {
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
