//! The schema, as numbered steps. `PRAGMA user_version` is the step a store has reached; a store
//! ahead of this build is refused rather than opened, since an older schema would lose what the
//! newer one wrote.
//!
//! Version 1 carries what the iOS Core Data model 12 holds, minus what whole-database encryption
//! makes pointless: a message body is one blob, not ciphertext plus a key kept elsewhere plus a
//! clear fallback column (`encryptedContent` / `contentKeyRef` / `decryptedContent`).

use rusqlite::Connection;

use crate::error::{Result, StoreError};

pub(crate) const STEPS: &[&str] = &[
    // 1 — the model of iOS Core Data model 12.
    r#"
    CREATE TABLE contacts (
        id                 TEXT PRIMARY KEY NOT NULL,   -- account UUID
        username           TEXT NOT NULL DEFAULT '',
        display_name       TEXT NOT NULL DEFAULT '',
        local_alias        TEXT,
        avatar             BLOB,
        public_key         TEXT,
        known_identity_key BLOB,
        account_address    BLOB,
        is_contact         INTEGER NOT NULL DEFAULT 0,
        is_blocked         INTEGER NOT NULL DEFAULT 0,
        is_sharing_with_me INTEGER NOT NULL DEFAULT 0,
        am_i_sharing_with  INTEGER NOT NULL DEFAULT 0,
        shared_with_me_at  INTEGER,
        added_at           INTEGER,
        kt_status          INTEGER NOT NULL DEFAULT 0,
        hybrid_capable     INTEGER NOT NULL DEFAULT 0,
        security_notice    INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE chats (
        id                TEXT PRIMARY KEY NOT NULL,
        peer_id           TEXT NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
        last_message_text TEXT,
        last_message_time INTEGER,
        session_id        TEXT,
        is_pinned         INTEGER NOT NULL DEFAULT 0,
        is_muted          INTEGER NOT NULL DEFAULT 0,
        unread_count      INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX chats_by_peer ON chats(peer_id);

    CREATE TABLE messages (
        id                    TEXT PRIMARY KEY NOT NULL,
        chat_id               TEXT NOT NULL REFERENCES chats(id) ON DELETE CASCADE,
        from_user_id          TEXT NOT NULL,
        to_user_id            TEXT NOT NULL,
        is_sent_by_me         INTEGER NOT NULL,
        timestamp             INTEGER NOT NULL,
        -- The transcript order: server-assigned where the server placed the message, local
        -- otherwise (`ServerMessageOrder` on iOS). Total — ties broken by id in queries.
        order_key             TEXT NOT NULL,
        body                  BLOB NOT NULL,           -- the local payload (CTM1 on iOS)
        content_type          INTEGER NOT NULL DEFAULT 0,
        delivery_status       INTEGER NOT NULL DEFAULT 0,
        retry_count           INTEGER NOT NULL DEFAULT 0,
        suite_id              INTEGER NOT NULL DEFAULT 0,
        is_edited             INTEGER NOT NULL DEFAULT 0,
        edited_at             INTEGER,
        reply_to_message_id   TEXT,
        reply_to_content      TEXT,
        transcript_text       TEXT,
        transcript_language   TEXT,
        transcript_generated_at INTEGER
    );
    CREATE INDEX messages_in_order ON messages(chat_id, order_key, id);

    -- Search over what a message says, fed by the client (it knows which part of a body is
    -- text). Contentless: the text lives only in the index. Trigram, because a word tokenizer
    -- does not segment Japanese; the cost is that a query needs three characters.
    CREATE VIRTUAL TABLE message_search USING fts5(
        text, content = '', contentless_delete = 1, tokenize = 'trigram'
    );
    -- Every way a message goes — itself, its chat, its contact (cascades fire triggers) — takes
    -- its search entry with it. Nothing a person deleted stays findable.
    CREATE TRIGGER messages_leave_search AFTER DELETE ON messages BEGIN
        DELETE FROM message_search WHERE rowid = old.rowid;
    END;

    CREATE TABLE reactions (
        target_message_id TEXT NOT NULL,
        reactor_user_id   TEXT NOT NULL,
        emoji             TEXT NOT NULL,
        timestamp_ms      INTEGER NOT NULL DEFAULT 0,
        received_at       INTEGER,
        PRIMARY KEY (target_message_id, reactor_user_id)
    );

    CREATE TABLE calls (
        id               TEXT PRIMARY KEY NOT NULL,
        peer_user_id     TEXT NOT NULL,
        peer_name        TEXT NOT NULL DEFAULT '',
        direction        INTEGER NOT NULL DEFAULT 0,
        status           INTEGER NOT NULL DEFAULT 0,
        started_at       INTEGER,
        ended_at         INTEGER,
        duration_seconds INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE processed_messages (
        message_id   TEXT PRIMARY KEY NOT NULL,
        sender_id    TEXT NOT NULL,
        processed_at INTEGER NOT NULL
    );

    CREATE TABLE healing_messages (
        message_id      TEXT PRIMARY KEY NOT NULL,
        sender_id       TEXT NOT NULL,
        received_at     INTEGER NOT NULL,
        message_data    BLOB NOT NULL,
        heal_attempts   INTEGER NOT NULL DEFAULT 0,
        last_attempt_at INTEGER
    );

    CREATE TABLE peer_devices (
        device_id     TEXT PRIMARY KEY NOT NULL,   -- 32 hex, hash of the identity key
        account_id    TEXT NOT NULL,
        identity_key  BLOB NOT NULL,
        first_seen_at INTEGER NOT NULL
    );
    CREATE INDEX peer_devices_by_account ON peer_devices(account_id);

    -- The server's id of each sealed copy we sent, and the message it carries. On the sealed path
    -- the server assigns the id the recipient sees, so a receipt or a decryption error names that
    -- one; kept as long as the server keeps a queue (30 days), since nothing older can be named.
    CREATE TABLE server_message_ids (
        server_id   TEXT PRIMARY KEY NOT NULL,   -- lowercase
        local_id    TEXT NOT NULL,               -- lowercase
        recorded_at INTEGER NOT NULL             -- ms since the epoch
    );
    CREATE INDEX server_message_ids_by_age ON server_message_ids(recorded_at);

    -- Small state that is not a row of anything: stream cursors, owner, flags.
    CREATE TABLE kv (
        key   TEXT PRIMARY KEY NOT NULL,
        value BLOB NOT NULL
    );
    "#,
    // 2 — iOS Core Data model 15, and our own profile out of the contacts table.
    //
    // A contact gains what model 15 added for profiles: when the peer last edited theirs (a newer
    // edit wins), and an avatar announced but not yet downloaded. `public_key` and
    // `hybrid_capable` go: nothing on any client writes them (the core pins the hybrid key per
    // device since PQXDH v2).
    //
    // Our own profile was a row of `contacts` on iOS, told apart by `id != me` in two places. It
    // is not a contact — no chat, no pin, no block — so it is a table of one row.
    r#"
    ALTER TABLE contacts ADD COLUMN profile_edited_at_ms INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE contacts ADD COLUMN pending_avatar_ref   BLOB;
    ALTER TABLE contacts ADD COLUMN pending_avatar_since INTEGER;
    ALTER TABLE contacts DROP COLUMN public_key;
    ALTER TABLE contacts DROP COLUMN hybrid_capable;

    CREATE TABLE own_profile (
        one                  INTEGER PRIMARY KEY NOT NULL CHECK (one = 1),
        account_id           TEXT NOT NULL,
        username             TEXT NOT NULL DEFAULT '',
        display_name         TEXT NOT NULL DEFAULT '',
        avatar               BLOB,
        profile_edited_at_ms INTEGER NOT NULL DEFAULT 0
    );
    "#,
    // 3 — one chat per peer, and the chat columns no client reads or writes.
    //
    // iOS keeps one chat per person by convention only: `Chat.findOrCreate` looks up by peer and
    // merges duplicates when it meets them. Here the index says it. No store with rows exists
    // outside tests yet, so nothing is merged; the iOS import merges duplicates before writing.
    //
    // `session_id` was never written by any client; `is_muted` had a setter nobody called and no
    // reader. A mute comes back with the feature that reads it.
    r#"
    DROP INDEX chats_by_peer;
    CREATE UNIQUE INDEX chats_by_peer ON chats(peer_id);
    ALTER TABLE chats DROP COLUMN session_id;
    ALTER TABLE chats DROP COLUMN is_muted;
    "#,
    // 4 — the service tables both clients keep beside the conversation.
    //
    // `processed_messages` gets the index its pruning reads. `healing_messages` goes: session
    // healing was removed (a session renews by sending), and iOS only ever purges its copy.
    //
    // The rest are Android's Room tables, which iOS keeps elsewhere or not at all:
    // - `pending_chunks` — decrypted chunks of a message not yet complete. A chunk's ratchet key
    //   is spent when it is read, so a restart without these bytes loses the message. Keyed by the
    //   sending account too, so one sender's frames never fill in another's message. A row per
    //   chunk, not one growing blob: rewriting the message on every chunk would be quadratic.
    //   `envelope_id` is the envelope that carried it, marked processed once the bytes are here.
    // - `pending_resends` — a message the core asked to send again to one device, until it is
    //   sent: a resend tried once and dropped on a network error loses the message.
    // - `issued_invites` — invites this device minted, one row per capability; `sitting` groups
    //   the codes of one showing of the QR screen.
    r#"
    CREATE INDEX processed_messages_by_age ON processed_messages(processed_at);
    DROP TABLE healing_messages;

    CREATE TABLE pending_chunks (
        sender_id        TEXT NOT NULL,
        message_id       TEXT NOT NULL,
        chunk_index      INTEGER NOT NULL,
        total_chunks     INTEGER NOT NULL,
        plaintext_length INTEGER NOT NULL,
        content_type     INTEGER NOT NULL,
        payload          BLOB NOT NULL,
        envelope_id      TEXT,
        received_at      INTEGER NOT NULL,
        PRIMARY KEY (sender_id, message_id, chunk_index)
    );
    CREATE INDEX pending_chunks_by_age ON pending_chunks(received_at);

    CREATE TABLE pending_resends (
        message_id TEXT NOT NULL,
        device_id  TEXT NOT NULL,
        account_id TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        attempts   INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (message_id, device_id)
    );

    CREATE TABLE issued_invites (
        jti         TEXT PRIMARY KEY NOT NULL,
        kind        TEXT NOT NULL,
        issued_at   INTEGER NOT NULL,
        ttl_seconds INTEGER NOT NULL,
        sitting     TEXT
    );
    "#,
    // 5 — what is deleted leaves the search index (TODO 172).
    //
    // A contentless index cannot remove a row's terms: it does not have the row's text to find
    // them by, so a delete leaves a tombstone and the terms stay in the segment until a merge.
    // "Deleted" text stayed in the file, readable by anyone holding the key, and FTS5 ignores
    // `secure-delete` on such a table without a word. The index now keeps its text, which is no
    // new exposure — the message body beside it says the same — and `secure-delete` takes the
    // terms out with the row.
    //
    // The text is rebuilt from the old index's own terms: a trigram at each position, so the
    // first term and the last character of every one after it spell the text out, case-folded as
    // the index folds it, which changes no match. A tombstone hides its row from the vocabulary
    // too, so nothing deleted is carried over.
    r#"
    CREATE VIRTUAL TABLE temp.search_terms USING fts5vocab(main, message_search, 'instance');
    CREATE TEMP TABLE search_text AS
        SELECT doc AS id,
               group_concat(CASE WHEN "offset" = 0 THEN term ELSE substr(term, 3) END, ''
                            ORDER BY "offset") AS text
        FROM temp.search_terms
        GROUP BY doc;
    DROP TABLE temp.search_terms;

    DROP TRIGGER messages_leave_search;
    DROP TABLE message_search;
    CREATE VIRTUAL TABLE message_search USING fts5(text, tokenize = 'trigram');
    INSERT INTO message_search (message_search, rank) VALUES ('secure-delete', 1);
    INSERT INTO message_search (rowid, text) SELECT id, text FROM temp.search_text;
    DROP TABLE temp.search_text;
    CREATE TRIGGER messages_leave_search AFTER DELETE ON messages BEGIN
        DELETE FROM message_search WHERE rowid = old.rowid;
    END;
    "#,
    // 6 — the store's own bookkeeping, apart from `kv`, which is the client's (TODO 196).
    r#"
    CREATE TABLE store_meta (
        key   TEXT PRIMARY KEY NOT NULL,
        value BLOB NOT NULL
    );
    "#,
    // 7 — which media each message holds, for the chat gallery and the storage screen, and the
    // chat's own "save media to Photos" (vault todo 327, decisions/chat-media-gallery-storage-backup).
    // Fed by the client, like `message_search`: an album is bytes the store does not parse. Order,
    // time and chat are read from `messages` by join, never copied here.
    r#"
    CREATE TABLE media (
        message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
        item       INTEGER NOT NULL,
        media_id   TEXT NOT NULL,
        kind       INTEGER NOT NULL,
        byte_size  INTEGER NOT NULL,
        PRIMARY KEY (message_id, item)
    );
    CREATE INDEX media_by_media_id ON media(media_id);
    -- A message the client has indexed, its entries possibly none: what tells "nothing to index"
    -- from "not indexed yet" after a crash between the insert and the index.
    CREATE TABLE media_indexed (
        message_id TEXT PRIMARY KEY NOT NULL REFERENCES messages(id) ON DELETE CASCADE
    );
    ALTER TABLE chats ADD COLUMN auto_save_media INTEGER NOT NULL DEFAULT 0;
    "#,
    // 8 — notes: what a person keeps for themselves, on this device only (vault todo 279,
    // decisions/notes-stay-on-the-device). Not messages: no chat, no peer, no delivery, no server
    // order. `body` is a message body (CTM1), so a client renders a note with what renders a
    // message; `source_*` is who a saved message was from and when, copied, so it stays when the
    // chat goes. `note_media` names the files a note holds: the client keeps those whatever its
    // cache limit says, since the server forgets them in days.
    r#"
    CREATE TABLE notes (
        id          TEXT PRIMARY KEY NOT NULL,
        body        BLOB NOT NULL,
        created_at  INTEGER NOT NULL,            -- ms since the epoch
        edited_at   INTEGER,
        is_pinned   INTEGER NOT NULL DEFAULT 0,
        source_name TEXT,
        source_at   INTEGER
    );
    CREATE INDEX notes_in_order ON notes(is_pinned, created_at, id);
    CREATE TABLE note_media (
        note_id   TEXT NOT NULL REFERENCES notes(id) ON DELETE CASCADE,
        item      INTEGER NOT NULL,
        media_id  TEXT NOT NULL,
        kind      INTEGER NOT NULL,
        byte_size INTEGER NOT NULL,
        PRIMARY KEY (note_id, item)
    );
    CREATE INDEX note_media_by_media_id ON note_media(media_id);
    CREATE VIRTUAL TABLE note_search USING fts5(text, tokenize = 'trigram');
    INSERT INTO note_search (note_search, rank) VALUES ('secure-delete', 1);
    CREATE TRIGGER notes_leave_search AFTER DELETE ON notes BEGIN
        DELETE FROM note_search WHERE rowid = old.rowid;
    END;
    "#,
    // 9 — a pending photo's permission to send is its existing transcript row. The ciphertext
    // is a separate file named by message_id, never a blob in the database. A NULL checkpoint
    // means the message row now holds the ready body; only the file's owner marker remains.
    r#"
    CREATE TABLE photo_outbox (
        message_id TEXT PRIMARY KEY NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
        checkpoint BLOB CHECK (checkpoint IS NULL OR length(checkpoint) > 0)
    );
    CREATE TRIGGER photo_outbox_leave_sent AFTER UPDATE OF delivery_status ON messages
    WHEN new.delivery_status IN (1, 2) BEGIN -- SENT, DELIVERED
        DELETE FROM photo_outbox WHERE message_id = new.id AND checkpoint IS NULL;
    END;
    CREATE TRIGGER photo_outbox_leave_blocked AFTER UPDATE OF is_blocked ON contacts
    WHEN new.is_blocked = 1 BEGIN
        DELETE FROM messages WHERE id IN (
            SELECT p.message_id FROM photo_outbox p
            JOIN messages m ON m.id = p.message_id
            JOIN chats c ON c.id = m.chat_id
            WHERE c.peer_id = new.id
        );
    END;
    "#,
    // 10 — a receipt that came before the copy of the message it names: what we wrote on another
    // device of ours. Keyed by who sent it too, so one person naming an id takes nothing from
    // another. Applied and removed when the message is inserted.
    r#"
    CREATE TABLE early_receipts (
        message_id  TEXT NOT NULL,               -- lowercase
        peer_id     TEXT NOT NULL,               -- the account the receipt came from
        received_at INTEGER NOT NULL,            -- ms since the epoch
        PRIMARY KEY (message_id, peer_id)
    );
    CREATE INDEX early_receipts_by_peer ON early_receipts(peer_id, received_at);
    "#,
    // 11 — what the core opened and the client has not yet handled: written, with the mark in
    // `processed_messages`, before the session with the spent key may leave the core.
    r#"
    CREATE TABLE opened_messages (
        message_id TEXT PRIMARY KEY NOT NULL,    -- the envelope's, as in processed_messages
        contact_id TEXT NOT NULL,                -- the device that wrote it
        frame      BLOB NOT NULL,                -- the plaintext as the sender framed it (KNST)
        account_id TEXT NOT NULL,                -- what the envelope said, from here on
        sent_at    INTEGER NOT NULL,             -- as the envelope has it: seconds
        order_key  TEXT NOT NULL,
        own_copy   INTEGER NOT NULL,
        opened_at  INTEGER NOT NULL,             -- ms since the epoch
        launches   INTEGER NOT NULL DEFAULT 0    -- launches it was handed out again on
    );
    "#,
    // 12 — the copies of our messages the server has not taken yet, as they were encrypted, so a
    // copy whose answer was lost is sent again as the same bytes. Not a foreign key: a profile or
    // a receipt goes the same way and has no row in `messages`.
    r#"
    CREATE TABLE held_frames (
        message_id  TEXT NOT NULL,               -- ours, lowercase
        device_id   TEXT NOT NULL,               -- whose ratchet it was encrypted on
        frame_index INTEGER NOT NULL,
        payload     BLOB NOT NULL,               -- ciphertext
        held_at     INTEGER NOT NULL,            -- ms since the epoch
        PRIMARY KEY (message_id, device_id, frame_index)
    );
    CREATE TRIGGER held_frames_leave_message AFTER DELETE ON messages BEGIN
        DELETE FROM held_frames WHERE message_id = lower(old.id);
    END;
    "#,
    // 13 — a chat that went on with another account of the same person (construct-docs
    // `decisions/a-chat-continues-with-a-new-account.md`). A message keeps the account it was
    // exchanged with, so the chat can be taken apart again and nothing written to that account
    // is sent to the next one.
    r#"
    ALTER TABLE messages ADD COLUMN past_account TEXT; -- NULL: the chat's peer
    CREATE TABLE chat_continuations (
        chat_id         TEXT NOT NULL REFERENCES chats(id) ON DELETE CASCADE,
        account_id      TEXT NOT NULL,           -- whom the chat was with; the contact may be gone
        next_account_id TEXT NOT NULL,           -- whom it went on with
        continued_at    INTEGER NOT NULL,        -- ms since the epoch
        PRIMARY KEY (chat_id, account_id)
    );
    CREATE INDEX chat_continuations_by_account ON chat_continuations(account_id);
    "#,
    // 14 — messages a contact handed over from the chat they had with a past account of ours
    // (construct-docs `decisions/a-contact-hands-over-the-shared-chat.md`). Nothing proves them but
    // that contact's word, so they stay apart and leave together.
    r#"
    ALTER TABLE messages ADD COLUMN copied_from TEXT; -- the account whose copy it is; NULL: ours
    CREATE INDEX messages_copied ON messages(chat_id, copied_from) WHERE copied_from IS NOT NULL;
    "#,
    // 15 — what the person last said about each account a chat was with, as all their devices hold
    // it (construct-docs `decisions/joined-chats-reach-own-devices.md`). `chat_continuations` is
    // what became of the chats of this device; this is known also where there is no chat. An
    // account that was in two chats keeps the later word.
    r#"
    CREATE TABLE chat_joins (
        past_account TEXT PRIMARY KEY NOT NULL,
        next_account TEXT,                       -- NULL: the two are separate again
        revision     INTEGER NOT NULL,           -- how many times it was changed, from 1
        continued_at INTEGER NOT NULL            -- ms since the epoch; 0 when separate
    );
    INSERT INTO chat_joins (past_account, next_account, revision, continued_at)
        SELECT account_id, next_account_id, 1, max(continued_at) FROM chat_continuations
        GROUP BY account_id;
    "#,
    // 16 — the state of the MLS groups this device is in, a row for each part (construct-docs
    // `decisions/mls-state-is-kept-by-record.md`): a message changes one small part of one group,
    // a commit most of one group, and nothing else is written again.
    r#"
    CREATE TABLE mls_records (
        group_id BLOB NOT NULL,                  -- empty: of no group, as a key package is
        kind     INTEGER NOT NULL,               -- the core's `group::records::Kind`
        part     BLOB NOT NULL,                  -- which of its kind; empty when there is one
        value    BLOB NOT NULL,                  -- CFE
        PRIMARY KEY (group_id, kind, part)
    );
    "#,
];

pub(crate) const VERSION: i64 = STEPS.len() as i64;

/// The `store_meta` key marking that the store has been rewritten once (VACUUM) without the free pages
/// it carried. `secure_delete` zeroes what is freed from now on; what was freed before it is
/// still in the file, and only a rewrite takes it out. Its own mark, written after the rewrite:
/// until 2026-10-20 this was keyed by the schema version, which the step commits *before* the
/// VACUUM runs, so a crash or a failed VACUUM between the two left the store "at version 5" and
/// never scrubbed (TODO 196). A fresh store has nothing to scrub and is marked at once.
pub(crate) const SCRUB_MARK_KEY: &str = "store:scrubbed";

pub(crate) fn run(conn: &mut Connection) -> Result<()> {
    let found: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if found > VERSION {
        return Err(StoreError::SchemaTooNew {
            found,
            supported: VERSION,
        });
    }
    for (index, step) in STEPS.iter().enumerate().skip(found as usize) {
        let tx = conn.transaction()?;
        tx.execute_batch(step)?;
        tx.pragma_update(None, "user_version", index as i64 + 1)?;
        tx.commit()?;
    }
    let scrubbed = conn.query_row(
        "SELECT count(*) FROM store_meta WHERE key = ?1",
        [SCRUB_MARK_KEY],
        |row| row.get::<_, i64>(0),
    )? > 0;
    if !scrubbed {
        if found > 0 {
            // Outside any transaction: VACUUM refuses one. Its scratch copy is in memory
            // (`SQLITE_TEMP_STORE=2`), so no temporary file holds the rows meanwhile.
            conn.execute_batch("VACUUM;")?;
            conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        }
        conn.execute(
            "INSERT OR REPLACE INTO store_meta (key, value) VALUES (?1, x'01')",
            [SCRUB_MARK_KEY],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Joins from before the list are its first words; an account in two chats keeps the later.
    /// Mutation: `min(continued_at)`.
    #[test]
    fn chats_joined_before_the_list_are_in_it() {
        let mut conn = Connection::open_in_memory().unwrap();
        for step in &STEPS[..14] {
            conn.execute_batch(step).unwrap();
        }
        conn.execute_batch(
            "PRAGMA user_version = 14;
             PRAGMA foreign_keys = OFF;
             INSERT INTO chat_continuations VALUES
                 ('c1', 'old', 'new', 60), ('c2', 'old', 'other', 50), ('c1', 'older', 'old', 10);",
        )
        .unwrap();
        run(&mut conn).unwrap();
        let rows: Vec<(String, String, u32, i64)> = conn
            .prepare("SELECT * FROM chat_joins ORDER BY past_account")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        let row = |past: &str, next: &str, at| (past.to_owned(), next.to_owned(), 1, at);
        assert_eq!(rows, [row("old", "new", 60), row("older", "old", 10)]);
    }
}
