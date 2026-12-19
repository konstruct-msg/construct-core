//! `construct-docs/decisions/local-store-in-the-core.md`

use std::sync::{Arc, Mutex};

use construct_rules::chat::message_order;
use construct_store::{
    CallRecord, Change, Chat, Contact, IdentityKeyPin, Insert, IssuedInvite, KvEntry, LostMessage,
    Message, MessagePart, OwnProfile, PartOutcome, PeerDevice, PendingResend, Reaction, Store,
    StoreError, StoreObserver, Table,
    delivery::{self, ArchiveOutcome, DELIVERED, FAILED, QUEUED, SENDING, SENT},
};

const KEY: [u8; 32] = [7; 32];

fn contact(id: &str, name: &str) -> Contact {
    Contact {
        id: id.into(),
        display_name: name.into(),
        is_contact: true,
        ..Default::default()
    }
}

fn chat(id: &str, peer: &str, time: Option<i64>, pinned: bool) -> Chat {
    Chat {
        id: id.into(),
        peer_id: peer.into(),
        last_message_time: time,
        is_pinned: pinned,
        ..Default::default()
    }
}

fn message(id: &str, chat: &str, order_key: &str, body: &[u8]) -> Message {
    Message {
        id: id.into(),
        chat_id: chat.into(),
        from_user_id: "a".into(),
        to_user_id: "b".into(),
        timestamp: 1_000,
        order_key: order_key.into(),
        body: body.to_vec(),
        ..Default::default()
    }
}

/// A contact with one chat, ready for messages.
fn with_chat(store: &Store) {
    store.upsert_contact(&contact("peer", "Bob")).unwrap();
    store
        .upsert_chat(&chat("c1", "peer", Some(1), false))
        .unwrap();
}

// MARK: - Encryption

/// Mutation: drop the `PRAGMA key` — the file is plain SQLite and this reddens.
#[test]
fn nothing_on_disk_is_in_the_clear() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.db");
    {
        let store = Store::open(&path, &KEY).unwrap();
        store
            .upsert_contact(&contact("peer", "Alice-Unmistakable"))
            .unwrap();
        store
            .upsert_chat(&chat("c1", "peer", Some(1), false))
            .unwrap();
        store
            .insert_message(
                &message("m1", "c1", "k1", b"body-Unmistakable"),
                Some("text-Unmistakable"),
            )
            .unwrap();
    }
    let mut bytes = std::fs::read(&path).unwrap();
    for sidecar in ["-wal", "-shm"] {
        if let Ok(more) = std::fs::read(format!("{}{sidecar}", path.display())) {
            bytes.extend(more);
        }
    }
    assert!(!bytes.starts_with(b"SQLite format 3"));
    for marker in [
        &b"Unmistakable"[..],
        b"Alice",
        b"contacts",
        b"message_search",
    ] {
        assert!(
            !bytes.windows(marker.len()).any(|w| w == marker),
            "{:?} readable on disk",
            String::from_utf8_lossy(marker)
        );
    }
}

/// A wrong key is an error, never an empty store: minting one over the account's would orphan it.
#[test]
fn another_key_does_not_open_the_store_and_the_right_one_still_does() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.db");
    Store::open(&path, &KEY)
        .unwrap()
        .upsert_contact(&contact("peer", "Bob"))
        .unwrap();

    assert!(matches!(
        Store::open(&path, &[8; 32]),
        Err(StoreError::WrongKey)
    ));
    let store = Store::open(&path, &KEY).unwrap();
    assert_eq!(store.contact("peer").unwrap().unwrap().display_name, "Bob");
}

#[test]
fn a_key_of_the_wrong_length_is_refused() {
    assert!(matches!(
        Store::open_in_memory(&[1; 16]),
        Err(StoreError::KeyLength {
            expected: 32,
            got: 16
        })
    ));
}

// MARK: - Messages

#[test]
fn a_repeated_delivery_is_reported_not_duplicated() {
    let store = Store::open_in_memory(&KEY).unwrap();
    with_chat(&store);
    let m = message("m1", "c1", "k1", b"hi");
    assert_eq!(
        store.insert_message(&m, Some("hi there")).unwrap(),
        Insert::Inserted
    );
    assert_eq!(
        store.insert_message(&m, Some("hi there")).unwrap(),
        Insert::AlreadyPresent
    );
    assert_eq!(store.messages_before("c1", None, 10).unwrap().len(), 1);
}

/// Pages are `(order_key, id)` order — total, so equal keys never swap between reads.
#[test]
fn pages_run_back_through_the_transcript_oldest_first() {
    let store = Store::open_in_memory(&KEY).unwrap();
    with_chat(&store);
    for (id, key) in [
        ("m1", "k1"),
        ("m2", "k2"),
        ("m3b", "k3"),
        ("m3a", "k3"),
        ("m4", "k4"),
    ] {
        store
            .insert_message(&message(id, "c1", key, b"x"), None)
            .unwrap();
    }
    let ids = |page: Vec<Message>| page.into_iter().map(|m| m.id).collect::<Vec<_>>();

    let newest = store.messages_before("c1", None, 3).unwrap();
    assert_eq!(ids(newest.clone()), ["m3a", "m3b", "m4"]);
    let oldest = &newest[0];
    let earlier = store
        .messages_before("c1", Some((&oldest.order_key, &oldest.id)), 3)
        .unwrap();
    assert_eq!(ids(earlier), ["m1", "m2"]);
}

#[test]
fn delivery_status_and_edits_are_written_once() {
    let store = Store::open_in_memory(&KEY).unwrap();
    with_chat(&store);
    store
        .insert_message(&message("m1", "c1", "k1", b"old"), Some("old words"))
        .unwrap();

    assert!(store.set_delivery_status("m1", 2).unwrap());
    assert!(
        !store.set_delivery_status("m1", 2).unwrap(),
        "no change, no event"
    );
    assert!(
        store
            .edit_message("m1", b"new", Some("fresh words"), 5)
            .unwrap()
    );

    let m = store.message("m1").unwrap().unwrap();
    assert_eq!(
        (
            m.body.as_slice(),
            m.is_edited,
            m.edited_at,
            m.delivery_status
        ),
        (&b"new"[..], true, Some(5), 2)
    );
    assert!(
        store.search("old words", 10).unwrap().is_empty(),
        "an edit replaces what is findable"
    );
    assert_eq!(store.search("fresh", 10).unwrap().len(), 1);
}

// MARK: - Search

#[test]
fn search_finds_text_in_any_script_and_treats_the_query_as_text() {
    let store = Store::open_in_memory(&KEY).unwrap();
    with_chat(&store);
    store
        .insert_message(
            &message("en", "c1", "k1", b""),
            Some("Meet me at the station"),
        )
        .unwrap();
    store
        .insert_message(
            &message("ru", "c1", "k2", b""),
            Some("Встретимся на вокзале"),
        )
        .unwrap();
    store
        .insert_message(&message("ja", "c1", "k3", b""), Some("駅で会いましょう"))
        .unwrap();
    store
        .insert_message(&message("q", "c1", "k4", b""), Some("say \"OR\" loudly"))
        .unwrap();

    let found = |q: &str| {
        store
            .search(q, 10)
            .unwrap()
            .into_iter()
            .map(|h| h.message_id)
            .collect::<Vec<_>>()
    };
    assert_eq!(found("STATION"), ["en"]);
    assert_eq!(found("вокзал"), ["ru"]);
    assert_eq!(found("会いまし"), ["ja"], "no word boundaries needed");
    assert_eq!(found("\"OR\" lou"), ["q"], "quotes and operators are text");
    assert!(found("me OR vokzal").is_empty());
}

/// Mutation: drop the delete trigger — deleted text stays findable and this reddens.
#[test]
fn what_is_deleted_is_no_longer_found() {
    let store = Store::open_in_memory(&KEY).unwrap();
    with_chat(&store);
    store.upsert_contact(&contact("p2", "Carol")).unwrap();
    store
        .upsert_chat(&chat("c2", "p2", Some(2), false))
        .unwrap();
    store
        .insert_message(&message("m1", "c1", "k1", b""), Some("secret one"))
        .unwrap();
    store
        .insert_message(&message("m2", "c1", "k2", b""), Some("secret two"))
        .unwrap();
    store
        .insert_message(&message("m3", "c2", "k1", b""), Some("secret three"))
        .unwrap();

    store.delete_message("m1").unwrap();
    assert_eq!(store.search("secret", 10).unwrap().len(), 2);
    store.delete_chat("c1").unwrap();
    assert_eq!(store.search("secret", 10).unwrap().len(), 1);
    store.delete_contact("p2").unwrap();
    assert!(store.search("secret", 10).unwrap().is_empty());
    assert!(
        store.message("m3").unwrap().is_none(),
        "the contact took its chat and messages"
    );
}

// MARK: - Lists

#[test]
fn the_chat_list_is_pinned_then_recent_then_empty() {
    let store = Store::open_in_memory(&KEY).unwrap();
    for p in ["p1", "p2", "p3", "p4"] {
        store.upsert_contact(&contact(p, p)).unwrap();
    }
    store
        .upsert_chat(&chat("old", "p1", Some(10), false))
        .unwrap();
    store
        .upsert_chat(&chat("new", "p2", Some(20), false))
        .unwrap();
    store
        .upsert_chat(&chat("empty", "p3", None, false))
        .unwrap();
    store
        .upsert_chat(&chat("pinned", "p4", Some(1), true))
        .unwrap();

    let order = store
        .chats()
        .unwrap()
        .into_iter()
        .map(|c| c.id)
        .collect::<Vec<_>>();
    assert_eq!(order, ["pinned", "new", "old", "empty"]);
}

#[test]
fn contacts_are_listed_by_the_name_shown_for_them() {
    let store = Store::open_in_memory(&KEY).unwrap();
    store.upsert_contact(&contact("1", "zed")).unwrap();
    store
        .upsert_contact(&Contact {
            local_alias: Some("Amy".into()),
            ..contact("2", "yuki")
        })
        .unwrap();
    store
        .upsert_contact(&Contact {
            is_contact: false,
            ..contact("3", "aaa")
        })
        .unwrap();
    let ids = store
        .contacts()
        .unwrap()
        .into_iter()
        .map(|c| c.id)
        .collect::<Vec<_>>();
    assert_eq!(ids, ["2", "1"]);
}

#[test]
fn a_reaction_is_one_per_person_per_message() {
    let store = Store::open_in_memory(&KEY).unwrap();
    let r = |emoji: &str, at: i64| Reaction {
        target_message_id: "m1".into(),
        reactor_user_id: "bob".into(),
        emoji: emoji.into(),
        timestamp_ms: at,
        received_at: None,
    };
    store.upsert_reaction(&r("👍", 1)).unwrap();
    store.upsert_reaction(&r("❤️", 2)).unwrap();
    assert_eq!(store.reactions("m1").unwrap(), [r("❤️", 2)]);
    store.delete_reaction("m1", "bob").unwrap();
    assert!(store.reactions("m1").unwrap().is_empty());
}

// MARK: - Peer devices

#[test]
fn a_device_keeps_its_first_account_and_an_empty_list_forgets_nothing() {
    let store = Store::open_in_memory(&KEY).unwrap();
    let d = |id: &str, account: &str| PeerDevice {
        device_id: id.into(),
        account_id: account.into(),
        identity_key: vec![1],
        first_seen_at: 1,
    };
    assert_eq!(
        store.record_peer_device(&d("d1", "alice")).unwrap(),
        Insert::Inserted
    );
    assert_eq!(
        store.record_peer_device(&d("d1", "mallory")).unwrap(),
        Insert::AlreadyPresent
    );
    store.record_peer_device(&d("d2", "alice")).unwrap();

    assert!(store.retain_peer_devices("alice", &[]).unwrap().is_empty());
    assert_eq!(store.peer_devices("alice").unwrap().len(), 2);
    assert_eq!(
        store.retain_peer_devices("alice", &["d2".into()]).unwrap(),
        ["d1"]
    );
    assert_eq!(store.peer_devices("alice").unwrap(), [d("d2", "alice")]);
    assert!(store.peer_devices("mallory").unwrap().is_empty());
}

/// Oldest first, so a single-device peer's device stays first; one bundle answer records several
/// devices in the same millisecond, and the id orders those the same way on every run.
#[test]
fn an_accounts_devices_come_oldest_first_and_ties_break_by_id() {
    let store = Store::open_in_memory(&KEY).unwrap();
    let d = |id: &str, account: &str, at: i64| PeerDevice {
        device_id: id.into(),
        account_id: account.into(),
        identity_key: vec![1],
        first_seen_at: at,
    };
    store.record_peer_device(&d("c", "alice", 5)).unwrap();
    store
        .record_peer_device(&d("zz-first", "alice", 1))
        .unwrap();
    store.record_peer_device(&d("b", "alice", 5)).unwrap();
    store.record_peer_device(&d("a", "bob", 9)).unwrap();

    let ids = |v: Vec<PeerDevice>| v.into_iter().map(|d| d.device_id).collect::<Vec<_>>();
    assert_eq!(
        ids(store.peer_devices("alice").unwrap()),
        ["zz-first", "b", "c"]
    );
    assert_eq!(
        ids(store.all_peer_devices().unwrap()),
        ["zz-first", "b", "c", "a"]
    );
}

#[test]
fn a_device_is_found_by_id_under_the_account_it_was_first_recorded_for() {
    let store = Store::open_in_memory(&KEY).unwrap();
    let d = |account: &str| PeerDevice {
        device_id: "d1".into(),
        account_id: account.into(),
        identity_key: vec![7],
        first_seen_at: 3,
    };
    assert_eq!(store.peer_device("d1").unwrap(), None);
    store.record_peer_device(&d("alice")).unwrap();
    store.record_peer_device(&d("mallory")).unwrap();
    assert_eq!(store.peer_device("d1").unwrap(), Some(d("alice")));
}

// MARK: - Observer, wipe, schema

struct Recorder {
    store: Mutex<Option<Arc<Store>>>,
    seen: Mutex<Vec<Change>>,
}

impl StoreObserver for Recorder {
    fn on_change(&self, change: Change) {
        // Reading inside the callback: it runs after the lock is released, so this must not
        // deadlock.
        if let Some(store) = self.store.lock().unwrap().as_ref() {
            store.chats().unwrap();
        }
        self.seen.lock().unwrap().push(change);
    }
}

#[test]
fn writes_are_announced_after_they_commit() {
    let store = Arc::new(Store::open_in_memory(&KEY).unwrap());
    let recorder = Arc::new(Recorder {
        store: Mutex::new(Some(store.clone())),
        seen: Mutex::new(Vec::new()),
    });
    store.set_observer(Some(recorder.clone()));

    with_chat(&store);
    store
        .insert_message(&message("m1", "c1", "k1", b""), None)
        .unwrap();
    store
        .insert_message(&message("m1", "c1", "k1", b""), None)
        .unwrap();

    let seen = recorder.seen.lock().unwrap().clone();
    assert_eq!(
        seen,
        [
            Change {
                table: Table::Contacts,
                ids: vec!["peer".into()]
            },
            Change {
                table: Table::Chats,
                ids: vec!["c1".into()]
            },
            Change {
                table: Table::Messages,
                ids: vec!["m1".into()]
            },
        ],
        "a repeat is not a change"
    );
    *recorder.store.lock().unwrap() = None;
}

#[test]
fn wipe_leaves_no_file_behind() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.db");
    let store = Store::open(&path, &KEY).unwrap();
    with_chat(&store);
    store.wipe().unwrap();
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn a_store_from_a_newer_build_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.db");
    drop(Store::open(&path, &KEY).unwrap());
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(&format!("PRAGMA key = \"x'{}'\";", "07".repeat(32)))
            .unwrap();
        conn.pragma_update(None, "user_version", Store::schema_version() + 1)
            .unwrap();
    }
    assert!(matches!(
        Store::open(&path, &KEY),
        Err(StoreError::SchemaTooNew { .. })
    ));
}

// MARK: - Server message ids

/// A receipt or decryption error names the server's id of a sealed copy; the store answers with
/// ours, in any case, until the ids are older than the server's queue.
#[test]
fn a_server_id_maps_back_to_our_message_until_it_is_forgotten() {
    let store = Store::open_in_memory(&KEY).unwrap();
    store
        .record_server_message_id("E474825E-AAAA", "8B403CE9-BBBB", 100)
        .unwrap();
    store
        .record_server_message_id("f00d-0001", "8b403ce9-bbbb", 200)
        .unwrap();

    assert_eq!(
        store.local_message_id("e474825e-aaaa").unwrap().as_deref(),
        Some("8b403ce9-bbbb")
    );
    assert_eq!(
        store.local_message_id("F00D-0001").unwrap().as_deref(),
        Some("8b403ce9-bbbb")
    );
    assert_eq!(store.local_message_id("unknown").unwrap(), None);

    assert_eq!(store.forget_server_message_ids_before(150).unwrap(), 1);
    assert_eq!(store.local_message_id("e474825e-aaaa").unwrap(), None);
    assert!(store.local_message_id("f00d-0001").unwrap().is_some());
}

// MARK: - Contact writes and our own profile (schema 2)

#[derive(Default)]
struct Changes {
    changes: Mutex<Vec<Change>>,
}

impl StoreObserver for Changes {
    fn on_change(&self, change: Change) {
        self.changes.lock().unwrap().push(change);
    }
}

fn full_contact(id: &str) -> Contact {
    Contact {
        id: id.into(),
        username: "ada".into(),
        display_name: "Ada".into(),
        local_alias: Some("A".into()),
        avatar: Some(vec![1, 2, 3]),
        known_identity_key: Some(vec![9; 32]),
        account_address: Some(vec![8; 32]),
        is_contact: true,
        is_blocked: false,
        is_sharing_with_me: true,
        am_i_sharing_with: true,
        shared_with_me_at: Some(10),
        added_at: Some(20),
        kt_status: 1,
        security_notice: 0,
        profile_edited_at_ms: 30,
        pending_avatar_ref: Some(vec![7]),
        pending_avatar_since: Some(40),
    }
}

/// Every field round-trips, the three schema-2 ones included. Mutation: drop one from
/// `CONTACT_COLUMNS`/`contact_row` or from the upsert — the row reads back different.
#[test]
fn a_contact_reads_back_as_written() {
    let store = Store::open_in_memory(&KEY).unwrap();
    store.upsert_contact(&full_contact("a")).unwrap();
    assert_eq!(store.contact("a").unwrap(), Some(full_contact("a")));
}

/// Mutation: `ON CONFLICT DO UPDATE` in `insert_contact` — the second insert overwrites the
/// alias another writer set.
#[test]
fn an_insert_never_overwrites_a_held_row() {
    let store = Store::open_in_memory(&KEY).unwrap();
    assert_eq!(
        store.insert_contact(&full_contact("a")).unwrap(),
        Insert::Inserted
    );
    assert!(store.set_contact_alias("a", Some("Mine")).unwrap());

    let mut other = full_contact("a");
    other.display_name = "Someone else".into();
    assert_eq!(
        store.insert_contact(&other).unwrap(),
        Insert::AlreadyPresent
    );

    let held = store.contact("a").unwrap().unwrap();
    assert_eq!(held.display_name, "Ada");
    assert_eq!(held.local_alias.as_deref(), Some("Mine"));
}

/// Mutation: write `replace_contact` as an upsert — the deleted row comes back.
#[test]
fn a_replace_writes_every_field_of_a_held_row_and_creates_none() {
    let store = Store::open_in_memory(&KEY).unwrap();
    store.upsert_contact(&contact("a", "Al")).unwrap();
    assert!(store.replace_contact(&full_contact("a")).unwrap());
    assert_eq!(store.contact("a").unwrap(), Some(full_contact("a")));

    assert!(!store.replace_contact(&full_contact("gone")).unwrap());
    assert_eq!(store.contact("gone").unwrap(), None);
}

#[test]
fn a_delete_says_whether_there_was_a_row() {
    let store = Store::open_in_memory(&KEY).unwrap();
    store.upsert_contact(&contact("a", "Al")).unwrap();
    assert!(store.delete_contact("a").unwrap());
    assert!(!store.delete_contact("a").unwrap());
}

/// Mutation: `known_identity_key IS NOT NULL` again — the empty key is a pin.
#[test]
fn an_empty_identity_key_pins_nothing() {
    let store = Store::open_in_memory(&KEY).unwrap();
    store.upsert_contact(&full_contact("p")).unwrap();
    let mut empty = contact("e", "E");
    empty.known_identity_key = Some(Vec::new());
    store.upsert_contact(&empty).unwrap();
    store.upsert_contact(&contact("none", "N")).unwrap();
    assert_eq!(
        store.identity_key_pins().unwrap(),
        vec![IdentityKeyPin {
            contact_id: "p".into(),
            key: vec![9; 32]
        }]
    );
}

/// A write names its fields and leaves the rest. Mutation: implement a setter as read, change,
/// `upsert_contact` — a concurrent writer of another field is undone; here, a setter that
/// rewrites more than its fields changes the row beyond the one field.
#[test]
fn each_contact_write_changes_only_its_fields() {
    let store = Store::open_in_memory(&KEY).unwrap();
    store.upsert_contact(&full_contact("a")).unwrap();
    let mut expected = full_contact("a");

    assert!(store.set_contact_blocked("a", true).unwrap());
    expected.is_blocked = true;
    assert!(store.set_contact_alias("a", None).unwrap());
    expected.local_alias = None;
    assert!(store.set_sharing_with("a", false).unwrap());
    expected.am_i_sharing_with = false;
    assert!(store.set_identity_key("a", Some(&[5; 32])).unwrap());
    expected.known_identity_key = Some(vec![5; 32]);
    assert!(store.set_kt_status("a", 2).unwrap());
    expected.kt_status = 2;
    assert!(store.set_account_address("a", None).unwrap());
    expected.account_address = None;
    assert!(store.set_security_notice("a", 1).unwrap());
    expected.security_notice = 1;
    assert!(store.set_contact_names("a", "ada2", "Ada Two").unwrap());
    expected.username = "ada2".into();
    expected.display_name = "Ada Two".into();
    assert!(
        store
            .set_contact_avatar("a", Some(&[4]), None, None)
            .unwrap()
    );
    expected.avatar = Some(vec![4]);
    expected.pending_avatar_ref = None;
    expected.pending_avatar_since = None;

    assert_eq!(store.contact("a").unwrap(), Some(expected));
}

/// An announced avatar waits beside the one shown; its download replaces the avatar only while
/// it is still the one waiting. Mutations: drop `pending_avatar_ref = ?2` from the completion —
/// the late download overwrites; drop it from the drop — the newer announcement is lost.
#[test]
fn an_avatar_lands_only_while_it_is_the_one_waiting() {
    let store = Store::open_in_memory(&KEY).unwrap();
    let mut c = contact("a", "Al");
    c.avatar = Some(vec![1]);
    c.pending_avatar_ref = None;
    c.pending_avatar_since = None;
    store.upsert_contact(&c).unwrap();

    assert!(store.set_pending_avatar("a", &[10], 100).unwrap());
    let held = store.contact("a").unwrap().unwrap();
    assert_eq!(
        held.avatar,
        Some(vec![1]),
        "the shown avatar stays while one downloads"
    );
    assert_eq!(held.pending_avatar_ref, Some(vec![10]));
    assert_eq!(held.pending_avatar_since, Some(100));

    // A newer profile announces another while the first downloads.
    assert!(store.set_pending_avatar("a", &[11], 200).unwrap());
    assert!(!store.complete_pending_avatar("a", &[10], &[2]).unwrap());
    assert!(!store.drop_pending_avatar("a", &[10]).unwrap());
    let held = store.contact("a").unwrap().unwrap();
    assert_eq!(held.avatar, Some(vec![1]));
    assert_eq!(held.pending_avatar_ref, Some(vec![11]));

    // The current one lands.
    assert!(store.complete_pending_avatar("a", &[11], &[3]).unwrap());
    let held = store.contact("a").unwrap().unwrap();
    assert_eq!(held.avatar, Some(vec![3]));
    assert_eq!(held.pending_avatar_ref, None);
    assert_eq!(held.pending_avatar_since, None);

    // One that is gone ends the wait and keeps the avatar.
    assert!(store.set_pending_avatar("a", &[12], 300).unwrap());
    assert!(store.drop_pending_avatar("a", &[12]).unwrap());
    let held = store.contact("a").unwrap().unwrap();
    assert_eq!(held.avatar, Some(vec![3]));
    assert_eq!(held.pending_avatar_ref, None);
    assert_eq!(held.pending_avatar_since, None);

    // No such row.
    assert!(
        !store
            .complete_pending_avatar("nobody", &[12], &[4])
            .unwrap()
    );
    assert!(!store.drop_pending_avatar("nobody", &[12]).unwrap());
}

/// Writing the avatar alone leaves an announced one waiting. Mutation: make it clear the
/// pending columns as `set_contact_avatar` does — the wait is lost.
#[test]
fn the_avatar_alone_keeps_the_one_waiting() {
    let store = Store::open_in_memory(&KEY).unwrap();
    store.upsert_contact(&contact("a", "Al")).unwrap();
    assert!(store.set_pending_avatar("a", &[10], 100).unwrap());
    assert!(
        store
            .set_contact_avatar_keeping_pending("a", Some(&[5]))
            .unwrap()
    );
    let held = store.contact("a").unwrap().unwrap();
    assert_eq!(held.avatar, Some(vec![5]));
    assert_eq!(held.pending_avatar_ref, Some(vec![10]));
    assert_eq!(held.pending_avatar_since, Some(100));
    assert!(
        !store
            .set_contact_avatar_keeping_pending("nobody", None)
            .unwrap()
    );
}

/// A shared profile turns sharing on and writes the name and both times.
#[test]
fn a_shared_profile_is_applied_whole() {
    let store = Store::open_in_memory(&KEY).unwrap();
    let mut c = contact("a", "");
    c.is_sharing_with_me = false;
    store.upsert_contact(&c).unwrap();
    assert!(store.apply_shared_profile("a", "Ada", 100, 200).unwrap());
    let read = store.contact("a").unwrap().unwrap();
    assert!(read.is_sharing_with_me);
    assert_eq!(read.display_name, "Ada");
    assert_eq!(read.shared_with_me_at, Some(100));
    assert_eq!(read.profile_edited_at_ms, 200);
}

/// Marking a contact keeps the date it was first added. Mutation: drop the `COALESCE`.
#[test]
fn marking_a_contact_keeps_when_it_was_added() {
    let store = Store::open_in_memory(&KEY).unwrap();
    let mut c = contact("a", "Ada");
    c.is_contact = false;
    c.added_at = Some(5);
    store.upsert_contact(&c).unwrap();
    store
        .upsert_contact(&Contact {
            id: "b".into(),
            ..Default::default()
        })
        .unwrap();

    assert!(store.mark_contact("a", 99).unwrap());
    assert!(store.mark_contact("b", 99).unwrap());
    let a = store.contact("a").unwrap().unwrap();
    assert!(a.is_contact);
    assert_eq!(a.added_at, Some(5));
    assert_eq!(store.contact("b").unwrap().unwrap().added_at, Some(99));
}

/// A write to a row that does not exist reports it, creates nothing and announces nothing.
/// Mutation: notify unconditionally — observers rebuild for a row that is not there.
#[test]
fn a_write_to_no_row_is_reported_and_silent() {
    let store = Store::open_in_memory(&KEY).unwrap();
    let seen = Arc::new(Changes::default());
    store.set_observer(Some(seen.clone()));
    assert!(!store.set_contact_blocked("nobody", true).unwrap());
    assert_eq!(store.contact("nobody").unwrap(), None);
    assert!(seen.changes.lock().unwrap().is_empty());
}

/// Every write names its table and row. Mutation: drop the notify in `update_contact`.
#[test]
fn contact_writes_are_announced() {
    let store = Store::open_in_memory(&KEY).unwrap();
    store.upsert_contact(&full_contact("a")).unwrap();
    let seen = Arc::new(Changes::default());
    store.set_observer(Some(seen.clone()));
    store.set_contact_alias("a", Some("B")).unwrap();
    assert_eq!(
        *seen.changes.lock().unwrap(),
        vec![Change {
            table: Table::Contacts,
            ids: vec!["a".into()]
        }]
    );
}

/// The list of contacts is people marked as contacts; every row is everyone we hold a row for.
#[test]
fn every_row_includes_people_who_are_not_contacts() {
    let store = Store::open_in_memory(&KEY).unwrap();
    store.upsert_contact(&contact("b", "Bea")).unwrap();
    let mut stranger = contact("a", "Al");
    stranger.is_contact = false;
    store.upsert_contact(&stranger).unwrap();

    let ids = |rows: Vec<Contact>| rows.into_iter().map(|c| c.id).collect::<Vec<_>>();
    assert_eq!(ids(store.contacts().unwrap()), vec!["b"]);
    assert_eq!(ids(store.every_contact(None).unwrap()), vec!["a", "b"]);
    // A client may hold a row for its own account; the caller names it to leave it out.
    // Mutation: drop `id IS NOT ?1` — "a" comes back.
    assert_eq!(ids(store.every_contact(Some("a")).unwrap()), vec!["b"]);
}

/// The narrow reads answer from the field they are named for.
#[test]
fn pins_pending_avatars_and_sharing_are_found_by_their_field() {
    let store = Store::open_in_memory(&KEY).unwrap();
    store.upsert_contact(&full_contact("a")).unwrap();
    store.upsert_contact(&contact("b", "Bea")).unwrap();

    assert_eq!(
        store.identity_key_pins().unwrap(),
        vec![IdentityKeyPin {
            contact_id: "a".into(),
            key: vec![9; 32]
        }]
    );
    let pending = store.contacts_with_pending_avatar().unwrap();
    assert_eq!(
        pending.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(),
        vec!["a"]
    );
    assert_eq!(store.sharing_with(None).unwrap(), vec!["a"]);
    // Mutation: drop `id IS NOT ?1` from sharing_with — our own row is shared with.
    assert_eq!(store.sharing_with(Some("a")).unwrap(), Vec::<String>::new());
    assert_eq!(store.sharing_with(Some("b")).unwrap(), vec!["a"]);
}

/// Our profile is one row, not a contact. Mutation: drop the `one = 1` key — a second set adds a
/// row and the read takes either.
#[test]
fn our_profile_is_one_row_and_not_a_contact() {
    let store = Store::open_in_memory(&KEY).unwrap();
    assert_eq!(store.own_profile().unwrap(), None);
    let seen = Arc::new(Changes::default());
    store.set_observer(Some(seen.clone()));

    let mut me = OwnProfile {
        account_id: "me".into(),
        username: "max".into(),
        display_name: "Max".into(),
        avatar: None,
        profile_edited_at_ms: 1,
    };
    store.set_own_profile(&me).unwrap();
    me.display_name = "Maxim".into();
    me.profile_edited_at_ms = 2;
    store.set_own_profile(&me).unwrap();

    assert_eq!(store.own_profile().unwrap(), Some(me));
    assert!(store.every_contact(None).unwrap().is_empty());
    assert_eq!(
        seen.changes.lock().unwrap().last(),
        Some(&Change {
            table: Table::OwnProfile,
            ids: vec!["me".into()]
        })
    );
}

// MARK: - Chat writes (schema 3)

fn store_with_peer(peer: &str) -> Store {
    let store = Store::open_in_memory(&KEY).unwrap();
    store.upsert_contact(&contact(peer, peer)).unwrap();
    store
}

/// One chat per peer, however it is asked for. Mutation: make `chats_by_peer` not unique — the
/// second insert adds a chat and `chat_for_peer` answers with either.
#[test]
fn a_peer_has_one_chat() {
    let store = store_with_peer("p");
    assert_eq!(
        store.insert_chat(&chat("c1", "p", None, false)).unwrap(),
        Insert::Inserted
    );
    assert_eq!(
        store.insert_chat(&chat("c2", "p", Some(5), false)).unwrap(),
        Insert::AlreadyPresent
    );
    assert_eq!(
        store.insert_chat(&chat("c1", "p", Some(5), false)).unwrap(),
        Insert::AlreadyPresent,
        "an insert never replaces"
    );
    assert_eq!(
        store.chat_for_peer("p").unwrap(),
        Some(chat("c1", "p", None, false))
    );
    assert!(store.upsert_chat(&chat("c3", "p", None, false)).is_err());
    assert_eq!(store.chats().unwrap().len(), 1);
    assert_eq!(store.chat_for_peer("nobody").unwrap(), None);
}

/// The preview is set whatever it was, back in time too, and cleared when no message is left.
#[test]
fn the_preview_is_set_and_cleared() {
    let store = store_with_peer("p");
    store.upsert_chat(&chat("c", "p", None, false)).unwrap();
    let preview = |s: &Store| {
        let c = s.chat("c").unwrap().unwrap();
        (c.last_message_text, c.last_message_time)
    };

    assert!(
        store
            .set_chat_preview("c", Some("newer"), Some(20))
            .unwrap()
    );
    assert_eq!(preview(&store), (Some("newer".into()), Some(20)));
    assert!(store.set_chat_preview("c", Some("left"), Some(3)).unwrap());
    assert_eq!(preview(&store), (Some("left".into()), Some(3)));
    assert!(store.set_chat_preview("c", None, None).unwrap());
    assert_eq!(preview(&store), (None, None));
}

/// Every arriving message counts, from whichever thread. Mutation: implement the increment as a
/// read and a write back — increments are lost and the total falls short.
#[test]
fn unread_counts_every_increment() {
    let store = Arc::new(store_with_peer("p"));
    store.upsert_chat(&chat("c", "p", None, false)).unwrap();
    let threads = (0..8)
        .map(|_| {
            let store = store.clone();
            std::thread::spawn(move || {
                for _ in 0..50 {
                    assert!(store.increment_unread("c").unwrap());
                }
            })
        })
        .collect::<Vec<_>>();
    for t in threads {
        t.join().unwrap();
    }
    assert_eq!(store.chat("c").unwrap().unwrap().unread_count, 400);
    assert!(store.set_unread("c", 0).unwrap());
    assert_eq!(store.chat("c").unwrap().unwrap().unread_count, 0);
}

/// Each chat write changes its fields and nothing else, announces its chat, and reports a missing
/// one without announcing it. Mutation: write `is_pinned` from `set_unread`, or notify
/// unconditionally in `update_chat`.
#[test]
fn each_chat_write_changes_only_its_fields() {
    let store = store_with_peer("p");
    let mut expected = Chat {
        id: "c".into(),
        peer_id: "p".into(),
        last_message_text: Some("hi".into()),
        last_message_time: Some(7),
        is_pinned: false,
        unread_count: 3,
    };
    store.upsert_chat(&expected).unwrap();
    assert_eq!(store.chat("c").unwrap(), Some(expected.clone()));
    let seen = Arc::new(Changes::default());
    store.set_observer(Some(seen.clone()));

    assert!(store.set_chat_pinned("c", true).unwrap());
    expected.is_pinned = true;
    assert!(store.set_unread("c", 5).unwrap());
    expected.unread_count = 5;
    assert!(store.increment_unread("c").unwrap());
    expected.unread_count = 6;
    assert_eq!(store.chat("c").unwrap(), Some(expected));

    for missing in [
        store.set_chat_pinned("nobody", true).unwrap(),
        store.increment_unread("nobody").unwrap(),
        store.set_chat_preview("nobody", None, None).unwrap(),
    ] {
        assert!(!missing);
    }
    let changes = seen.changes.lock().unwrap();
    assert_eq!(changes.len(), 3);
    assert!(
        changes
            .iter()
            .all(|c| c.table == Table::Chats && c.ids == ["c"])
    );
}

// MARK: - Messages domain (0.37.0)

/// A store with one chat `c` and messages `m1…m{n}`, ours, keyed `k1…k{n}`.
fn with_messages(n: usize) -> Store {
    let store = store_with_peer("p");
    store.upsert_chat(&chat("c", "p", None, false)).unwrap();
    for i in 1..=n {
        let mut m = message(&format!("m{i}"), "c", &format!("k{i}"), b"x");
        m.is_sent_by_me = true;
        store.insert_message(&m, None).unwrap();
    }
    store
}

fn status(store: &Store, id: &str) -> i16 {
    store.message(id).unwrap().unwrap().delivery_status
}

/// A transport failure is ignorance, not a negative result: the attempt statuses move among
/// themselves, and none overwrites evidence. Mutation: drop the rank condition in
/// `set_delivery_status` — a queued write demotes a delivered message.
#[test]
fn ignorance_never_overwrites_evidence() {
    let store = with_messages(1);
    for (write, lands) in [
        (QUEUED, true),
        (FAILED, true),
        (SENDING, true),
        (SENT, true),
        (QUEUED, false),
        (FAILED, false),
        (DELIVERED, true),
        (SENT, false),
        (QUEUED, false),
        (DELIVERED, false),
    ] {
        assert_eq!(
            store.set_delivery_status("m1", write).unwrap(),
            lands,
            "write {write}"
        );
    }
    assert_eq!(status(&store, "m1"), DELIVERED);
    assert!(!store.set_delivery_status("nothing", SENT).unwrap());
}

/// The SQL rank and the Rust rank are one rule: every pair of statuses lands exactly when the
/// Rust rule says it may. Mutation: rank `DELIVERED` 1 in `RANK_OF_STORED_STATUS` — a sent
/// write then replaces a delivered one.
#[test]
fn the_status_rule_is_one_rule() {
    let all = [SENDING, SENT, DELIVERED, QUEUED, FAILED];
    for from in all {
        for to in all {
            let store = with_messages(1);
            // From `SENDING` every status is reachable: it ranks lowest.
            store.set_delivery_status("m1", from).unwrap();
            assert_eq!(status(&store, "m1"), from);
            let lands = store.set_delivery_status("m1", to).unwrap();
            let rule = from != to && delivery::evidence_rank(to) >= delivery::evidence_rank(from);
            assert_eq!(lands, rule, "{from} → {to}");
        }
    }
}

/// A session archive keeps what the peer confirmed, queues the rest while attempts last, and
/// gives up after — the one write allowed to lower `SENT`. Mutation: return `Resend` for
/// `DELIVERED` in `after_session_archive`.
#[test]
fn a_session_archive_keeps_the_confirmed_and_requeues_the_rest() {
    let store = with_messages(3);
    store.set_delivery_status("m1", DELIVERED).unwrap();
    store.set_delivery_status("m2", SENT).unwrap();
    store.set_delivery_status("m3", SENT).unwrap();
    store.set_retry_count("m3", 3).unwrap();

    assert_eq!(
        store.apply_session_archive("m1", 3).unwrap(),
        Some(ArchiveOutcome::Keep)
    );
    assert_eq!(
        store.apply_session_archive("m2", 3).unwrap(),
        Some(ArchiveOutcome::Resend)
    );
    assert_eq!(
        store.apply_session_archive("m3", 3).unwrap(),
        Some(ArchiveOutcome::GiveUp)
    );
    assert_eq!(
        [
            status(&store, "m1"),
            status(&store, "m2"),
            status(&store, "m3")
        ],
        [DELIVERED, QUEUED, FAILED]
    );
    assert_eq!(store.apply_session_archive("nothing", 3).unwrap(), None);
}

/// Every attempt counts, from whichever thread. Mutation: read, add and write back.
#[test]
fn retries_count_every_attempt() {
    let store = Arc::new(with_messages(1));
    let threads = (0..8)
        .map(|_| {
            let store = store.clone();
            std::thread::spawn(move || {
                for _ in 0..25 {
                    assert!(store.increment_retry_count("m1").unwrap().is_some());
                }
            })
        })
        .collect::<Vec<_>>();
    for t in threads {
        t.join().unwrap();
    }
    assert_eq!(store.message("m1").unwrap().unwrap().retry_count, 200);
    assert_eq!(store.increment_retry_count("nothing").unwrap(), None);
}

/// Each message write changes its fields and nothing else, and announces its message once.
/// Mutation: write `retry_count` from `set_order_key`, or announce a write that changed nothing.
#[test]
fn each_message_write_changes_only_its_fields() {
    let store = with_messages(1);
    let mut expected = store.message("m1").unwrap().unwrap();
    let seen = Arc::new(Changes::default());
    store.set_observer(Some(seen.clone()));

    // The count first: a later write that touched it would show.
    assert!(store.set_retry_count("m1", 2).unwrap());
    expected.retry_count = 2;
    assert!(store.set_order_key("m1", "server-7").unwrap());
    expected.order_key = "server-7".into();
    assert!(
        store
            .set_transcript("m1", Some("hello"), Some("en"), Some(9))
            .unwrap()
    );
    expected.transcript_text = Some("hello".into());
    expected.transcript_language = Some("en".into());
    expected.transcript_generated_at = Some(9);
    assert_eq!(store.message("m1").unwrap(), Some(expected.clone()));

    // The same values again: nothing changed, nothing announced.
    assert!(!store.set_order_key("m1", "server-7").unwrap());
    assert!(!store.set_retry_count("m1", 2).unwrap());
    assert!(
        !store
            .set_transcript("m1", Some("hello"), Some("en"), Some(9))
            .unwrap()
    );
    assert!(store.set_transcript("m1", None, None, None).unwrap());
    expected.transcript_text = None;
    expected.transcript_language = None;
    expected.transcript_generated_at = None;
    assert_eq!(store.message("m1").unwrap(), Some(expected));

    let changes = seen.changes.lock().unwrap();
    assert_eq!(changes.len(), 4);
    assert!(
        changes
            .iter()
            .all(|c| c.table == Table::Messages && c.ids == ["m1"])
    );
}

/// The window a transcript holds is read again forwards from its first row, that row included.
/// Mutation: `>` for `>=` in `messages_from` — the first row is lost.
#[test]
fn a_window_reads_forward_from_its_first_row() {
    let store = with_messages(5);
    let page = store.messages_from("c", ("k2", "m2"), 10).unwrap();
    assert_eq!(
        page.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
        ["m2", "m3", "m4", "m5"]
    );
    let short = store.messages_from("c", ("k2", "m2"), 2).unwrap();
    assert_eq!(
        short.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
        ["m2", "m3"]
    );
}

/// What waits to be sent: our queued messages, and failed ones with attempts left. Mutation:
/// drop `retry_count < ceiling` — a message out of attempts is sent forever.
#[test]
fn pending_sends_are_ours_queued_or_failed_with_attempts_left() {
    let store = with_messages(5);
    store.set_delivery_status("m1", QUEUED).unwrap();
    store.set_delivery_status("m2", FAILED).unwrap();
    store.set_delivery_status("m3", FAILED).unwrap();
    store.set_retry_count("m3", 3).unwrap();
    store.set_delivery_status("m4", SENT).unwrap();
    let mut theirs = message("t1", "c", "k0", b"x");
    theirs.delivery_status = QUEUED;
    store.insert_message(&theirs, None).unwrap();

    let ids = |v: Vec<Message>| v.into_iter().map(|m| m.id).collect::<Vec<_>>();
    assert_eq!(
        ids(store.pending_sends(Some("c"), 3, 50).unwrap()),
        ["m1", "m2"]
    );
    assert_eq!(ids(store.pending_sends(None, 3, 50).unwrap()), ["m1", "m2"]);
    assert!(
        store
            .pending_sends(Some("other"), 3, 50)
            .unwrap()
            .is_empty()
    );
}

/// What a launch fails as stuck: ours, in the status asked, nothing else. Mutations: drop
/// `is_sent_by_me = 1` — a peer's message is failed; drop the status — a delivered one is.
#[test]
fn own_messages_in_status_are_ours_in_that_status_only() {
    let store = with_messages(4);
    store.set_delivery_status("m1", QUEUED).unwrap();
    store.set_delivery_status("m3", SENT).unwrap();
    let mut theirs = message("t1", "c", "k0", b"x");
    theirs.delivery_status = SENDING;
    store.insert_message(&theirs, None).unwrap();

    let ids = |v: Vec<Message>| v.into_iter().map(|m| m.id).collect::<Vec<_>>();
    assert_eq!(
        ids(store.own_messages_in_status(SENDING, 50).unwrap()),
        ["m2", "m4"]
    );
    assert_eq!(
        ids(store.own_messages_in_status(SENDING, 1).unwrap()),
        ["m2"]
    );
    assert_eq!(
        ids(store.own_messages_in_status(QUEUED, 50).unwrap()),
        ["m1"]
    );
}

/// A history snapshot reads every message of every chat a page at a time, and the count agrees.
/// Mutation: page with `>=` — every page after the first repeats a row.
#[test]
fn export_pages_run_through_every_chat_once() {
    let store = with_messages(3);
    store.upsert_contact(&contact("q", "q")).unwrap();
    store.upsert_chat(&chat("d", "q", None, false)).unwrap();
    store
        .insert_message(&message("n1", "d", "k2a", b"x"), None)
        .unwrap();

    let mut seen = Vec::new();
    let mut after: Option<(String, String)> = None;
    // Bounded: a page that repeats a row would otherwise loop forever instead of failing.
    for _ in 0..10 {
        let page = store
            .all_messages_after(after.as_ref().map(|(k, i)| (k.as_str(), i.as_str())), 2)
            .unwrap();
        let Some(last) = page.last() else { break };
        after = Some((last.order_key.clone(), last.id.clone()));
        seen.extend(page.into_iter().map(|m| m.id));
    }
    assert_eq!(seen, ["m1", "m2", "n1", "m3"]);
    assert_eq!(store.message_count().unwrap(), 4);
}

/// Only a reaction whose message never came is forgotten — and only once it has waited past the
/// cutoff; a reaction on a message the store holds is kept however old, as is one with no receipt
/// time. Mutation: drop the case-insensitive `NOT EXISTS` — the reaction on `M2-UPPER` expires; drop
/// both — every old reaction expires. (The exact one is for the index, not for the answer.)
#[test]
fn only_reactions_whose_message_never_came_expire() {
    let store = with_messages(1); // holds "m1"
    let mut upper = message("M2-UPPER", "c", "k2", b"x");
    upper.is_sent_by_me = true;
    store.insert_message(&upper, None).unwrap();
    let reaction = |target: &str, who: &str, received: Option<i64>| Reaction {
        target_message_id: target.into(),
        reactor_user_id: who.into(),
        emoji: "👍".into(),
        timestamp_ms: 1,
        received_at: received,
    };
    store
        .upsert_reaction(&reaction("m1", "old-on-held", Some(100)))
        .unwrap();
    store
        .upsert_reaction(&reaction("m2-upper", "old-on-held-other-case", Some(100)))
        .unwrap();
    store
        .upsert_reaction(&reaction("gone", "old-orphan", Some(100)))
        .unwrap();
    store
        .upsert_reaction(&reaction("gone", "new-orphan", Some(900)))
        .unwrap();
    store
        .upsert_reaction(&reaction("gone", "ours", None))
        .unwrap();

    assert_eq!(store.expire_reactions(500).unwrap(), 1);
    let mut who = store
        .all_reactions()
        .unwrap()
        .into_iter()
        .map(|r| r.reactor_user_id)
        .collect::<Vec<_>>();
    who.sort();
    assert_eq!(
        who,
        [
            "new-orphan",
            "old-on-held",
            "old-on-held-other-case",
            "ours"
        ]
    );
    assert_eq!(store.expire_reactions(500).unwrap(), 0);
}

/// A chat's reactions in one read, its messages only. Mutation: drop `m.chat_id = ?1` — another
/// chat's reaction comes along.
#[test]
fn a_chats_reactions_come_in_one_read() {
    let store = with_messages(2); // chat "c": m1, m2
    store.upsert_contact(&contact("q", "q")).unwrap();
    store.upsert_chat(&chat("d", "q", None, false)).unwrap();
    store
        .insert_message(&message("n1", "d", "k1", b"x"), None)
        .unwrap();
    let reaction = |target: &str, who: &str, at: i64| Reaction {
        target_message_id: target.into(),
        reactor_user_id: who.into(),
        emoji: "🔥".into(),
        timestamp_ms: at,
        received_at: None,
    };
    store.upsert_reaction(&reaction("m2", "b", 2)).unwrap();
    store.upsert_reaction(&reaction("m1", "a", 5)).unwrap();
    store.upsert_reaction(&reaction("m1", "z", 1)).unwrap();
    store
        .upsert_reaction(&reaction("n1", "other-chat", 1))
        .unwrap();

    let got = store
        .reactions_in_chat("c")
        .unwrap()
        .into_iter()
        .map(|r| (r.target_message_id, r.reactor_user_id))
        .collect::<Vec<_>>();
    let pairs = |v: &[(&str, &str)]| {
        v.iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect::<Vec<_>>()
    };
    assert_eq!(got, pairs(&[("m1", "z"), ("m1", "a"), ("m2", "b")]));
}

/// Counted per chat. Mutation: count every message.
#[test]
fn messages_are_counted_per_chat() {
    let store = with_messages(3);
    store.upsert_contact(&contact("q", "q")).unwrap();
    store.upsert_chat(&chat("d", "q", None, false)).unwrap();
    store
        .insert_message(&message("n1", "d", "k1", b"x"), None)
        .unwrap();
    assert_eq!(store.chat_message_count("c").unwrap(), 3);
    assert_eq!(store.chat_message_count("d").unwrap(), 1);
    assert_eq!(store.chat_message_count("none").unwrap(), 0);
}

/// A body read late replaces what is stored and what is findable, and does not mark the message
/// edited — it says what it said all along. Mutation: route `set_message_body` through the edit
/// branch — the message reads as edited.
#[test]
fn a_body_read_late_is_not_an_edit() {
    let store = with_messages(1);
    store
        .insert_message(&message("u1", "c", "k9", b""), None)
        .unwrap();
    assert!(
        store
            .set_message_body("u1", b"recovered", Some("recovered words"))
            .unwrap()
    );
    let m = store.message("u1").unwrap().unwrap();
    assert_eq!(
        (m.body.as_slice(), m.is_edited, m.edited_at),
        (&b"recovered"[..], false, None)
    );
    assert_eq!(
        store.search("recovered", 10).unwrap().len(),
        1,
        "now findable"
    );
    assert!(!store.set_message_body("nothing", b"x", None).unwrap());

    // An edit still marks the message, through the same path.
    assert!(
        store
            .edit_message("u1", b"edited", Some("edited"), 7)
            .unwrap()
    );
    let m = store.message("u1").unwrap().unwrap();
    assert_eq!((m.is_edited, m.edited_at), (true, Some(7)));
    assert!(
        store.search("recovered", 10).unwrap().is_empty(),
        "the old text is no longer findable"
    );
}

// MARK: - Service tables (schema 4)

/// A processed envelope is remembered once, by its exact id, and forgotten past the window.
/// Mutation: `INSERT OR REPLACE` — the second mark moves the time and the prune keeps the row;
/// `<=` in the prune — the row at the cutoff goes.
#[test]
fn a_processed_envelope_is_remembered_until_the_window_closes() {
    let store = Store::open_in_memory(&KEY).unwrap();
    assert!(store.mark_processed("Env-1", "s", 100).unwrap());
    assert!(
        !store.mark_processed("Env-1", "s", 900).unwrap(),
        "already here"
    );
    assert!(store.mark_processed("env-2", "s", 500).unwrap());
    assert!(store.is_processed("Env-1").unwrap());
    assert!(
        !store.is_processed("env-1").unwrap(),
        "envelope ids compare exactly"
    );
    let mut ids = store.processed_message_ids().unwrap();
    ids.sort();
    assert_eq!(ids, ["Env-1", "env-2"]);

    assert_eq!(
        store.forget_processed_before(500).unwrap(),
        1,
        "the first time is kept"
    );
    assert!(!store.is_processed("Env-1").unwrap());
    assert!(
        store.is_processed("env-2").unwrap(),
        "at the cutoff is kept"
    );
}

/// Part `index` of "one two three", sent in three.
fn part(message: &str, index: u16) -> MessagePart {
    MessagePart {
        content_type: 1,
        message_id: message.into(),
        index,
        total: 3,
        length: 13,
        body: [&b"one "[..], b"two ", b"three"][usize::from(index)].into(),
    }
}

fn complete(body: &str) -> PartOutcome {
    PartOutcome::Complete(body.into())
}

/// Parts are joined by index whatever order they came in, kept apart by sender and by message, and
/// the copy held is the one that stays. A message given out is held until it is handled.
/// Mutations: `ORDER BY received_at` in the join; drop `sender_id` from `held_parts`;
/// `INSERT OR REPLACE`; delete the parts at the join; delete an unfinished set when one is handled.
#[test]
fn a_message_in_parts_is_put_together_once() {
    let store = Store::open_in_memory(&KEY).unwrap();
    let accept = |sender: &str, p: MessagePart, at| store.accept_message_part(sender, p, at);
    assert_eq!(accept("a", part("m", 2), 10).unwrap(), PartOutcome::Waiting);
    assert_eq!(accept("a", part("m", 0), 20).unwrap(), PartOutcome::Waiting);
    let again = MessagePart {
        body: b"ONE ".into(),
        ..part("m", 0)
    };
    assert_eq!(accept("a", again, 30).unwrap(), PartOutcome::Waiting);
    assert_eq!(
        accept("b", part("m", 1), 40).unwrap(),
        PartOutcome::Waiting,
        "another sender's part does not complete it"
    );
    assert_eq!(
        accept("a", part("n", 1), 40).unwrap(),
        PartOutcome::Waiting,
        "nor does another message's"
    );
    assert_eq!(
        accept("a", part("m", 1), 50).unwrap(),
        complete("one two three")
    );
    assert_eq!(
        accept("a", part("m", 1), 60).unwrap(),
        complete("one two three"),
        "given out again until it is handled"
    );

    store.opened_handled("envelope", Some("m")).unwrap();
    assert_eq!(
        accept("a", part("m", 1), 70).unwrap(),
        PartOutcome::Waiting,
        "nothing of the first is left"
    );
    assert_eq!(accept("b", part("m", 0), 80).unwrap(), PartOutcome::Waiting);
    assert_eq!(
        accept("b", part("m", 2), 90).unwrap(),
        complete("one two three"),
        "an unfinished one of the same id stayed"
    );
}

/// A resend encoded anew has another length under the same id. Its parts replace the ones held.
/// Mutation: keep them — the two sendings never complete.
#[test]
fn another_sending_of_the_message_replaces_the_parts_held() {
    let store = Store::open_in_memory(&KEY).unwrap();
    let anew = |index: u16, body: &[u8]| MessagePart {
        total: 2,
        length: 6,
        body: body.into(),
        ..part("m", index)
    };
    let accept = |p| store.accept_message_part("a", p, 1).unwrap();
    assert_eq!(accept(part("m", 0)), PartOutcome::Waiting);
    assert_eq!(accept(part("m", 1)), PartOutcome::Waiting);
    assert_eq!(accept(anew(0, b"new")), PartOutcome::Waiting);
    assert_eq!(accept(anew(1, b"er!")), complete("newer!"));
}

/// A whole message passes through and is not written; damaged ones leave nothing behind.
/// Mutations: drop the length check in `joined`, or its `truncate`.
#[test]
fn a_whole_message_passes_and_a_damaged_one_leaves_nothing() {
    let store = Store::open_in_memory(&KEY).unwrap();
    let accept = |p| store.accept_message_part("a", p, 1).unwrap();
    let whole = MessagePart {
        total: 1,
        length: 4,
        ..part("w", 0)
    };
    assert_eq!(accept(whole.clone()), complete("one "));
    assert_eq!(
        accept(MessagePart { index: 1, ..whole }),
        PartOutcome::Refused
    );

    let sized = |length: u32, index: u16| MessagePart {
        total: 2,
        length,
        ..part("d", index)
    };
    assert_eq!(accept(sized(9, 0)), PartOutcome::Waiting);
    assert_eq!(accept(sized(9, 1)), PartOutcome::Refused, "8 bytes for 9");
    assert_eq!(accept(sized(6, 0)), PartOutcome::Waiting);
    assert_eq!(accept(sized(6, 1)), complete("one tw"), "padding is cut");
    store.opened_handled("envelope", Some("d")).unwrap();
    assert_eq!(store.give_up_message_parts(i64::MAX).unwrap(), vec![]);
}

/// A half-arrived message outlives the process: its parts cannot be decrypted again.
#[test]
fn parts_outlive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("construct.db");
    let store = Store::open(&path, &KEY).unwrap();
    for index in [0, 2] {
        store.accept_message_part("a", part("m", index), 1).unwrap();
    }
    drop(store);
    let store = Store::open(&path, &KEY).unwrap();
    assert_eq!(
        store.accept_message_part("a", part("m", 1), 2).unwrap(),
        complete("one two three")
    );
}

/// A message is given up whole, seven days after its first part, and named.
/// Mutations: `<=` — the one exactly seven days old goes; give up single parts — the fresh part of
/// "old" stays.
#[test]
fn a_message_never_completed_is_given_up_whole_and_named() {
    const WEEK: i64 = 7 * 24 * 60 * 60 * 1000;
    let store = Store::open_in_memory(&KEY).unwrap();
    for (message, index, at) in [("old", 0, 9), ("old", 1, WEEK), ("edge", 0, 10)] {
        store
            .accept_message_part("a", part(message, index), at)
            .unwrap();
    }
    assert_eq!(
        store.give_up_message_parts(WEEK + 10).unwrap(),
        vec![LostMessage {
            sender_id: "a".into(),
            message_id: "old".into(),
            held: 2,
            total: 3,
        }]
    );
    assert_eq!(store.give_up_message_parts(WEEK + 10).unwrap(), vec![]);
    assert_eq!(store.give_up_message_parts(WEEK + 11).unwrap().len(), 1);
}

/// What we wrote to "peer" on another device of ours: the copy this device gets.
fn own_copy(id: &str) -> Message {
    Message {
        is_sent_by_me: true,
        from_user_id: "me".into(),
        to_user_id: "peer".into(),
        delivery_status: delivery::SENT,
        ..message(id, "c1", "00000000000000001000-00000000000000000001", b"x")
    }
}

/// `n` as a message id, with letters in it: ids come in both cases.
fn uuid(n: u32) -> String {
    format!("abcdef00-0000-4000-8000-{n:012x}")
}

/// The stand of 2026-12-17 (todo 422): the peer's receipt reached this device between the parts of
/// the copy it answers, and the message stayed "sent". It survives a restart, and is used once.
/// Mutations: do not hold; do not apply in `insert_message_in`; keep the receipt after it.
#[test]
fn a_receipt_that_came_before_our_own_copy_is_not_lost() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("construct.db");
    let store = Store::open(&path, &KEY).unwrap();
    with_chat(&store);
    let receipt = |store: &Store, id: String| store.record_delivery_receipt("peer", &[id], 1);
    assert_eq!(receipt(&store, uuid(1)).unwrap(), Vec::<String>::new());
    drop(store);

    let store = Store::open(&path, &KEY).unwrap();
    // This client keeps its ids in capitals; the frame gives them back in lowercase.
    let copy = own_copy(&uuid(1).to_uppercase());
    store.insert_message(&copy, None).unwrap();
    assert_eq!(status(&store, &copy.id), delivery::DELIVERED);

    store.delete_message(&copy.id).unwrap();
    store.insert_message(&copy, None).unwrap();
    assert_eq!(status(&store, &copy.id), delivery::SENT, "used once");
}

/// Mutations: drop `peer_id` from the key of `early_receipts`; apply any peer's in
/// `apply_early_receipts`; drop `is_sent_by_me` there.
#[test]
fn a_receipt_held_counts_only_from_the_person_it_went_to() {
    let store = Store::open_in_memory(&KEY).unwrap();
    with_chat(&store);
    for (peer, n) in [("eve", 1), ("eve", 2), ("peer", 2), ("peer", 3)] {
        store.record_delivery_receipt(peer, &[uuid(n)], 1).unwrap();
    }
    let theirs = Message {
        is_sent_by_me: false,
        ..own_copy(&uuid(3))
    };
    for copy in [own_copy(&uuid(1)), own_copy(&uuid(2)), theirs] {
        store.insert_message(&copy, None).unwrap();
    }
    assert_eq!(status(&store, &uuid(1)), delivery::SENT);
    assert_eq!(status(&store, &uuid(2)), delivery::DELIVERED);
    assert_eq!(status(&store, &uuid(3)), delivery::SENT);
}

/// A message here is delivered at once, found by our id or the server's, in either case. A row the
/// server never placed takes its own time, or it would sit at the bottom for good.
/// Mutations: drop any one lookup of `receipted_row`; leave the pending key; report every named row
/// as changed.
#[test]
fn a_receipt_for_a_message_here_delivers_and_places_it() {
    let store = Store::open_in_memory(&KEY).unwrap();
    with_chat(&store);
    let changes = Arc::new(Changes::default());
    let pending = Message {
        order_key: message_order::pending(1_000, &uuid(1)),
        ..own_copy(&uuid(1))
    };
    let rows = [
        uuid(1),
        uuid(2).to_uppercase(),
        uuid(3),
        uuid(4).to_uppercase(),
    ];
    store.insert_message(&pending, None).unwrap();
    for id in &rows[1..] {
        store.insert_message(&own_copy(id), None).unwrap();
    }
    for (server, ours) in [(30, 3), (40, 4)] {
        store
            .record_server_message_id(&uuid(server), &uuid(ours), 1)
            .unwrap();
    }
    store.set_observer(Some(changes.clone()));

    let named = [uuid(1).to_uppercase(), uuid(2), uuid(30), uuid(40)];
    let changed = store.record_delivery_receipt("peer", &named, 1).unwrap();

    assert_eq!(changed, rows);
    assert!(
        rows.iter()
            .all(|id| status(&store, id) == delivery::DELIVERED)
    );
    let key = |id: &str| store.message(id).unwrap().unwrap().order_key;
    assert_eq!(key(&rows[0]), message_order::local(1_000, &uuid(1)));
    assert_eq!(key(&rows[2]), own_copy(&rows[2]).order_key);
    assert_eq!(changes.changes.lock().unwrap().len(), 1);
    let again = store.record_delivery_receipt("peer", &named, 2).unwrap();
    assert_eq!(again, Vec::<String>::new());
    assert_eq!(changes.changes.lock().unwrap().len(), 1);
}

/// Held for seven days and no more than a thousand of one person, the newest; a deleted contact's go.
/// Mutations: `<=`; no limit; keep the oldest; limit over everyone; keep them in `delete_contact`.
#[test]
fn receipts_held_are_bounded() {
    const WEEK: i64 = 7 * 24 * 60 * 60 * 1000;
    let store = Store::open_in_memory(&KEY).unwrap();
    with_chat(&store);
    let hold = |peer: &str, n: std::ops::RangeInclusive<u32>, at| {
        let ids: Vec<_> = n.map(uuid).collect();
        store.record_delivery_receipt(peer, &ids, at).unwrap();
    };
    let arrives = |n: u32| {
        store.insert_message(&own_copy(&uuid(n)), None).unwrap();
        status(&store, &uuid(n)) == delivery::DELIVERED
    };
    hold("peer", 1..=1, 9);
    hold("peer", 2..=3, 10);
    hold("eve", 9_000..=9_000, WEEK + 10);
    assert!(!arrives(1), "older than a week");
    assert!(arrives(2), "a week to the millisecond");

    hold("peer", 100..=1_098, WEEK + 10);
    assert!(arrives(3), "the thousandth");
    hold("peer", 100..=1_100, WEEK + 10);
    assert!(!arrives(100), "the oldest of 1001");
    assert!(arrives(1_100));

    store.delete_contact("peer").unwrap();
    with_chat(&store);
    assert!(!arrives(500));
}

fn resend(message: &str, device: &str, at: i64) -> PendingResend {
    PendingResend {
        message_id: message.into(),
        device_id: device.into(),
        account_id: "acct".into(),
        created_at: at,
        attempts: 0,
    }
}

/// A resend is queued once per copy, keeps its age and attempts, and goes when sent.
/// Mutation: `INSERT OR REPLACE` — a second request resets the attempts; drop `device_id` from
/// the attempt's `WHERE` — both devices' copies count it.
#[test]
fn a_resend_waits_per_device_until_sent() {
    let store = Store::open_in_memory(&KEY).unwrap();
    assert!(store.queue_resend(&resend("m1", "d2", 20)).unwrap());
    assert!(store.queue_resend(&resend("m1", "d1", 10)).unwrap());
    assert_eq!(store.count_resend_attempt("m1", "d1").unwrap(), Some(1));
    assert!(
        !store.queue_resend(&resend("m1", "d1", 99)).unwrap(),
        "already queued"
    );
    assert_eq!(store.count_resend_attempt("m1", "d1").unwrap(), Some(2));
    assert_eq!(store.count_resend_attempt("m9", "d1").unwrap(), None);

    let queued = store.pending_resends().unwrap();
    assert_eq!(
        queued
            .iter()
            .map(|r| (r.device_id.as_str(), r.created_at, r.attempts))
            .collect::<Vec<_>>(),
        [("d1", 10, 2), ("d2", 20, 0)],
        "oldest first; the first row's age kept"
    );

    store.delete_resend("m1", "d1").unwrap();
    assert_eq!(
        store.pending_resends().unwrap(),
        vec![resend("m1", "d2", 20)]
    );
    assert_eq!(store.forget_resends_before(21).unwrap(), 1);
    assert!(store.pending_resends().unwrap().is_empty());
}

fn invite(jti: &str, at: i64, sitting: Option<&str>) -> IssuedInvite {
    IssuedInvite {
        jti: jti.into(),
        kind: "qr".into(),
        issued_at: at,
        ttl_seconds: 600,
        sitting: sitting.map(Into::into),
    }
}

/// Invites come newest first, a re-record replaces the row, and both writes are announced.
/// Mutation: `ORDER BY issued_at` ascending; drop the `notify` in `delete_issued_invites`.
#[test]
fn issued_invites_are_listed_newest_first_and_announced() {
    let store = Store::open_in_memory(&KEY).unwrap();
    let changes = Arc::new(Changes::default());
    store.set_observer(Some(changes.clone()));
    store
        .record_issued_invite(&invite("j1", 10, Some("s")))
        .unwrap();
    store
        .record_issued_invite(&invite("j2", 20, Some("s")))
        .unwrap();
    store.record_issued_invite(&invite("j1", 30, None)).unwrap();
    assert_eq!(
        store.issued_invites().unwrap(),
        vec![invite("j1", 30, None), invite("j2", 20, Some("s"))]
    );

    store
        .delete_issued_invites(&["j2".into(), "gone".into()])
        .unwrap();
    assert_eq!(
        store.issued_invites().unwrap(),
        vec![invite("j1", 30, None)]
    );
    let seen = changes.changes.lock().unwrap();
    assert!(seen.iter().all(|c| c.table == Table::IssuedInvites));
    assert_eq!(
        seen.iter().map(|c| c.ids.clone()).collect::<Vec<_>>(),
        [vec!["j1"], vec!["j2"], vec!["j1"], vec!["j2"]],
        "only what was there is announced as deleted"
    );
}

/// A prefix reads its family of keys, and only it — `%` and `_` are not patterns. Mutation:
/// `key LIKE ?1 || '%'` — `session_x` and the `%` key answer too.
#[test]
fn entries_are_read_by_prefix() {
    let store = Store::open_in_memory(&KEY).unwrap();
    store.put("session:b", b"2").unwrap();
    store.put("session:a", b"1").unwrap();
    store.put("sessionXa", b"no").unwrap();
    store.put("cursor", b"no").unwrap();
    store.put("s%:a", b"no").unwrap();
    assert_eq!(
        store.entries_with_prefix("session:").unwrap(),
        vec![
            KvEntry {
                key: "session:a".into(),
                value: b"1".to_vec()
            },
            KvEntry {
                key: "session:b".into(),
                value: b"2".to_vec()
            },
        ]
    );
    assert!(
        store.entries_with_prefix("s%:").unwrap().len() == 1,
        "the literal key only"
    );
    assert_eq!(store.entries_with_prefix("").unwrap().len(), 5);
}

// MARK: - A batch of messages (0.44.0)

/// Mutation: notify per message, or drop the search text in the batch — the change count, or
/// the search, comes out different.
#[test]
fn a_batch_of_messages_lands_in_one_write() {
    let store = Store::open_in_memory(&KEY).unwrap();
    with_chat(&store);
    store
        .insert_message(&message("held", "c1", "k0", b"old"), None)
        .unwrap();
    let seen = Arc::new(Changes::default());
    store.set_observer(Some(seen.clone()));

    let added = store
        .insert_messages(&[
            (
                message("m1", "c1", "k1", b"one"),
                Some("findable phrase".into()),
            ),
            (message("held", "c1", "k9", b"new"), None),
            (message("m2", "c1", "k2", b"two"), None),
        ])
        .unwrap();

    assert_eq!(added, vec!["m1".to_string(), "m2".to_string()]);
    assert_eq!(
        store.message("held").unwrap().unwrap().body,
        b"old".to_vec()
    );
    assert_eq!(store.search("findable", 10).unwrap().len(), 1);
    let changes = seen.changes.lock().unwrap();
    assert_eq!(changes.len(), 1, "one write, one change");
    assert_eq!(changes[0].ids, vec!["m1".to_string(), "m2".to_string()]);
}

/// Mutation: commit each message on its own — "m1" stays behind the failure.
#[test]
fn a_batch_with_a_message_for_no_chat_writes_none() {
    let store = Store::open_in_memory(&KEY).unwrap();
    with_chat(&store);
    let result = store.insert_messages(&[
        (message("m1", "c1", "k1", b"one"), None),
        (message("orphan", "no-chat", "k2", b"two"), None),
    ]);
    assert!(result.is_err());
    assert_eq!(store.message("m1").unwrap(), None);
    assert_eq!(store.message_count().unwrap(), 0);
}

fn call(id: &str, started_at: Option<i64>, status: i16) -> CallRecord {
    CallRecord {
        id: id.into(),
        peer_user_id: "peer".into(),
        peer_name: "Bob".into(),
        direction: 1,
        status,
        started_at,
        ended_at: started_at.map(|t| t + 60),
        duration_seconds: 60,
    }
}

/// A call recorded again is one entry, carrying its last state: an incoming call is logged as
/// missed and then answered, and the log shows it once, answered.
#[test]
fn a_call_recorded_again_is_one_entry_in_its_last_state() {
    let store = Store::open_in_memory(&KEY).unwrap();
    store.upsert_call(&call("c1", Some(100), 1)).unwrap();
    store.upsert_call(&call("c1", Some(100), 0)).unwrap();
    let log = store.calls(10).unwrap();
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].status, 0);
}

/// Newest first, a call with no start time last, and no more than asked for.
#[test]
fn the_call_log_is_newest_first_and_bounded() {
    let store = Store::open_in_memory(&KEY).unwrap();
    store.upsert_call(&call("old", Some(100), 0)).unwrap();
    store.upsert_call(&call("undated", None, 3)).unwrap();
    store.upsert_call(&call("new", Some(300), 0)).unwrap();
    let ids = |limit| -> Vec<String> {
        store
            .calls(limit)
            .unwrap()
            .into_iter()
            .map(|c| c.id)
            .collect()
    };
    assert_eq!(ids(10), vec!["new", "old", "undated"]);
    assert_eq!(ids(2), vec!["new", "old"]);
}

/// Deleting one entry leaves the others, says whether it found one, and tells the observer —
/// the log on screen follows from that.
#[test]
fn a_call_is_deleted_by_id_and_the_change_is_told() {
    let store = Store::open_in_memory(&KEY).unwrap();
    store.upsert_call(&call("keep", Some(100), 0)).unwrap();
    store.upsert_call(&call("drop", Some(200), 1)).unwrap();
    let seen = Arc::new(Changes::default());
    store.set_observer(Some(seen.clone()));

    assert!(store.delete_call("drop").unwrap());
    assert!(
        !store.delete_call("drop").unwrap(),
        "nothing left to delete"
    );
    assert_eq!(
        store
            .calls(10)
            .unwrap()
            .into_iter()
            .map(|c| c.id)
            .collect::<Vec<_>>(),
        vec!["keep"]
    );
    let changes = seen.changes.lock().unwrap();
    assert_eq!(
        changes.len(),
        1,
        "a delete that found nothing tells nothing"
    );
    assert_eq!(changes[0].table, Table::Calls);
    assert_eq!(changes[0].ids, vec!["drop".to_string()]);
}

/// "Clear history": every entry goes, the count says how many there were, and the observer is told
/// once with every id — and not at all when there was nothing to clear.
#[test]
fn the_call_log_is_cleared_at_once_and_the_change_is_told() {
    let store = Store::open_in_memory(&KEY).unwrap();
    store.upsert_call(&call("b", Some(100), 0)).unwrap();
    store.upsert_call(&call("a", Some(200), 1)).unwrap();
    store.upsert_call(&call("c", None, 3)).unwrap();
    let seen = Arc::new(Changes::default());
    store.set_observer(Some(seen.clone()));

    assert_eq!(store.delete_all_calls().unwrap(), 3);
    assert!(store.calls(10).unwrap().is_empty());
    assert_eq!(
        store.delete_all_calls().unwrap(),
        0,
        "nothing left to clear"
    );

    let changes = seen.changes.lock().unwrap();
    assert_eq!(
        changes.len(),
        1,
        "one change for the clear, none for the empty one"
    );
    assert_eq!(changes[0].table, Table::Calls);
    assert_eq!(changes[0].ids, vec!["a", "b", "c"]);
}

// MARK: - Audit 2026-10-20 (TODO 196)

fn reaction_on(target: &str, reactor: &str) -> Reaction {
    Reaction {
        target_message_id: target.into(),
        reactor_user_id: reactor.into(),
        emoji: "👍".into(),
        timestamp_ms: 1,
        received_at: Some(1),
    }
}

/// Deleting a contact removes its chats and their messages by cascade; each is announced as a
/// direct delete would be, and the reactions on those messages (held by no foreign key) go too.
///
/// Mutation: notify `Contacts` only — the chat list and the transcript are never told.
#[test]
fn deleting_a_contact_tells_its_chats_and_messages_and_drops_their_reactions() {
    let store = Store::open_in_memory(&KEY).unwrap();
    with_chat(&store);
    store
        .insert_message(&message("m1", "c1", "k1", b"one"), None)
        .unwrap();
    store
        .insert_message(&message("M2", "c1", "k2", b"two"), None)
        .unwrap();
    store.upsert_reaction(&reaction_on("m1", "bob")).unwrap();
    store.upsert_reaction(&reaction_on("m2", "bob")).unwrap();
    let changes = Arc::new(Changes::default());
    store.set_observer(Some(changes.clone()));

    assert!(store.delete_contact("peer").unwrap());

    let seen = changes.changes.lock().unwrap().clone();
    assert_eq!(
        seen,
        [
            Change {
                table: Table::Contacts,
                ids: vec!["peer".into()]
            },
            Change {
                table: Table::Chats,
                ids: vec!["c1".into()]
            },
            Change {
                table: Table::Messages,
                ids: vec!["m1".into(), "M2".into()]
            },
        ]
    );
    assert!(store.chats().unwrap().is_empty());
    assert!(store.reactions("m1").unwrap().is_empty());
    assert!(
        store.reactions("m2").unwrap().is_empty(),
        "whichever case it was stored in"
    );
}

/// The same for a chat and for one message.
#[test]
fn deleting_a_chat_or_a_message_drops_the_reactions_on_it() {
    let store = Store::open_in_memory(&KEY).unwrap();
    with_chat(&store);
    store.upsert_contact(&contact("peer2", "Eve")).unwrap();
    store
        .upsert_chat(&chat("c2", "peer2", Some(2), false))
        .unwrap();
    store
        .insert_message(&message("m1", "c1", "k1", b""), None)
        .unwrap();
    store
        .insert_message(&message("m2", "c2", "k1", b""), None)
        .unwrap();
    store.upsert_reaction(&reaction_on("m1", "bob")).unwrap();
    store.upsert_reaction(&reaction_on("m2", "bob")).unwrap();
    let changes = Arc::new(Changes::default());
    store.set_observer(Some(changes.clone()));

    store.delete_message("m1").unwrap();
    assert!(store.reactions("m1").unwrap().is_empty());

    store.delete_chat("c2").unwrap();
    assert!(store.reactions("m2").unwrap().is_empty());
    let seen = changes.changes.lock().unwrap().clone();
    assert_eq!(
        seen,
        [
            Change {
                table: Table::Messages,
                ids: vec!["m1".into()]
            },
            Change {
                table: Table::Chats,
                ids: vec!["c2".into()]
            },
            Change {
                table: Table::Messages,
                ids: vec!["m2".into()]
            },
        ]
    );
}

/// A wipe that could not remove every file still removed the ones it could, and names the
/// error; `remove_files` finishes the job.
#[test]
fn a_wipe_that_cannot_remove_a_file_removes_the_others_and_can_be_finished() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("w.db");
    let store = Store::open(&path, &KEY).unwrap();
    with_chat(&store);
    // A directory where the rollback journal would be: `remove_file` refuses it.
    let blocker = dir.path().join("w.db-journal");
    std::fs::create_dir(&blocker).unwrap();
    std::fs::write(blocker.join("x"), b"x").unwrap();

    assert!(store.wipe().is_err());
    assert!(!path.exists(), "the database itself is gone");
    assert!(blocker.exists());

    std::fs::remove_dir_all(&blocker).unwrap();
    Store::remove_files(&path).unwrap();
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

/// Deleting a contact takes its calls, the chunks of its messages still being reassembled and
/// the resends queued to it — each announced — while its device routing cache survives, so a
/// DECRYPTION_ERROR can still reach a device that writes on a session this side forgot
/// (`decisions/deleting-a-contact-keeps-the-device-routing-cache.md`).
///
/// Mutation: delete the peer_devices row too — the device cache of `peer` is lost and nothing
/// can answer it.
#[test]
fn deleting_a_contact_keeps_its_device_routing_cache() {
    let store = Store::open_in_memory(&KEY).unwrap();
    with_chat(&store);
    store.upsert_contact(&contact("other", "Eve")).unwrap();
    store.upsert_call(&call("c-peer", Some(100), 0)).unwrap();
    let mut other_call = call("c-other", Some(200), 0);
    other_call.peer_user_id = "other".into();
    store.upsert_call(&other_call).unwrap();
    let device = |id: &str, account: &str| PeerDevice {
        device_id: id.into(),
        account_id: account.into(),
        identity_key: vec![1; 32],
        first_seen_at: 1,
    };
    store
        .record_peer_device(&device("dev-peer", "peer"))
        .unwrap();
    store
        .record_peer_device(&device("dev-other", "other"))
        .unwrap();
    let part = |index: u16| MessagePart {
        total: 2,
        length: 8,
        ..part("m", index)
    };
    for sender in ["peer", "dev-peer", "dev-other"] {
        store.accept_message_part(sender, part(0), 1).unwrap();
    }
    let resend = |device: &str, account: &str| PendingResend {
        message_id: "r".into(),
        device_id: device.into(),
        account_id: account.into(),
        created_at: 1,
        attempts: 0,
    };
    store.queue_resend(&resend("dev-peer", "peer")).unwrap();
    store.queue_resend(&resend("dev-other", "other")).unwrap();
    let changes = Arc::new(Changes::default());
    store.set_observer(Some(changes.clone()));

    assert!(store.delete_contact("peer").unwrap());

    assert_eq!(
        store
            .calls(10)
            .unwrap()
            .into_iter()
            .map(|c| c.id)
            .collect::<Vec<_>>(),
        vec!["c-other"]
    );
    assert_eq!(
        store.peer_devices("peer").unwrap(),
        vec![device("dev-peer", "peer")]
    );
    assert_eq!(store.peer_devices("other").unwrap().len(), 1);
    for (sender, outcome) in [
        ("peer", PartOutcome::Waiting),
        ("dev-peer", PartOutcome::Waiting),
        ("dev-other", complete("one two ")),
    ] {
        assert_eq!(
            store.accept_message_part(sender, part(1), 2).unwrap(),
            outcome,
            "{sender}"
        );
    }
    assert_eq!(
        store
            .pending_resends()
            .unwrap()
            .into_iter()
            .map(|r| r.account_id)
            .collect::<Vec<_>>(),
        vec!["other"]
    );
    let seen = changes.changes.lock().unwrap().clone();
    assert!(seen.contains(&Change {
        table: Table::Calls,
        ids: vec!["c-peer".into()]
    }));
    // The device routing cache is not announced as removed: it stays.
    assert!(!seen.contains(&Change {
        table: Table::PeerDevices,
        ids: vec!["dev-peer".into()]
    }));
}

// MARK: - Mutation audit, tier 2 (TODO 302)

/// What `put` wrote, `get` reads; `remove` takes it out. Mutation: `get` → `Ok(None)` or a
/// fixed value; `remove` → `Ok(())` without the delete.
#[test]
fn a_value_reads_back_until_it_is_removed() {
    let store = Store::open_in_memory(&KEY).unwrap();
    assert_eq!(store.get("cursor").unwrap(), None);
    store.put("cursor", b"one").unwrap();
    store.put("other", b"two").unwrap();
    assert_eq!(store.get("cursor").unwrap(), Some(b"one".to_vec()));
    store.put("cursor", b"three").unwrap();
    assert_eq!(store.get("cursor").unwrap(), Some(b"three".to_vec()));
    store.remove("cursor").unwrap();
    assert_eq!(store.get("cursor").unwrap(), None);
    assert_eq!(
        store.get("other").unwrap(),
        Some(b"two".to_vec()),
        "only the key named"
    );
    store.remove("cursor").unwrap();
}

/// A delete of a row that is not there announces nothing: an observer would refetch a chat list
/// or a transcript for nothing. Mutation: `removed > 0` → `>= 0` or `== 0` in each delete, and
/// the `!` dropped in `expire_reactions`.
#[test]
fn a_delete_of_nothing_is_silent() {
    let store = Store::open_in_memory(&KEY).unwrap();
    with_chat(&store);
    let seen = Arc::new(Changes::default());
    store.set_observer(Some(seen.clone()));

    assert!(!store.delete_contact("nobody").unwrap());
    store.delete_chat("nothing").unwrap();
    assert!(!store.set_message_body("nothing", b"x", Some("x")).unwrap());
    store.delete_message("nothing").unwrap();
    store.delete_reaction("nothing", "nobody").unwrap();
    assert_eq!(store.expire_reactions(i64::MAX).unwrap(), 0);
    assert!(!store.delete_call("nothing").unwrap());

    assert!(seen.changes.lock().unwrap().is_empty());
}

/// Mutation: `removed > 0` → `< 0` or `== 0` in `delete_reaction` and `delete_call` — the
/// delete goes unannounced.
#[test]
fn a_reaction_or_call_deleted_is_announced() {
    let store = Store::open_in_memory(&KEY).unwrap();
    store
        .upsert_reaction(&Reaction {
            target_message_id: "m1".into(),
            reactor_user_id: "bob".into(),
            emoji: "👍".into(),
            timestamp_ms: 1,
            received_at: None,
        })
        .unwrap();
    store.upsert_call(&call("call1", Some(10), 1)).unwrap();
    let seen = Arc::new(Changes::default());
    store.set_observer(Some(seen.clone()));

    store.delete_reaction("m1", "bob").unwrap();
    assert!(store.delete_call("call1").unwrap());

    assert_eq!(
        *seen.changes.lock().unwrap(),
        vec![
            Change {
                table: Table::Reactions,
                ids: vec!["m1".into()]
            },
            Change {
                table: Table::Calls,
                ids: vec!["call1".into()]
            },
        ]
    );
}

/// An archive that moves a message announces it once; one that leaves it where it was announces
/// nothing. Mutation: the guard `t != status` → `true` — a message already queued is rewritten
/// and announced; `> 0` → `< 0` or `== 0` on the update — the move goes unannounced.
#[test]
fn a_session_archive_announces_only_a_move() {
    let store = with_messages(2);
    store.set_delivery_status("m1", SENT).unwrap();
    store.set_delivery_status("m2", QUEUED).unwrap();
    assert_eq!([status(&store, "m1"), status(&store, "m2")], [SENT, QUEUED]);
    let seen = Arc::new(Changes::default());
    store.set_observer(Some(seen.clone()));

    assert_eq!(
        store.apply_session_archive("m1", 3).unwrap(),
        Some(ArchiveOutcome::Resend)
    );
    assert_eq!(
        store.apply_session_archive("m2", 3).unwrap(),
        Some(ArchiveOutcome::Resend)
    );

    assert_eq!(
        *seen.changes.lock().unwrap(),
        vec![Change {
            table: Table::Messages,
            ids: vec!["m1".into()]
        }]
    );
    assert_eq!(
        [status(&store, "m1"), status(&store, "m2")],
        [QUEUED, QUEUED]
    );
}

/// Reactions expired with their message gone are announced, by target. Mutation: the `!`
/// dropped in `expire_reactions` — the expiry goes unannounced.
#[test]
fn expired_reactions_are_announced() {
    let store = Store::open_in_memory(&KEY).unwrap();
    store
        .upsert_reaction(&Reaction {
            target_message_id: "gone".into(),
            reactor_user_id: "bob".into(),
            emoji: "👍".into(),
            timestamp_ms: 1,
            received_at: Some(10),
        })
        .unwrap();
    let seen = Arc::new(Changes::default());
    store.set_observer(Some(seen.clone()));
    assert_eq!(store.expire_reactions(10).unwrap(), 1);
    assert_eq!(
        *seen.changes.lock().unwrap(),
        vec![Change {
            table: Table::Reactions,
            ids: vec!["gone".into()]
        }]
    );
}

/// A deleted message leaves nothing of itself, ciphertext included: a retry would still send it.
/// Another message's copy stays. Mutations: drop the trigger; drop `lower` in it.
#[test]
fn a_deleted_message_takes_its_held_copies_along() {
    let store = Store::open_in_memory(&KEY).unwrap();
    with_chat(&store);
    store
        .insert_message(&message("M-GONE", "c1", "k1", b""), None)
        .unwrap();
    let frames = [("s1".to_string(), vec![1])];
    for id in ["M-GONE", "m-stays"] {
        for device in ["d1", "d2"] {
            store.hold_copy(id, device, &frames, 1).unwrap();
        }
    }
    store.delete_message("M-GONE").unwrap();
    for device in ["d1", "d2"] {
        assert_eq!(store.held_copy("m-gone", device, 1).unwrap(), []);
        assert_eq!(store.held_copy("m-stays", device, 1).unwrap().len(), 1);
    }
}
