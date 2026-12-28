//! The local store as iOS, macOS and Android see it: the UniFFI surface over `construct-store`.
//! The store's own behaviour is `store/tests/store_test.rs`; this checks the crossing.
#![cfg(any(feature = "ios", feature = "mac", feature = "android"))]

use std::sync::{Arc, Mutex};

use construct_core::{
    HistoryError, HistoryMessageExport, HistoryMessageImport, LocalArchiveOutcome, LocalCall,
    LocalChat, LocalChatContinued, LocalContact, LocalInsert, LocalIssuedInvite, LocalMediaEntry,
    LocalMediaKind, LocalMessage, LocalMessageInsert, LocalOwnProfile, LocalPartOutcome,
    LocalPeerDevice, LocalPendingResend, LocalStore, LocalStoreChange, LocalStoreError,
    LocalStoreObserver, LocalStoreTable, MessagePart, history_export_chat, history_export_message,
    history_import_chat, history_import_message, sealed_copy_name,
};

const KEY: [u8; 32] = [3; 32];

fn contact(id: &str) -> LocalContact {
    LocalContact {
        id: id.into(),
        username: String::new(),
        display_name: "Bob".into(),
        local_alias: None,
        avatar: None,
        known_identity_key: None,
        account_address: None,
        is_contact: true,
        is_blocked: false,
        is_sharing_with_me: false,
        am_i_sharing_with: false,
        shared_with_me_at: None,
        added_at: None,
        kt_status: 0,
        security_notice: 0,
        profile_edited_at_ms: 0,
        pending_avatar_ref: None,
        pending_avatar_since: None,
    }
}

fn message(id: &str, order_key: &str) -> LocalMessage {
    LocalMessage {
        id: id.into(),
        chat_id: "c1".into(),
        from_user_id: "a".into(),
        to_user_id: "b".into(),
        is_sent_by_me: true,
        timestamp: 1,
        order_key: order_key.into(),
        body: vec![1, 2, 3],
        content_type: 0,
        delivery_status: 0,
        retry_count: 0,
        suite_id: 0,
        is_edited: false,
        edited_at: None,
        reply_to_message_id: None,
        reply_to_content: None,
        transcript_text: None,
        transcript_language: None,
        transcript_generated_at: None,
        past_account: None,
        copied_from: None,
    }
}

/// Each announced change, as (table, ids).
type ChangeLog = Arc<Mutex<Vec<(String, Vec<String>)>>>;

struct Seen(ChangeLog);

impl LocalStoreObserver for Seen {
    fn on_change(&self, change: LocalStoreChange) {
        let table = match change.table {
            LocalStoreTable::Contacts => "contacts",
            LocalStoreTable::Chats => "chats",
            LocalStoreTable::Messages => "messages",
            LocalStoreTable::OwnProfile => "own_profile",
            _ => "other",
        };
        self.0.lock().unwrap().push((table.into(), change.ids));
    }
}

#[test]
fn a_client_writes_reads_pages_and_hears_about_it() {
    let store = LocalStore::in_memory(KEY.to_vec()).unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    store.set_observer(Some(Box::new(Seen(seen.clone()))));

    store.upsert_contact(contact("peer")).unwrap();
    store
        .upsert_chat(LocalChat {
            id: "c1".into(),
            peer_id: "peer".into(),
            last_message_text: None,
            last_message_time: Some(1),
            is_pinned: false,
            unread_count: 0,
        })
        .unwrap();
    assert!(matches!(
        store
            .insert_message(message("m1", "k1"), Some("hello there".into()))
            .unwrap(),
        LocalInsert::Inserted
    ));
    assert!(matches!(
        store.insert_message(message("m1", "k1"), None).unwrap(),
        LocalInsert::AlreadyPresent
    ));
    store.insert_message(message("m2", "k2"), None).unwrap();

    let newest = store.messages_before("c1".into(), None, None, 1).unwrap();
    assert_eq!(
        newest.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
        ["m2"]
    );
    let earlier = store
        .messages_before("c1".into(), Some("k2".into()), Some("m2".into()), 5)
        .unwrap();
    assert_eq!(
        earlier.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
        ["m1"]
    );
    assert_eq!(earlier[0].body, [1, 2, 3]);
    assert_eq!(store.search("hello".into(), 5).unwrap()[0].message_id, "m1");
    let receipt = store.record_delivery_receipt("b".into(), vec!["m1".into()], 1);
    assert_eq!(receipt.unwrap(), ["m1"]);

    assert_eq!(
        seen.lock()
            .unwrap()
            .iter()
            .map(|(t, _)| t.as_str())
            .collect::<Vec<_>>(),
        ["contacts", "chats", "messages", "messages", "messages"]
    );
}

/// After a wipe the object is closed, not a fresh store — and the file is gone.
#[test]
fn a_wiped_store_answers_closed_and_leaves_no_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("local.db");
    let store = LocalStore::new(path.to_string_lossy().into(), KEY.to_vec()).unwrap();
    store.upsert_contact(contact("peer")).unwrap();

    store.wipe().unwrap();
    assert!(matches!(store.contacts(), Err(LocalStoreError::Closed)));
    assert!(matches!(store.wipe(), Err(LocalStoreError::Closed)));
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn a_wrong_key_is_its_own_error() {
    let dir = tempfile::tempdir().unwrap();
    let path: String = dir.path().join("local.db").to_string_lossy().into();
    LocalStore::new(path.clone(), KEY.to_vec())
        .unwrap()
        .upsert_contact(contact("peer"))
        .unwrap();
    assert!(matches!(
        LocalStore::new(path, vec![4; 32]),
        Err(LocalStoreError::WrongKey)
    ));
    assert!(matches!(
        LocalStore::in_memory(vec![0; 8]),
        Err(LocalStoreError::KeyLength)
    ));
}

#[test]
fn a_peer_device_is_found_by_id_and_listed() {
    let store = LocalStore::in_memory(KEY.to_vec()).unwrap();
    let device = |id: &str, at: i64| LocalPeerDevice {
        device_id: id.into(),
        account_id: "alice".into(),
        identity_key: vec![9; 32],
        first_seen_at: at,
    };
    store.record_peer_device(device("later", 2)).unwrap();
    store.record_peer_device(device("earlier", 1)).unwrap();

    assert_eq!(
        store
            .peer_device("later".into())
            .unwrap()
            .map(|d| d.first_seen_at),
        Some(2)
    );
    assert!(store.peer_device("none".into()).unwrap().is_none());
    let ids = |v: Vec<LocalPeerDevice>| v.into_iter().map(|d| d.device_id).collect::<Vec<_>>();
    assert_eq!(
        ids(store.peer_devices("alice".into()).unwrap()),
        ["earlier", "later"]
    );
    assert_eq!(ids(store.all_peer_devices().unwrap()), ["earlier", "later"]);
}

#[test]
fn a_server_message_id_maps_back_across_the_crossing() {
    let store = LocalStore::in_memory(KEY.to_vec()).unwrap();
    store
        .record_server_message_id("SERVER-1".into(), "Local-1".into(), 10)
        .unwrap();
    assert_eq!(
        store
            .local_message_id("server-1".into())
            .unwrap()
            .as_deref(),
        Some("local-1")
    );
    assert_eq!(store.forget_server_message_ids_before(11).unwrap(), 1);
    assert_eq!(store.local_message_id("server-1".into()).unwrap(), None);
}

/// A narrow write and our own profile cross the boundary with their optionals intact, and are
/// announced under their tables.
#[test]
fn contact_writes_and_our_profile_cross_the_boundary() {
    let store = LocalStore::in_memory(KEY.to_vec()).unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    store.set_observer(Some(Box::new(Seen(seen.clone()))));

    assert!(matches!(
        store.insert_contact(contact("peer")).unwrap(),
        LocalInsert::Inserted
    ));
    assert!(matches!(
        store.insert_contact(contact("peer")).unwrap(),
        LocalInsert::AlreadyPresent
    ));
    assert!(store.replace_contact(contact("peer")).unwrap());
    assert!(!store.replace_contact(contact("nobody")).unwrap());
    assert!(
        store
            .set_contact_alias("peer".into(), Some("B".into()))
            .unwrap()
    );
    assert_eq!(
        store
            .contact("peer".into())
            .unwrap()
            .unwrap()
            .local_alias
            .as_deref(),
        Some("B")
    );
    assert!(store.set_contact_alias("peer".into(), None).unwrap());
    assert_eq!(
        store.contact("peer".into()).unwrap().unwrap().local_alias,
        None
    );
    assert!(!store.set_contact_blocked("nobody".into(), true).unwrap());
    assert!(
        store
            .set_pending_avatar("peer".into(), vec![10], 100)
            .unwrap()
    );
    assert!(
        !store
            .complete_pending_avatar("peer".into(), vec![9], vec![2])
            .unwrap()
    );
    assert!(
        store
            .complete_pending_avatar("peer".into(), vec![10], vec![2])
            .unwrap()
    );
    let held = store.contact("peer".into()).unwrap().unwrap();
    assert_eq!(
        (held.avatar, held.pending_avatar_ref),
        (Some(vec![2]), None)
    );
    assert!(store.every_contact(Some("peer".into())).unwrap().is_empty());
    assert!(store.sharing_with(None).unwrap().is_empty());

    store
        .set_own_profile(LocalOwnProfile {
            account_id: "me".into(),
            username: "max".into(),
            display_name: "Max".into(),
            avatar: Some(vec![1]),
            profile_edited_at_ms: 5,
        })
        .unwrap();
    let me = store.own_profile().unwrap().unwrap();
    assert_eq!(
        (me.display_name.as_str(), me.avatar),
        ("Max", Some(vec![1]))
    );

    let seen = seen.lock().unwrap();
    assert_eq!(
        seen.last().unwrap(),
        &("own_profile".to_string(), vec!["me".to_string()])
    );
    // The insert and the replace that wrote; the repeated insert and the replace of no row did not.
    assert_eq!(seen.iter().filter(|(t, _)| t == "contacts").count(), 6);
}

/// The messages domain of 0.37.0 across the boundary: the status rule, the archive outcome, field
/// writes, the pending sends, the forward window and the export pages.
#[test]
fn message_writes_and_the_status_rule_cross_the_boundary() {
    let store = LocalStore::in_memory(KEY.to_vec()).unwrap();
    store.upsert_contact(contact("peer")).unwrap();
    store
        .upsert_chat(LocalChat {
            id: "c1".into(),
            peer_id: "peer".into(),
            last_message_text: None,
            last_message_time: None,
            is_pinned: false,
            unread_count: 0,
        })
        .unwrap();
    for (id, key) in [("m1", "k1"), ("m2", "k2"), ("m3", "k3")] {
        store.insert_message(message(id, key), None).unwrap();
    }

    assert!(store.set_delivery_status("m1".into(), 2).unwrap());
    assert!(
        !store.set_delivery_status("m1".into(), 3).unwrap(),
        "evidence stays"
    );
    assert!(matches!(
        store.apply_session_archive("m1".into(), 3).unwrap(),
        Some(LocalArchiveOutcome::Keep)
    ));
    assert!(store.set_delivery_status("m2".into(), 1).unwrap());
    assert!(matches!(
        store.apply_session_archive("m2".into(), 3).unwrap(),
        Some(LocalArchiveOutcome::Resend)
    ));
    assert_eq!(store.increment_retry_count("m2".into()).unwrap(), Some(1));
    assert!(
        store
            .set_message_body("m3".into(), b"late".to_vec(), Some("late".into()))
            .unwrap()
    );
    assert!(!store.message("m3".into()).unwrap().unwrap().is_edited);
    assert!(store.set_order_key("m2".into(), "k2s".into()).unwrap());
    assert!(
        store
            .set_transcript("m3".into(), Some("hi".into()), Some("en".into()), Some(4))
            .unwrap()
    );

    let m2 = store.message("m2".into()).unwrap().unwrap();
    assert_eq!(
        (m2.delivery_status, m2.retry_count, m2.order_key.as_str()),
        (3, 1, "k2s")
    );
    assert_eq!(
        store
            .message("m3".into())
            .unwrap()
            .unwrap()
            .transcript_text
            .as_deref(),
        Some("hi")
    );
    let pending = store.pending_sends(Some("c1".into()), 3, 10).unwrap();
    assert_eq!(
        pending.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
        ["m2"]
    );
    assert!(
        store
            .own_messages_in_status(3, 10)
            .unwrap()
            .iter()
            .any(|m| m.id == "m2")
    );
    let window = store
        .messages_from("c1".into(), "k2s".into(), "m2".into(), 10)
        .unwrap();
    assert_eq!(
        window.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
        ["m2", "m3"]
    );
    let first = store.all_messages_after(None, None, 2).unwrap();
    assert_eq!(
        first.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
        ["m1", "m2"]
    );
    let rest = store
        .all_messages_after(Some("k2s".into()), Some("m2".into()), 2)
        .unwrap();
    assert_eq!(
        rest.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
        ["m3"]
    );
    assert_eq!(store.message_count().unwrap(), 3);
    assert_eq!(store.chat_message_count("c1".into()).unwrap(), 3);
    assert!(store.reactions_in_chat("c1".into()).unwrap().is_empty());
    assert!(store.all_reactions().unwrap().is_empty());
    assert_eq!(store.expire_reactions(10).unwrap(), 0);
}

/// The service tables cross the FFI: every record and both table answers come back whole.
/// 0.44.0: a batch crosses, and only what was added comes back.
#[test]
fn a_batch_of_messages_crosses() {
    let store = LocalStore::in_memory(KEY.to_vec()).unwrap();
    store.upsert_contact(contact("peer")).unwrap();
    store
        .upsert_chat(LocalChat {
            id: "c1".into(),
            peer_id: "peer".into(),
            last_message_text: None,
            last_message_time: None,
            is_pinned: false,
            unread_count: 0,
        })
        .unwrap();
    let added = store
        .insert_messages(vec![
            LocalMessageInsert {
                message: message("m1", "k1"),
                search_text: Some("hello there".into()),
            },
            LocalMessageInsert {
                message: message("m1", "k1"),
                search_text: None,
            },
        ])
        .unwrap();
    assert_eq!(added, vec!["m1".to_string()]);
    assert_eq!(store.chat_message_count("c1".into()).unwrap(), 1);
}

#[test]
fn the_service_tables_cross() {
    let store = LocalStore::in_memory(KEY.to_vec()).unwrap();
    assert!(store.mark_processed("e1".into(), "s".into(), 5).unwrap());
    assert!(store.is_processed("e1".into()).unwrap());
    assert_eq!(store.processed_message_ids().unwrap(), ["e1"]);
    assert_eq!(store.forget_processed_before(6).unwrap(), 1);

    let part = |index, body: &[u8]| MessagePart {
        content_type: 200,
        e2e_message_id: "m".into(),
        index,
        total: 2,
        length: 4,
        body: body.into(),
    };
    let accept = |p| store.accept_message_part("s".into(), p, 7).unwrap();
    assert_eq!(accept(part(1, b"cd")), LocalPartOutcome::Waiting);
    assert_eq!(
        accept(part(0, b"ab")),
        LocalPartOutcome::Complete {
            body: b"abcd".into()
        }
    );
    assert_eq!(accept(part(2, b"")), LocalPartOutcome::Refused);
    accept(MessagePart {
        e2e_message_id: "n".into(),
        ..part(1, b"cd")
    });
    let lost = store.give_up_message_parts(i64::MAX).unwrap();
    assert_eq!(
        (
            lost[1].sender_id.as_str(),
            lost[1].message_id.as_str(),
            lost[1].held,
            lost[1].total
        ),
        ("s", "n", 1, 2)
    );

    assert!(
        store
            .queue_resend(LocalPendingResend {
                message_id: "m".into(),
                device_id: "d".into(),
                account_id: "a".into(),
                created_at: 3,
                attempts: 0,
            })
            .unwrap()
    );
    assert_eq!(
        store.count_resend_attempt("m".into(), "d".into()).unwrap(),
        Some(1)
    );
    assert_eq!(store.pending_resends().unwrap()[0].attempts, 1);
    store.delete_resend("m".into(), "d".into()).unwrap();
    assert_eq!(store.forget_resends_before(100).unwrap(), 0);

    store
        .record_issued_invite(LocalIssuedInvite {
            jti: "j".into(),
            kind: "link".into(),
            issued_at: 9,
            ttl_seconds: 600,
            sitting: None,
        })
        .unwrap();
    assert_eq!(store.issued_invites().unwrap()[0].ttl_seconds, 600);
    store.delete_issued_invites(vec!["j".into()]).unwrap();
    assert!(store.issued_invites().unwrap().is_empty());

    store.put("session:x".into(), vec![9]).unwrap();
    let entries = store.entries_with_prefix("session:".into()).unwrap();
    assert_eq!(
        (entries[0].key.as_str(), entries[0].value.as_slice()),
        ("session:x", &[9u8][..])
    );
}

/// The history projection crosses the FFI: a row exported and imported back is the same row,
/// and a malformed record is the history error.
#[test]
fn the_history_projection_crosses() {
    let own = "00000000-0000-4000-8000-000000000001";
    let peer = "00000000-0000-4000-8000-000000000002";
    let row = LocalMessage {
        id: "m1".into(),
        chat_id: "c1".into(),
        from_user_id: own.into(),
        to_user_id: peer.into(),
        is_sent_by_me: true,
        timestamp: 1_700_000_000_000,
        order_key: "00000001700000000000-00000000000000000000-m1".into(),
        body: b"CTM1\x01hello".to_vec(),
        content_type: 0,
        delivery_status: 1,
        retry_count: 0,
        suite_id: 2,
        is_edited: false,
        edited_at: None,
        reply_to_message_id: None,
        reply_to_content: None,
        transcript_text: None,
        transcript_language: None,
        transcript_generated_at: None,
        past_account: None,
        copied_from: None,
    };
    let HistoryMessageExport::Record { record, media } =
        history_export_message(row, own.into(), Some(peer.into()))
    else {
        panic!("a record")
    };
    assert!(media.is_empty());
    let HistoryMessageImport::Row { peer_id, message } =
        history_import_message(record, own.into()).unwrap()
    else {
        panic!("a row")
    };
    assert_eq!(peer_id, peer);
    // A text body travels as MessageContent{text} and comes back as that, not as kind 0x01.
    assert_eq!(&message.body[..5], b"CTM1\x03");
    assert_eq!(
        message.order_key,
        "00000001700000000000-00000000000000000000-m1"
    );
    assert!(matches!(
        history_import_message(vec![0xff], own.into()),
        Err(HistoryError::Malformed)
    ));
    let chat = history_import_chat(history_export_chat(peer.into(), true)).unwrap();
    assert_eq!((chat.peer_id.as_str(), chat.pin), (peer, true));
}

/// A chat goes on with another account and back, as the apps see it.
#[test]
fn a_continued_chat_crosses_the_boundary() {
    let store = LocalStore::in_memory(KEY.to_vec()).unwrap();
    store.upsert_contact(contact("old")).unwrap();
    store.upsert_contact(contact("new")).unwrap();
    store
        .upsert_chat(LocalChat {
            id: "c1".into(),
            peer_id: "old".into(),
            last_message_text: None,
            last_message_time: None,
            is_pinned: false,
            unread_count: 0,
        })
        .unwrap();
    store.insert_message(message("m1", "1"), None).unwrap();
    let on = |chat: &str, account: &str| store.continue_chat(chat.into(), account.into(), 5);
    assert_eq!(on("c1", "nobody").unwrap(), LocalChatContinued::Missing);
    assert_eq!(on("c1", "old").unwrap(), LocalChatContinued::SameAccount);
    assert_eq!(on("c1", "new").unwrap(), LocalChatContinued::Continued);
    store.insert_message(message("m2", "2"), None).unwrap();

    let past = store.message("m1".into()).unwrap().unwrap();
    assert_eq!(past.past_account.as_deref(), Some("old"));
    let steps = store.chat_continuations("c1".into()).unwrap();
    assert_eq!(steps.len(), 1);
    assert_eq!(
        (
            steps[0].account_id.as_str(),
            steps[0].next_account_id.as_str(),
            steps[0].continued_at
        ),
        ("old", "new", 5)
    );
    assert_eq!(steps[0].starts.as_ref().unwrap().message_id, "m2");
    assert_eq!(
        store
            .chat_of_account("old".into())
            .unwrap()
            .unwrap()
            .peer_id,
        "new"
    );

    let undo = || store.undo_chat_continuation("c1".into(), "old".into());
    let apart = undo().unwrap().unwrap();
    assert_eq!(apart.chat_id, "c1");
    assert_eq!(
        store.chat(apart.past_chat_id).unwrap().unwrap().peer_id,
        "old"
    );
    assert!(undo().unwrap().is_none());
}

/// Chats joined on one device are joined on the other, and the two stop writing. Mutation: take
/// nothing, or never settle.
#[test]
fn joined_chats_reach_the_other_device() {
    const OLD: &str = "14f28d31-0c4e-4b7a-9f3e-2a5d6c7b8e90";
    const NEW: &str = "7d0a9b1c-3e2f-4a5b-8c6d-9e0f1a2b3c4d";
    let device = || {
        let store = LocalStore::in_memory(KEY.to_vec()).unwrap();
        for account in [OLD, NEW] {
            store.upsert_contact(contact(account)).unwrap();
            store
                .upsert_chat(LocalChat {
                    id: format!("chat {account}"),
                    peer_id: account.into(),
                    last_message_text: None,
                    last_message_time: None,
                    is_pinned: false,
                    unread_count: 0,
                })
                .unwrap();
        }
        store
    };
    let (phone, mac) = (device(), device());
    phone
        .continue_chat(format!("chat {OLD}"), NEW.into(), 5)
        .unwrap();
    let body = phone.chat_joins_to_send().unwrap().unwrap();
    mac.take_chat_joins(body.clone()).unwrap();
    phone.chat_joins_sent(body).unwrap();

    let chats = mac.chats().unwrap();
    assert_eq!(chats.len(), 1);
    assert_eq!(chats[0].peer_id, NEW);
    assert_eq!(phone.chat_joins_to_send().unwrap(), None);
    assert_eq!(mac.chat_joins_to_send().unwrap(), None);

    for damaged in [
        mac.take_chat_joins(vec![0xff]).map(drop),
        mac.chat_joins_sent(vec![0xff]),
    ] {
        assert!(matches!(damaged, Err(LocalStoreError::Malformed)));
    }
}

/// The call log crosses the boundary: recorded, listed newest first, one entry deleted, cleared.
#[test]
fn the_call_log_crosses_the_boundary() {
    let store = LocalStore::in_memory(KEY.to_vec()).unwrap();
    let call = |id: &str, started: i64| LocalCall {
        id: id.into(),
        peer_user_id: "peer".into(),
        peer_name: "Bob".into(),
        direction: 0,
        status: 0,
        started_at: Some(started),
        ended_at: None,
        duration_seconds: 0,
    };
    store.upsert_call(call("a", 100)).unwrap();
    store.upsert_call(call("b", 200)).unwrap();
    assert_eq!(
        store
            .calls(10)
            .unwrap()
            .iter()
            .map(|c| c.id.as_str())
            .collect::<Vec<_>>(),
        ["b", "a"]
    );
    assert!(store.delete_call("b".into()).unwrap());
    assert!(!store.delete_call("b".into()).unwrap());
    assert_eq!(store.calls(10).unwrap().len(), 1);
    assert_eq!(store.delete_all_calls().unwrap(), 1);
    assert!(store.calls(10).unwrap().is_empty());
}

/// A wipe that failed to remove a file is not `Closed` for good: the next `wipe` removes what
/// is left, and only then is the object closed.
///
/// Mutation: drop `wipe_retry` and answer `Closed` from a `None` inner — the second wipe reddens.
#[test]
fn a_failed_wipe_can_be_retried_until_the_files_are_gone() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("retry.db");
    let store = LocalStore::new(path.to_string_lossy().into(), KEY.to_vec()).unwrap();
    store.upsert_contact(contact("peer")).unwrap();
    let blocker = dir.path().join("retry.db-journal");
    std::fs::create_dir(&blocker).unwrap();
    std::fs::write(blocker.join("x"), b"x").unwrap();

    assert!(store.wipe().is_err());
    assert!(matches!(store.contacts(), Err(LocalStoreError::Closed)));
    assert!(!path.exists());

    std::fs::remove_dir_all(&blocker).unwrap();
    store.wipe().unwrap();
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    assert!(matches!(store.wipe(), Err(LocalStoreError::Closed)));
}

/// The media index crosses (todo 327): kinds both ways, the cursor whole or not at all, the chat's
/// auto-save switch. Mutation: accept a partial cursor (order key and id without the item) — the
/// first page is no longer what a partial cursor reads.
#[test]
fn the_media_index_crosses_and_a_partial_cursor_reads_the_first_page() {
    let store = LocalStore::in_memory(KEY.to_vec()).unwrap();
    store.upsert_contact(contact("peer")).unwrap();
    store
        .upsert_chat(LocalChat {
            id: "c1".into(),
            peer_id: "peer".into(),
            last_message_text: None,
            last_message_time: None,
            is_pinned: false,
            unread_count: 0,
        })
        .unwrap();
    store.insert_message(message("m1", "k1"), None).unwrap();
    let entry = |item: u32, id: &str, kind: LocalMediaKind| LocalMediaEntry {
        item,
        media_id: id.into(),
        kind,
        byte_size: 100,
    };
    assert!(
        store
            .set_message_media(
                "m1".into(),
                vec![
                    entry(0, "p", LocalMediaKind::Photo),
                    entry(1, "v", LocalMediaKind::VideoNote),
                ],
            )
            .unwrap()
    );

    let page = store
        .chat_media("c1".into(), vec![], None, None, None, 10)
        .unwrap();
    let ids: Vec<&str> = page.iter().map(|m| m.media_id.as_str()).collect();
    assert_eq!(ids, ["v", "p"]);
    assert!(matches!(page[0].kind, LocalMediaKind::VideoNote));

    let after_first = store
        .chat_media(
            "c1".into(),
            vec![],
            Some("k1".into()),
            Some("m1".into()),
            Some(1),
            10,
        )
        .unwrap();
    assert_eq!(after_first.len(), 1);
    assert_eq!(after_first[0].media_id, "p");
    let partial = store
        .chat_media(
            "c1".into(),
            vec![],
            Some("k1".into()),
            Some("m1".into()),
            None,
            10,
        )
        .unwrap();
    assert_eq!(partial.len(), 2, "a partial cursor is the first page");

    let photos = store
        .chat_media(
            "c1".into(),
            vec![LocalMediaKind::Photo],
            None,
            None,
            None,
            10,
        )
        .unwrap();
    assert_eq!(photos.len(), 1);
    assert_eq!(
        store.media_owners(vec!["v".into()]).unwrap()[0].chat_id,
        "c1"
    );

    assert!(!store.chat_auto_save_media("c1".into()).unwrap());
    assert!(store.set_chat_auto_save_media("c1".into(), true).unwrap());
    assert!(store.chat_auto_save_media("c1".into()).unwrap());
}

/// Holding a copy records the ids the server will store its frames under, so a receipt finds the
/// message though the answer to the send never came. An empty frame has no name: nothing is held.
/// Mutations: record the ids of other bytes; skip the frame without a name.
#[test]
fn a_held_copy_is_known_by_the_ids_its_receipts_will_name() {
    let store = LocalStore::in_memory(vec![7; 32]).unwrap();
    let frames = vec![vec![1, 2], vec![3]];
    store
        .hold_copy("M".into(), "device".into(), frames.clone(), 10)
        .unwrap();
    for frame in &frames {
        let name = sealed_copy_name(frame.clone()).unwrap();
        assert_eq!(
            store.local_message_id(name.message_id).unwrap().as_deref(),
            Some("m")
        );
    }
    store
        .held_frame_taken("M".into(), "device".into(), 0)
        .unwrap();
    let left = store.held_copy("M".into(), "device".into(), 11).unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!((left[0].index, &left[0].payload), (1, &vec![3]));

    assert!(
        store
            .hold_copy("M".into(), "device".into(), vec![vec![9], vec![]], 12)
            .is_err()
    );
    assert_eq!(
        store
            .held_copy("M".into(), "device".into(), 12)
            .unwrap()
            .len(),
        1,
        "the copy held before stays"
    );
}
