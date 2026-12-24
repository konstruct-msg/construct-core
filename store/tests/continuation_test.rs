//! A chat goes on with another account of the same person, and back. Why: construct-docs
//! `decisions/a-chat-continues-with-a-new-account.md`.

use std::sync::{Arc, Mutex};

use construct_store::{
    Change, Chat, ChatContinued, Contact, DeliveryStatus, Message, MessagePlace, Store,
    StoreObserver, Table,
    delivery::{ArchiveOutcome, DELIVERED, FAILED, QUEUED, SENDING, SENT},
};

const KEY: [u8; 32] = [7; 32];
const ME: &str = "me";
const OLD: &str = "old-account";
const NEW: &str = "new-account";
const THIRD: &str = "third-account";

fn store() -> Store {
    let store = Store::open_in_memory(&KEY).unwrap();
    for id in [OLD, NEW, THIRD] {
        store
            .insert_contact(&Contact {
                id: id.into(),
                is_contact: true,
                ..Default::default()
            })
            .unwrap();
    }
    store
}

fn open_chat(store: &Store, id: &str, peer: &str) {
    store
        .insert_chat(&Chat {
            id: id.into(),
            peer_id: peer.into(),
            ..Default::default()
        })
        .unwrap();
}

/// A message `n` places down the transcript; `n` is its time too.
fn row(id: &str, chat: &str, peer: &str, n: i64) -> Message {
    Message {
        id: id.into(),
        chat_id: chat.into(),
        from_user_id: peer.into(),
        to_user_id: ME.into(),
        timestamp: n,
        order_key: format!("{n:04}"),
        body: vec![1],
        ..Default::default()
    }
}

fn received(store: &Store, id: &str, chat: &str, peer: &str, n: i64) {
    store
        .insert_message(&row(id, chat, peer, n), Some(&format!("said {id}")))
        .unwrap();
}

fn sent(store: &Store, id: &str, chat: &str, peer: &str, n: i64, status: DeliveryStatus) {
    let message = Message {
        from_user_id: ME.into(),
        to_user_id: peer.into(),
        is_sent_by_me: true,
        delivery_status: status,
        ..row(id, chat, peer, n)
    };
    store.insert_message(&message, None).unwrap();
}

/// The transcript as (message, the past account it belongs to).
fn transcript(store: &Store, chat: &str) -> Vec<(String, Option<String>)> {
    store
        .messages_before(chat, None, 100)
        .unwrap()
        .into_iter()
        .map(|m| (m.id, m.past_account))
        .collect()
}

fn rows(expected: &[(&str, Option<&str>)]) -> Vec<(String, Option<String>)> {
    expected
        .iter()
        .map(|(id, past)| (id.to_string(), past.map(str::to_string)))
        .collect()
}

fn ids(messages: Vec<Message>) -> Vec<String> {
    messages.into_iter().map(|m| m.id).collect()
}

/// (past account, next account, first message with the next one)
fn steps(store: &Store, chat: &str) -> Vec<(String, String, Option<String>)> {
    store
        .chat_continuations(chat)
        .unwrap()
        .into_iter()
        .map(|c| {
            (
                c.account_id,
                c.next_account_id,
                c.starts.map(|p| p.message_id),
            )
        })
        .collect()
}

fn step(past: &str, next: &str, starts: Option<&str>) -> (String, String, Option<String>) {
    (past.into(), next.into(), starts.map(str::to_string))
}

fn peer(store: &Store, chat: &str) -> String {
    store.chat(chat).unwrap().unwrap().peer_id
}

#[test]
fn the_chat_keeps_its_id_and_history_and_is_with_the_new_account() {
    let store = store();
    open_chat(&store, "c", OLD);
    received(&store, "m1", "c", OLD, 1);
    // A service row names no account at all; it was said in the chat with the old one.
    received(&store, "notice", "c", "SYSTEM", 2);
    store.set_chat_pinned("c", true).unwrap();
    store.set_chat_preview("c", Some("said"), Some(2)).unwrap();

    assert_eq!(
        store.continue_chat("c", NEW, 50).unwrap(),
        ChatContinued::Continued
    );

    let chat = store.chat_for_peer(NEW).unwrap().unwrap();
    assert_eq!(chat.id, "c");
    assert!(chat.is_pinned);
    assert_eq!(chat.last_message_text.as_deref(), Some("said"));
    assert!(store.chat_for_peer(OLD).unwrap().is_none());
    assert_eq!(steps(&store, "c"), [step(OLD, NEW, None)]);

    received(&store, "m3", "c", NEW, 3);
    received(&store, "m4", "c", NEW, 4);
    assert_eq!(
        transcript(&store, "c"),
        rows(&[
            ("m1", Some(OLD)),
            ("notice", Some(OLD)),
            ("m3", None),
            ("m4", None)
        ])
    );
    let step = store.chat_continuations("c").unwrap().remove(0);
    assert_eq!(step.continued_at, 50);
    assert_eq!(
        step.starts,
        Some(MessagePlace {
            message_id: "m3".into(),
            order_key: "0003".into()
        })
    );
}

#[test]
fn nothing_changes_without_a_chat_a_contact_or_another_account() {
    let store = store();
    open_chat(&store, "c", OLD);
    received(&store, "m1", "c", OLD, 1);
    sent(&store, "m2", "c", OLD, 2, QUEUED);
    for (chat, account, outcome) in [
        ("nowhere", NEW, ChatContinued::Missing),
        ("c", "a stranger", ChatContinued::Missing),
        ("c", OLD, ChatContinued::SameAccount),
    ] {
        assert_eq!(store.continue_chat(chat, account, 1).unwrap(), outcome);
    }
    assert_eq!(peer(&store, "c"), OLD);
    assert_eq!(transcript(&store, "c"), rows(&[("m1", None), ("m2", None)]));
    assert_eq!(
        store.message("m2").unwrap().unwrap().delivery_status,
        QUEUED
    );
    assert!(steps(&store, "c").is_empty());
    assert!(store.undo_chat_continuation("c", OLD).unwrap().is_none());
}

#[test]
fn a_chat_the_new_account_had_is_merged_in_order() {
    let store = store();
    open_chat(&store, "c", OLD);
    open_chat(&store, "n", NEW);
    received(&store, "m1", "c", OLD, 1);
    received(&store, "m3", "c", OLD, 3);
    received(&store, "m2", "n", NEW, 2);
    received(&store, "m4", "n", NEW, 4);
    store.set_chat_preview("c", Some("three"), Some(3)).unwrap();
    store.set_chat_preview("n", Some("four"), Some(4)).unwrap();
    store.set_unread("c", 1).unwrap();
    store.set_unread("n", 2).unwrap();
    store.set_chat_pinned("n", true).unwrap();

    store.continue_chat("c", NEW, 50).unwrap();

    assert!(store.chat("n").unwrap().is_none());
    let chat = store.chat("c").unwrap().unwrap();
    assert_eq!(chat.peer_id, NEW);
    assert_eq!(chat.last_message_text.as_deref(), Some("four"));
    assert_eq!(chat.last_message_time, Some(4));
    assert_eq!(chat.unread_count, 3);
    assert!(chat.is_pinned);
    assert_eq!(
        transcript(&store, "c"),
        rows(&[
            ("m1", Some(OLD)),
            ("m2", None),
            ("m3", Some(OLD)),
            ("m4", None)
        ])
    );
    assert_eq!(steps(&store, "c"), [step(OLD, NEW, Some("m2"))]);
    let found = store.search_chat("c", "said m4", 10).unwrap();
    assert_eq!(found.len(), 1, "moved with its search text");
}

#[test]
fn the_preview_stays_when_the_kept_chat_spoke_last() {
    let store = store();
    open_chat(&store, "c", OLD);
    open_chat(&store, "n", NEW);
    received(&store, "m1", "n", NEW, 1);
    received(&store, "m2", "c", OLD, 2);
    // The other one's time is later by its sender's clock; the order is the transcript's.
    store.set_chat_preview("n", Some("one"), Some(99)).unwrap();
    store.set_chat_preview("c", Some("two"), Some(2)).unwrap();
    store.continue_chat("c", NEW, 50).unwrap();
    let chat = store.chat("c").unwrap().unwrap();
    assert_eq!(chat.last_message_text.as_deref(), Some("two"));
    assert_eq!(chat.last_message_time, Some(2));
}

#[test]
fn what_was_not_sent_to_the_old_account_is_never_offered_for_the_new_one() {
    let store = store();
    open_chat(&store, "c", OLD);
    sent(&store, "sending", "c", OLD, 1, SENDING);
    sent(&store, "queued", "c", OLD, 2, QUEUED);
    sent(&store, "failed", "c", OLD, 3, FAILED);
    sent(&store, "sent", "c", OLD, 4, SENT);
    sent(&store, "delivered", "c", OLD, 5, DELIVERED);
    received(&store, "theirs", "c", OLD, 6);

    store.continue_chat("c", NEW, 50).unwrap();
    sent(&store, "to-new", "c", NEW, 7, QUEUED);

    let status = |id: &str| store.message(id).unwrap().unwrap().delivery_status;
    assert_eq!(
        [
            "sending",
            "queued",
            "failed",
            "sent",
            "delivered",
            "theirs",
            "to-new"
        ]
        .map(status),
        [FAILED, FAILED, FAILED, SENT, DELIVERED, SENDING, QUEUED]
    );
    assert_eq!(
        ids(store.pending_sends(Some("c"), 5, 10).unwrap()),
        ["to-new"]
    );
    assert_eq!(ids(store.pending_sends(None, 5, 10).unwrap()), ["to-new"]);
    assert!(store.own_messages_in_status(FAILED, 10).unwrap().is_empty());
    // The session with the old account is archived: its messages are not queued again.
    assert_eq!(
        store.apply_session_archive("sent", 5).unwrap(),
        Some(ArchiveOutcome::GiveUp)
    );
    assert_eq!(
        store.apply_session_archive("to-new", 5).unwrap(),
        Some(ArchiveOutcome::Resend)
    );

    let apart = store.undo_chat_continuation("c", OLD).unwrap().unwrap();
    assert_eq!(
        ids(store
            .pending_sends(Some(&apart.past_chat_id), 5, 10)
            .unwrap()),
        ["sending", "queued", "failed", "sent"],
        "they wait for the old account again"
    );
}

#[test]
fn undo_gives_each_account_its_own_messages_back() {
    let store = store();
    open_chat(&store, "c", OLD);
    open_chat(&store, "n", NEW);
    received(&store, "m1", "c", OLD, 1);
    received(&store, "m2", "n", NEW, 2);
    received(&store, "m3", "c", "SYSTEM", 3);
    store.continue_chat("c", NEW, 50).unwrap();
    received(&store, "m4", "c", NEW, 4);
    store.set_chat_preview("c", Some("four"), Some(4)).unwrap();

    let apart = store.undo_chat_continuation("c", OLD).unwrap().unwrap();

    assert_eq!(apart.chat_id, "c");
    assert_eq!(peer(&store, "c"), NEW);
    assert_eq!(peer(&store, &apart.past_chat_id), OLD);
    assert_eq!(transcript(&store, "c"), rows(&[("m2", None), ("m4", None)]));
    assert_eq!(
        transcript(&store, &apart.past_chat_id),
        rows(&[("m1", None), ("m3", None)])
    );
    assert!(steps(&store, "c").is_empty());
    assert!(steps(&store, &apart.past_chat_id).is_empty());
    for (chat, time) in [("c", 4), (apart.past_chat_id.as_str(), 3)] {
        let chat = store.chat(chat).unwrap().unwrap();
        assert_eq!(chat.last_message_text, None);
        assert_eq!(chat.last_message_time, Some(time));
    }
}

#[test]
fn a_late_message_from_the_old_account_opens_its_own_chat_and_undo_returns_to_it() {
    let store = store();
    open_chat(&store, "c", OLD);
    received(&store, "m1", "c", OLD, 1);
    store.continue_chat("c", NEW, 50).unwrap();

    let shown = store.chat_of_account(OLD).unwrap().unwrap();
    assert_eq!((shown.id.as_str(), shown.peer_id.as_str()), ("c", NEW));
    assert_eq!(store.chat_of_account(NEW).unwrap().unwrap().id, "c");
    assert!(store.chat_of_account(THIRD).unwrap().is_none());

    open_chat(&store, "late", OLD);
    received(&store, "m2", "late", OLD, 2);
    assert_eq!(store.chat_of_account(OLD).unwrap().unwrap().id, "late");

    let apart = store.undo_chat_continuation("c", OLD).unwrap().unwrap();
    assert_eq!(apart.past_chat_id, "late");
    assert_eq!(
        transcript(&store, "late"),
        rows(&[("m1", None), ("m2", None)])
    );
}

/// OLD → NEW → THIRD.
fn twice() -> Store {
    let store = store();
    open_chat(&store, "c", OLD);
    received(&store, "m1", "c", OLD, 1);
    store.continue_chat("c", NEW, 50).unwrap();
    received(&store, "m2", "c", NEW, 2);
    store.continue_chat("c", THIRD, 60).unwrap();
    received(&store, "m3", "c", THIRD, 3);
    store
}

#[test]
fn a_chat_continued_twice_comes_apart_at_either_step() {
    let store = twice();
    assert_eq!(
        transcript(&store, "c"),
        rows(&[("m1", Some(OLD)), ("m2", Some(NEW)), ("m3", None)])
    );
    assert_eq!(
        steps(&store, "c"),
        [step(OLD, NEW, Some("m2")), step(NEW, THIRD, Some("m3"))]
    );

    // The last step: what led to it goes along, still joined.
    let apart = store.undo_chat_continuation("c", NEW).unwrap().unwrap();
    let past = apart.past_chat_id.as_str();
    assert_eq!(peer(&store, past), NEW);
    assert_eq!(
        transcript(&store, past),
        rows(&[("m1", Some(OLD)), ("m2", None)])
    );
    assert_eq!(steps(&store, past), [step(OLD, NEW, Some("m2"))]);
    assert_eq!(transcript(&store, "c"), rows(&[("m3", None)]));
    assert!(steps(&store, "c").is_empty());

    // The first step: only that account leaves.
    let store = twice();
    let apart = store.undo_chat_continuation("c", OLD).unwrap().unwrap();
    assert_eq!(
        transcript(&store, &apart.past_chat_id),
        rows(&[("m1", None)])
    );
    assert_eq!(
        transcript(&store, "c"),
        rows(&[("m2", Some(NEW)), ("m3", None)])
    );
    assert_eq!(steps(&store, "c"), [step(NEW, THIRD, Some("m3"))]);
}

#[test]
fn a_chat_can_come_back_to_an_account_it_was_with() {
    let store = store();
    open_chat(&store, "c", OLD);
    received(&store, "m1", "c", OLD, 1);
    store.continue_chat("c", NEW, 50).unwrap();
    received(&store, "m2", "c", NEW, 2);

    store.continue_chat("c", OLD, 60).unwrap();

    assert_eq!(peer(&store, "c"), OLD);
    assert_eq!(
        transcript(&store, "c"),
        rows(&[("m1", None), ("m2", Some(NEW))])
    );
    assert_eq!(steps(&store, "c"), [step(NEW, OLD, Some("m1"))]);
}

#[test]
fn a_merged_chat_brings_the_accounts_it_was_with() {
    let store = store();
    open_chat(&store, "n", NEW);
    received(&store, "m1", "n", NEW, 1);
    store.continue_chat("n", THIRD, 50).unwrap();
    received(&store, "m2", "n", THIRD, 2);
    open_chat(&store, "c", OLD);
    received(&store, "m3", "c", OLD, 3);

    store.continue_chat("c", THIRD, 60).unwrap();

    assert_eq!(
        transcript(&store, "c"),
        rows(&[("m1", Some(NEW)), ("m2", None), ("m3", Some(OLD))])
    );
    assert_eq!(
        steps(&store, "c"),
        [step(NEW, THIRD, Some("m2")), step(OLD, THIRD, Some("m2"))]
    );
    store.undo_chat_continuation("c", OLD).unwrap().unwrap();
    assert_eq!(
        transcript(&store, "c"),
        rows(&[("m1", Some(NEW)), ("m2", None)])
    );
    assert_eq!(steps(&store, "c"), [step(NEW, THIRD, Some("m2"))]);
}

#[test]
fn the_history_outlives_the_old_contact() {
    let store = store();
    open_chat(&store, "c", OLD);
    received(&store, "m1", "c", OLD, 1);
    sent(&store, "m2", "c", OLD, 2, QUEUED);
    store.continue_chat("c", NEW, 50).unwrap();

    store.delete_contact(OLD).unwrap();

    assert_eq!(
        transcript(&store, "c"),
        rows(&[("m1", Some(OLD)), ("m2", Some(OLD))])
    );
    assert!(store.pending_sends(None, 5, 10).unwrap().is_empty());
    // Undo still finds whom they were from, as a person not in the contacts.
    let apart = store.undo_chat_continuation("c", OLD).unwrap().unwrap();
    assert_eq!(peer(&store, &apart.past_chat_id), OLD);
    assert!(!store.contact(OLD).unwrap().unwrap().is_contact);

    let store = twice();
    store.delete_contact(THIRD).unwrap();
    assert_eq!(store.message_count().unwrap(), 0, "the chat was with them");
    assert!(store.chat_of_account(OLD).unwrap().is_none());
}

/// One account may have led to two chats: it wrote again after the first went on, and that chat
/// went on with somebody else. The latest is the one shown for it.
#[test]
fn an_account_in_two_continued_chats_is_shown_the_latest() {
    for late_is_first_by_id in [true, false] {
        let store = store();
        let (first, late) = if late_is_first_by_id {
            ("b", "a")
        } else {
            ("a", "b")
        };
        open_chat(&store, first, OLD);
        store.continue_chat(first, NEW, 50).unwrap();
        open_chat(&store, late, OLD);
        store.continue_chat(late, THIRD, 60).unwrap();
        assert_eq!(store.chat_of_account(OLD).unwrap().unwrap().id, late);
    }
}

/// A history file or transfer from before the two were joined does not open a second chat.
#[test]
fn imported_messages_of_a_past_account_go_where_its_history_is() {
    let store = store();
    open_chat(&store, "c", OLD);
    received(&store, "m1", "c", OLD, 1);
    store.continue_chat("c", NEW, 50).unwrap();
    store
        .write_history_batch(|batch| {
            assert_eq!(batch.ensure_chat(OLD, true)?, "c");
            batch.insert_message(OLD, row("m2", "", OLD, 2), None)?;
            batch.insert_message(NEW, row("m3", "", NEW, 3), None)
        })
        .unwrap();
    assert_eq!(
        transcript(&store, "c"),
        rows(&[("m1", Some(OLD)), ("m2", Some(OLD)), ("m3", None)])
    );
    assert!(store.chat("c").unwrap().unwrap().is_pinned);
    assert_eq!(store.chats().unwrap().len(), 1);
}

#[derive(Default)]
struct Seen(Mutex<Vec<Change>>);

impl StoreObserver for Seen {
    fn on_change(&self, change: Change) {
        self.0.lock().unwrap().push(change);
    }
}

impl Seen {
    fn take(&self, table: Table) -> Vec<String> {
        let mut ids: Vec<String> = self
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.table == table)
            .flat_map(|c| c.ids.clone())
            .collect();
        ids.sort();
        ids
    }
}

#[test]
fn both_directions_announce_every_row_they_changed() {
    let watched = |store: &Store| {
        let seen = Arc::new(Seen::default());
        store.set_observer(Some(seen.clone()));
        seen
    };
    for old_contact_deleted in [false, true] {
        let store = store();
        open_chat(&store, "c", OLD);
        open_chat(&store, "n", NEW);
        received(&store, "m1", "c", OLD, 1);
        received(&store, "m2", "n", NEW, 2);
        let seen = watched(&store);
        store.continue_chat("c", NEW, 50).unwrap();
        assert_eq!(seen.take(Table::Chats), ["c", "n"]);
        assert_eq!(seen.take(Table::Messages), ["m1", "m2"]);
        assert!(seen.take(Table::Contacts).is_empty());

        if old_contact_deleted {
            store.delete_contact(OLD).unwrap();
        } else {
            open_chat(&store, "late", OLD);
        }
        let seen = watched(&store);
        let apart = store.undo_chat_continuation("c", OLD).unwrap().unwrap();
        let mut chats = vec!["c".to_string(), apart.past_chat_id];
        chats.sort();
        assert_eq!(seen.take(Table::Chats), chats);
        assert_eq!(seen.take(Table::Messages), ["m1"]);
        let contacts = seen.take(Table::Contacts);
        assert_eq!(contacts == [OLD], old_contact_deleted, "{contacts:?}");
        assert_eq!(contacts.is_empty(), !old_contact_deleted);
    }
}
