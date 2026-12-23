//! What an open transcript asks beyond its page: where the unread begin, and where a text is
//! (construct-docs todo 454).

use construct_store::{CallRecord, Chat, Contact, Message, MessagePlace, Store};

const KEY: [u8; 32] = [7; 32];
const TEXT: i16 = 0;
const PROFILE: i16 = 1;
const CALL: i16 = 3;
const UNSUPPORTED: i16 = 4;
const COMPLETED: i16 = 0;
const MISSED: i16 = 1;

fn store_with_chats(chats: &[&str]) -> Store {
    let store = Store::open_in_memory(&KEY).unwrap();
    for id in chats {
        let peer = format!("peer-{id}");
        let contact = Contact {
            id: peer.clone(),
            is_contact: true,
            ..Default::default()
        };
        store.upsert_contact(&contact).unwrap();
        let chat = Chat {
            id: (*id).into(),
            peer_id: peer,
            ..Default::default()
        };
        store.upsert_chat(&chat).unwrap();
    }
    store
}

fn message(id: &str, chat: &str, order_key: &str) -> Message {
    Message {
        id: id.into(),
        chat_id: chat.into(),
        order_key: order_key.into(),
        ..Default::default()
    }
}

fn incoming(store: &Store, id: &str, order_key: &str, content_type: i16) {
    let row = Message {
        content_type,
        ..message(id, "c", order_key)
    };
    store.insert_message(&row, None).unwrap();
}

fn own(store: &Store, id: &str, order_key: &str) {
    let row = Message {
        is_sent_by_me: true,
        ..message(id, "c", order_key)
    };
    store.insert_message(&row, None).unwrap();
}

fn first_unread(store: &Store, count: i32) -> Option<String> {
    store.set_unread("c", count).unwrap();
    store.first_unread("c").unwrap().map(|m| m.message_id)
}

// MARK: - Where the unread begin

#[test]
fn the_unread_begin_that_many_incoming_messages_back() {
    let store = store_with_chats(&["c", "other"]);
    incoming(&store, "m1", "k1", TEXT);
    incoming(&store, "m2", "k2", TEXT);
    own(&store, "mine", "k3");
    incoming(&store, "m4", "k4", TEXT);
    let row = message("elsewhere", "other", "k9");
    store.insert_message(&row, None).unwrap();

    assert_eq!(first_unread(&store, 0), None);
    assert_eq!(first_unread(&store, -1), None);
    assert_eq!(first_unread(&store, 1).as_deref(), Some("m4"));
    assert_eq!(first_unread(&store, 2).as_deref(), Some("m2"));
    // More unread than messages here — some were deleted: from the first one left.
    assert_eq!(first_unread(&store, 9).as_deref(), Some("m1"));
    assert_eq!(store.first_unread("nobody").unwrap(), None);
}

#[test]
fn messages_of_one_moment_are_told_apart_by_id_as_in_the_transcript() {
    let store = store_with_chats(&["c"]);
    incoming(&store, "b", "k1", TEXT);
    incoming(&store, "a", "k1", TEXT);
    store.set_unread("c", 1).unwrap();
    let place = MessagePlace {
        message_id: "b".into(),
        order_key: "k1".into(),
    };
    assert_eq!(store.first_unread("c").unwrap(), Some(place));
    assert_eq!(first_unread(&store, 2).as_deref(), Some("a"));
}

/// Only what raised the count is counted back over.
#[test]
fn an_answered_call_and_a_service_row_are_not_among_the_unread() {
    let store = store_with_chats(&["c"]);
    let log = |id: &str, status| {
        let call = CallRecord {
            id: id.into(),
            status,
            ..Default::default()
        };
        store.upsert_call(&call).unwrap();
    };
    log("ANSWERED", COMPLETED);
    log("RANG", MISSED);
    incoming(&store, "m1", "k1", TEXT);
    incoming(&store, "call-rang", "k2", CALL);
    incoming(&store, "call-answered", "k3", CALL);
    incoming(&store, "profile", "k4", PROFILE);
    incoming(&store, "m5", "k5", UNSUPPORTED);

    assert_eq!(first_unread(&store, 1).as_deref(), Some("m5"));
    assert_eq!(first_unread(&store, 2).as_deref(), Some("call-rang"));
    assert_eq!(first_unread(&store, 3).as_deref(), Some("m1"));
}

/// The "down" button of an open chat: its count is zero, and what stands below the reader is not.
#[test]
fn what_came_in_after_a_place_is_counted() {
    let store = store_with_chats(&["c", "other"]);
    incoming(&store, "m1", "k1", TEXT);
    incoming(&store, "a", "k2", TEXT);
    incoming(&store, "b", "k2", TEXT);
    own(&store, "mine", "k3");
    incoming(&store, "profile", "k4", PROFILE);
    incoming(&store, "m5", "k5", UNSUPPORTED);
    let row = message("elsewhere", "other", "k9");
    store.insert_message(&row, None).unwrap();

    let after = |order_key: &str, id: &str| {
        let place = MessagePlace {
            message_id: id.into(),
            order_key: order_key.into(),
        };
        store.incoming_after("c", Some(&place)).unwrap()
    };
    assert_eq!(store.incoming_after("c", None).unwrap(), 4);
    assert_eq!(after("k1", "m1"), 3);
    assert_eq!(after("k2", "a"), 2);
    assert_eq!(after("k2", "b"), 1);
    assert_eq!(after("k5", "m5"), 0);
    assert_eq!(store.incoming_after("nobody", None).unwrap(), 0);
}

// MARK: - Where a text is

fn say(store: &Store, id: &str, chat: &str, order_key: &str, timestamp: i64, text: &str) {
    let row = Message {
        timestamp,
        ..message(id, chat, order_key)
    };
    store.insert_message(&row, Some(text)).unwrap();
}

fn found(store: &Store, query: &str) -> Vec<String> {
    let hits = store.search(query, 10).unwrap();
    hits.into_iter().map(|h| h.message_id).collect()
}

fn found_in(store: &Store, chat: &str, query: &str, limit: u32) -> Vec<String> {
    let hits = store.search_chat(chat, query, limit).unwrap();
    hits.into_iter().map(|h| h.message_id).collect()
}

/// One chat is searched in its own order; the sender's clock does not move a match.
#[test]
fn a_chat_is_searched_alone_and_in_its_order() {
    let store = store_with_chats(&["c", "other"]);
    say(&store, "m1", "c", "k1", 900, "the station");
    say(&store, "m2", "c", "k2", 100, "a station too");
    say(&store, "m3", "other", "k3", 500, "their station");
    say(&store, "m4", "c", "k4", 950, "nothing here");

    for query in ["station", "st"] {
        assert_eq!(found_in(&store, "c", query, 10), ["m2", "m1"], "{query}");
        assert_eq!(found_in(&store, "c", query, 1), ["m2"], "{query}");
        assert_eq!(found(&store, query), ["m1", "m3", "m2"], "{query}");
    }
    assert!(found_in(&store, "nobody", "station", 10).is_empty());
}

#[test]
fn one_and_two_characters_are_found_whatever_their_case() {
    let store = store_with_chats(&["c"]);
    say(&store, "ja", "c", "k1", 1, "明日東京駅で会おう");
    say(&store, "ru", "c", "k2", 2, "Да, буду");
    say(&store, "percent", "c", "k3", 3, "100% _sure_");

    assert_eq!(found(&store, "東京"), ["ja"]);
    assert_eq!(found(&store, "駅"), ["ja"]);
    assert_eq!(found(&store, "дА"), ["ru"]);
    assert_eq!(found(&store, "0%"), ["percent"]);
    assert_eq!(found(&store, "%"), ["percent"], "text, not a pattern");
    assert_eq!(found(&store, "_"), ["percent"]);
    assert!(found(&store, "нет").is_empty());
    assert!(found(&store, "").is_empty());
}

/// Mutation: hand the query to FTS as it is typed — `OR` finds both.
#[test]
fn a_typed_operator_is_text() {
    let store = store_with_chats(&["c"]);
    say(&store, "m1", "c", "k1", 1, "the station");
    say(&store, "m2", "c", "k2", 2, "the harbour");
    assert!(found(&store, "station OR harbour").is_empty());
    assert!(found_in(&store, "c", "station OR harbour", 10).is_empty());
}
