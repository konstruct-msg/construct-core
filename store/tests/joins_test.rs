//! Chats joined on one device of a person are joined on their others. Why: construct-docs
//! `decisions/joined-chats-reach-own-devices.md`.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use construct_rules::chat::joins::{Join, Joins};
use construct_store::{
    Change, Chat, ChatContinued, Contact, Message, Store, StoreObserver, Table,
    delivery::{FAILED, QUEUED},
};

const OLD: &str = "a-old";
const NEW: &str = "b-new";
const THIRD: &str = "c-third";

/// A device where each of `accounts` has a chat with one message, `said-<account>`.
fn device(accounts: &[&str]) -> Store {
    let store = Store::open_in_memory(&[7; 32]).unwrap();
    for (n, account) in accounts.iter().enumerate() {
        open_chat(&store, account);
        received(&store, &format!("said-{account}"), account, n as i64 + 1);
    }
    store
}

fn open_chat(store: &Store, peer: &str) {
    store
        .insert_contact(&Contact {
            id: peer.into(),
            is_contact: true,
            ..Default::default()
        })
        .unwrap();
    // The first chat may be another account's by now, under the id it had.
    let first = format!("chat-{peer}");
    let id = match store.chat(&first).unwrap() {
        Some(_) => format!("again-{peer}"),
        None => first,
    };
    store
        .insert_chat(&Chat {
            id,
            peer_id: peer.into(),
            ..Default::default()
        })
        .unwrap();
}

fn row(id: &str, chat: &str, peer: &str, n: i64) -> Message {
    Message {
        id: id.into(),
        chat_id: chat.into(),
        from_user_id: peer.into(),
        to_user_id: "me".into(),
        timestamp: n,
        order_key: format!("{n:04}"),
        body: vec![1],
        ..Default::default()
    }
}

fn received(store: &Store, id: &str, peer: &str, n: i64) {
    let chat = store.chat_for_peer(peer).unwrap().unwrap().id;
    store
        .insert_message(&row(id, &chat, peer, n), None)
        .unwrap();
}

fn go_on(store: &Store, peer: &str, next: &str) {
    let chat = store.chat_for_peer(peer).unwrap().unwrap().id;
    assert_eq!(
        store.continue_chat(&chat, next, 50).unwrap(),
        ChatContinued::Continued
    );
}

fn separate(store: &Store, past: &str) {
    let chat = store.chat_of_account(past).unwrap().unwrap().id;
    store.undo_chat_continuation(&chat, past).unwrap().unwrap();
}

/// What the device would send now; it is taken as sent.
fn send(store: &Store) -> Joins {
    let joins = store.chat_joins_to_send().unwrap().expect("owes its list");
    store.chat_joins_sent(&joins).unwrap();
    joins
}

/// Whom the chat holding the message is with, and the past account the message belongs to.
fn place(store: &Store, message: &str) -> (String, Option<String>) {
    let message = store.message(message).unwrap().unwrap();
    let chat = store.chat(&message.chat_id).unwrap().unwrap();
    (chat.peer_id, message.past_account)
}

fn at(peer: &str, past: Option<&str>) -> (String, Option<String>) {
    (peer.into(), past.map(Into::into))
}

fn peers(store: &Store) -> Vec<String> {
    let mut peers: Vec<_> = store
        .chats()
        .unwrap()
        .into_iter()
        .map(|c| c.peer_id)
        .collect();
    peers.sort();
    peers
}

fn import(store: &Store, account: &str, id: &str, n: i64) {
    store
        .write_history_batch(|batch| batch.insert_message(account, row(id, "", account, n), None))
        .unwrap();
}

#[test]
fn chats_joined_on_one_device_are_joined_on_the_other_and_come_apart_there_too() {
    let (phone, mac) = (device(&[OLD, NEW]), device(&[OLD, NEW]));
    go_on(&phone, OLD, NEW);
    mac.take_chat_joins(&send(&phone)).unwrap();
    for store in [&phone, &mac] {
        assert_eq!(peers(store), [NEW]);
        assert_eq!(place(store, "said-a-old"), at(NEW, Some(OLD)));
        assert_eq!(place(store, "said-b-new"), at(NEW, None));
        let chat = store.chat_for_peer(NEW).unwrap().unwrap().id;
        let steps = store.chat_continuations(&chat).unwrap();
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].continued_at, 50, "the day it was done, not today");
    }
    separate(&mac, OLD);
    phone.take_chat_joins(&send(&mac)).unwrap();
    for store in [&phone, &mac] {
        assert_eq!(peers(store), [OLD, NEW]);
        assert_eq!(place(store, "said-a-old"), at(OLD, None));
    }
}

#[test]
fn the_new_account_is_opened_when_this_device_does_not_know_it() {
    let (phone, mac) = (device(&[OLD, NEW]), device(&[OLD]));
    go_on(&phone, OLD, NEW);
    mac.take_chat_joins(&send(&phone)).unwrap();
    assert_eq!(place(&mac, "said-a-old"), at(NEW, Some(OLD)));
    assert!(!mac.contact(NEW).unwrap().unwrap().is_contact);
}

/// The phone's history comes after the list: a new device has no chats when it gets it.
#[test]
fn no_chat_is_opened_for_the_list_and_history_goes_where_it_says() {
    let phone = device(&[OLD, NEW, THIRD]);
    go_on(&phone, OLD, NEW);
    go_on(&phone, NEW, THIRD);
    let list = send(&phone);

    let empty = device(&[]);
    empty.take_chat_joins(&list).unwrap();
    assert!(peers(&empty).is_empty());
    import(&empty, OLD, "m", 1);
    assert_eq!(place(&empty, "m"), at(THIRD, Some(OLD)));
    import(&empty, NEW, "n", 2);
    assert_eq!(place(&empty, "n"), at(THIRD, Some(NEW)));

    let only_new = device(&[NEW]);
    only_new.take_chat_joins(&list).unwrap();
    assert_eq!(peers(&only_new), [THIRD]);
    import(&only_new, OLD, "m", 1);
    assert_eq!(place(&only_new, "m"), at(THIRD, Some(OLD)));

    // Nobody said anything of this one.
    import(&empty, "stranger", "s", 3);
    assert_eq!(place(&empty, "s"), at("stranger", None));
}

#[test]
fn an_account_that_writes_again_keeps_its_own_chat_when_the_list_comes_again() {
    let (phone, mac) = (device(&[OLD, NEW]), device(&[OLD, NEW]));
    go_on(&phone, OLD, NEW);
    let list = send(&phone);
    mac.take_chat_joins(&list).unwrap();
    open_chat(&mac, OLD);
    received(&mac, "again", OLD, 9);
    mac.take_chat_joins(&list).unwrap();
    assert_eq!(place(&mac, "again"), at(OLD, None));
    assert_eq!(place(&mac, "said-a-old"), at(NEW, Some(OLD)));
}

#[test]
fn what_was_not_sent_to_the_old_account_fails_here_too() {
    let (phone, mac) = (device(&[OLD, NEW]), device(&[OLD, NEW]));
    let unsent = Message {
        is_sent_by_me: true,
        delivery_status: QUEUED,
        ..row("unsent", "chat-a-old", "me", 5)
    };
    mac.insert_message(&unsent, None).unwrap();
    go_on(&phone, OLD, NEW);
    mac.take_chat_joins(&send(&phone)).unwrap();
    assert_eq!(
        mac.message("unsent").unwrap().unwrap().delivery_status,
        FAILED
    );
    assert!(mac.pending_sends(None, 5, 10).unwrap().is_empty());
}

#[test]
fn taking_out_an_account_nothing_was_said_with_opens_no_chat() {
    let (phone, mac) = (device(&[OLD, NEW]), device(&[NEW]));
    go_on(&phone, OLD, NEW);
    mac.take_chat_joins(&send(&phone)).unwrap();
    assert_eq!(mac.chat_of_account(OLD).unwrap().unwrap().peer_id, NEW);
    separate(&phone, OLD);
    mac.take_chat_joins(&send(&phone)).unwrap();
    assert_eq!(peers(&mac), [NEW]);
    assert!(mac.chat_of_account(OLD).unwrap().is_none());
}

#[test]
fn a_list_is_owed_until_it_is_sent_and_again_when_the_other_lacks_something() {
    let store = device(&[OLD, NEW]);
    // A device that never sent its list says so even when there is nothing in it.
    assert_eq!(store.chat_joins_to_send().unwrap(), Some(Joins::default()));
    send(&store);
    assert!(store.chat_joins_to_send().unwrap().is_none());

    go_on(&store, OLD, NEW);
    let joined = store.chat_joins_to_send().unwrap().unwrap();
    separate(&store, OLD);
    store.chat_joins_sent(&joined).unwrap();
    let apart = store.chat_joins_to_send().unwrap();
    assert!(apart.is_some(), "it changed while the first was on its way");
    store.chat_joins_sent(&apart.unwrap()).unwrap();
    assert!(store.chat_joins_to_send().unwrap().is_none());

    store.take_chat_joins(&joined).unwrap();
    let answer = store.chat_joins_to_send().unwrap().expect("theirs is old");
    assert_eq!(answer.get(OLD).unwrap().revision, 2);
    store.take_chat_joins(&answer).unwrap();
    assert!(
        store.chat_joins_to_send().unwrap().is_none(),
        "they have it all"
    );
}

#[test]
fn a_chat_says_when_its_preview_is_to_be_set_anew() {
    let (phone, mac) = (device(&[OLD, NEW, THIRD]), device(&[NEW, OLD, THIRD]));
    for (peer, n) in [(NEW, 1), (OLD, 2), (THIRD, 3)] {
        mac.set_chat_preview(&format!("chat-{peer}"), Some(peer), Some(n))
            .unwrap();
    }
    go_on(&phone, OLD, NEW);
    let unsaid = mac.take_chat_joins(&send(&phone)).unwrap();
    assert!(unsaid.is_empty(), "both had one: {unsaid:?}");
    let chat = mac.chat_for_peer(NEW).unwrap().unwrap();
    assert_eq!(chat.last_message_text.as_deref(), Some(OLD));

    separate(&phone, OLD);
    let mut unsaid = mac.take_chat_joins(&send(&phone)).unwrap();
    unsaid.sort();
    let mut both: Vec<String> = [OLD, NEW]
        .iter()
        .map(|peer| mac.chat_for_peer(peer).unwrap().unwrap().id)
        .collect();
    both.sort();
    assert_eq!(unsaid, both);
}

/// The old account wrote again and the person said it is somebody else: an account went on with one.
#[test]
fn an_account_joined_a_second_time_brings_its_messages_from_the_first() {
    let store = device(&[OLD, NEW, THIRD]);
    go_on(&store, OLD, NEW);
    open_chat(&store, OLD);
    received(&store, "again", OLD, 9);
    go_on(&store, OLD, THIRD);
    for message in ["said-a-old", "again"] {
        assert_eq!(place(&store, message), at(THIRD, Some(OLD)), "{message}");
    }
    assert_eq!(place(&store, "said-b-new"), at(NEW, None));
}

#[test]
fn a_chat_that_goes_on_with_a_past_account_goes_where_that_one_went() {
    let store = device(&[OLD, NEW, THIRD]);
    go_on(&store, NEW, THIRD);
    go_on(&store, OLD, NEW);
    assert_eq!(peers(&store), [THIRD]);
    assert_eq!(place(&store, "said-a-old"), at(THIRD, Some(OLD)));
    separate(&store, NEW);
    assert_eq!(place(&store, "said-a-old"), at(NEW, Some(OLD)));
}

/// Mutation: take the past account out of the chat first, as out of any other.
#[test]
fn a_chat_that_comes_back_keeps_its_preview() {
    let store = device(&[OLD, NEW]);
    store
        .set_chat_preview("chat-a-old", Some("words"), Some(9))
        .unwrap();
    received(&store, "last", OLD, 9);
    go_on(&store, OLD, NEW);
    go_on(&store, NEW, OLD);
    let chat = store.chat("chat-a-old").unwrap().unwrap();
    assert_eq!(chat.peer_id, OLD);
    assert_eq!(chat.last_message_text.as_deref(), Some("words"));
}

#[derive(Default)]
struct Seen(Mutex<Vec<Change>>);

impl StoreObserver for Seen {
    fn on_change(&self, change: Change) {
        self.0.lock().unwrap().push(change);
    }
}

/// The rows announced for each table while `act` ran.
fn announced<const N: usize>(
    store: &Store,
    tables: [Table; N],
    act: impl FnOnce(),
) -> [Vec<String>; N] {
    let seen = Arc::new(Seen::default());
    store.set_observer(Some(seen.clone()));
    act();
    store.set_observer(None);
    let changes = seen.0.lock().unwrap();
    tables.map(|table| {
        let of_table = changes.iter().filter(|c| c.table == table);
        let mut ids: Vec<String> = of_table.flat_map(|c| c.ids.clone()).collect();
        ids.sort();
        ids
    })
}

/// Mutation: announce nothing, or leave a merged chat or an added contact out.
#[test]
fn every_row_a_list_changes_is_announced() {
    const TABLES: [Table; 3] = [Table::Contacts, Table::Chats, Table::Messages];
    let phone = device(&[OLD, NEW, THIRD]);
    go_on(&phone, OLD, NEW);
    let first = send(&phone);
    let mac = device(&[OLD, NEW]);
    let [contacts, chats, messages] =
        announced(&mac, TABLES, || drop(mac.take_chat_joins(&first).unwrap()));
    assert!(contacts.is_empty(), "{contacts:?}");
    assert_eq!(chats, ["chat-a-old", "chat-b-new"]);
    assert_eq!(messages, ["said-a-old", "said-b-new"]);

    go_on(&phone, NEW, THIRD);
    let second = send(&phone);
    let [contacts, ..] = announced(&mac, TABLES, || drop(mac.take_chat_joins(&second).unwrap()));
    assert_eq!(contacts, [THIRD]);

    let [.., messages] = announced(&mac, TABLES, || {
        assert!(mac.take_chat_joins(&second).unwrap().is_empty());
    });
    assert!(messages.is_empty(), "nothing new: {messages:?}");

    let empty = device(&[]);
    empty.take_chat_joins(&second).unwrap();
    let [contacts, chats, _] = announced(&empty, TABLES, || {
        empty
            .write_history_batch(|batch| batch.ensure_chat(OLD, true))
            .unwrap();
    });
    let chat = empty.chat_for_peer(THIRD).unwrap().unwrap();
    assert!(chat.is_pinned);
    assert_eq!((contacts, chats), (vec![THIRD.into()], vec![chat.id]));
}

/// Whom the person said an account is by now.
fn stands_for<'a>(joins: &'a Joins, account: &'a str) -> &'a str {
    let went_on = joins.went_on();
    let mut at = account;
    while let Some(next) = went_on.get(at) {
        at = next;
    }
    at
}

struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % sides as u64) as usize
    }
}

/// Three devices, each holding some of the chats, joined and taken apart on all of them while the
/// lists between them come late, twice and out of order. In the end every message is, on every
/// device, in the chat with whom its account stands for, and they fall silent.
#[test]
fn whatever_the_order_all_devices_end_with_the_same_chats() {
    const ACCOUNTS: [&str; 5] = ["a", "b", "c", "d", "e"];
    let mut joined_in_the_end = 0;
    for seed in 1..=50u64 {
        let mut dice = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let held: Vec<Vec<&str>> = (0..3)
            .map(|_| ACCOUNTS.into_iter().filter(|_| dice.roll(4) > 0).collect())
            .collect();
        let devices: Vec<Store> = held.iter().map(|accounts| device(accounts)).collect();
        for store in &devices {
            for id in ACCOUNTS {
                let contact = Contact {
                    id: id.into(),
                    ..Default::default()
                };
                store.insert_contact(&contact).unwrap();
            }
        }
        // (to, list)
        let mut on_the_way: VecDeque<(usize, Joins)> = VecDeque::new();
        let mut acts = 12;
        let mut sent = 0;
        loop {
            let from = dice.roll(3);
            let store = &devices[from];
            if acts > 0 && dice.roll(3) == 0 {
                acts -= 1;
                let chats = store.chats().unwrap();
                if let Some(chat) = chats.get(dice.roll(chats.len().max(1))) {
                    let steps = store.chat_continuations(&chat.id).unwrap();
                    if !steps.is_empty() && dice.roll(2) == 0 {
                        let past = &steps[dice.roll(steps.len())].account_id;
                        store.undo_chat_continuation(&chat.id, past).unwrap();
                    } else {
                        let next = ACCOUNTS[dice.roll(5)];
                        store
                            .continue_chat(&chat.id, next, dice.roll(9) as i64)
                            .unwrap();
                    }
                }
                if let Some(joins) = store.chat_joins_to_send().unwrap() {
                    check(store, &joins, &held[from], seed);
                }
            } else if dice.roll(2) == 0 && !on_the_way.is_empty() {
                let (to, list) = on_the_way.remove(dice.roll(on_the_way.len())).unwrap();
                devices[to].take_chat_joins(&list).unwrap();
                if dice.roll(5) == 0 && acts > 0 {
                    on_the_way.push_back((to, list));
                }
            } else if let Some(list) = store.chat_joins_to_send().unwrap() {
                store.chat_joins_sent(&list).unwrap();
                sent += 1;
                for to in (0..3).filter(|&to| to != from) {
                    on_the_way.push_back((to, list.clone()));
                }
            }
            let quiet = devices
                .iter()
                .all(|d| d.chat_joins_to_send().unwrap().is_none());
            if acts == 0 && quiet && on_the_way.is_empty() {
                break;
            }
            assert!(sent < 60, "seed {seed}: they answer each other for ever");
        }

        go_on_somewhere(&devices[0]);
        let list = send(&devices[0]);
        joined_in_the_end += usize::from(list.went_on().len() > 1);
        for (store, held) in devices.iter().zip(&held) {
            store.take_chat_joins(&list).unwrap();
            assert!(store.chat_joins_to_send().unwrap().is_none(), "seed {seed}");
            check(store, &list, held, seed);
            for (n, account) in ACCOUNTS.iter().enumerate() {
                import(store, account, &format!("said-{account}"), n as i64);
            }
            check(store, &list, &ACCOUNTS, seed);
        }
    }
    assert!(joined_in_the_end > 15, "{joined_in_the_end}: too tame");
}

/// One more word on the first device, so that it owes its list and the test can read it.
fn go_on_somewhere(store: &Store) {
    let received: Joins = [Join {
        past_account: "z".into(),
        next_account: Some("y".into()),
        revision: 1,
        continued_at_ms: 1,
    }]
    .into_iter()
    .collect();
    store.take_chat_joins(&received).unwrap();
    store.take_chat_joins(&Joins::default()).unwrap();
}

fn check(store: &Store, joins: &Joins, accounts: &[&str], seed: u64) {
    for account in accounts {
        let peer = stands_for(joins, account);
        let past = (peer != *account).then_some(*account);
        assert_eq!(
            place(store, &format!("said-{account}")),
            at(peer, past),
            "seed {seed}, {account} of {joins:?}"
        );
    }
}
