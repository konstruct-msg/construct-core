//! A message is written before its key is spent (todo 428), through the surface the apps call: two
//! cores, a real store, an app that stops between the two.

use std::sync::Arc;

use super::super::orchestrator::DISK_IS_FULL;
use super::*;
use crate::crypto::sealed_sender::test_support::TestServer;
use crate::local_store_bindings::{LocalPartOutcome, LocalStore};

/// A peer with a session, and our app: its store, and the keys and blobs it starts from.
struct App {
    peer: Arc<OrchestratorCore>,
    peer_id: String,
    me: String,
    keys: Vec<u8>,
    state: Vec<u8>,
    store: Arc<LocalStore>,
    core: Arc<OrchestratorCore>,
    session: Vec<u8>,
}

fn store() -> Arc<LocalStore> {
    Arc::new(LocalStore::in_memory(vec![0x42; 32]).unwrap())
}

fn facts(account: &str) -> EnvelopeFacts {
    EnvelopeFacts {
        account_id: account.to_string(),
        sent_at: 1_700_000_000,
        order_key: "k".to_string(),
        own_copy: false,
    }
}

impl App {
    /// Both sides have spoken: what the peer writes carries no handshake.
    fn with_session() -> Self {
        let (peer, peer_id) = named_core();
        let (core, me) = named_core();
        peer.reopen_session(me.clone(), pq_bundle(&core)).unwrap();
        let first = peer.encrypt_to_wire(me.clone(), b"first".to_vec()).unwrap();
        let certificate = certified(&TestServer::new(), &peer, &core);
        core.init_receiving_session_from_wire_payload(certificate, first)
            .unwrap();
        let reply = core
            .encrypt_to_wire(peer_id.clone(), b"reply".to_vec())
            .unwrap();
        peer.decrypt_wire_payload(me.clone(), reply).unwrap();
        let store = store();
        core.keep_opened_in(store.clone());
        let session = core.export_session(peer_id.clone()).unwrap();
        Self {
            keys: core.export_private_keys().unwrap(),
            state: core.export_orchestrator_state().unwrap(),
            peer,
            peer_id,
            me,
            store,
            core,
            session,
        }
    }

    /// The process died; what is on disk is the store and the session last saved.
    fn restart(&mut self) {
        self.core = create_orchestrator_core_from_keys(self.keys.clone(), self.me.clone()).unwrap();
        self.core
            .import_orchestrator_state(self.state.clone())
            .unwrap();
        self.core
            .import_session(self.peer_id.clone(), self.session.clone())
            .unwrap();
        self.core.keep_opened_in(self.store.clone());
    }

    /// Save the session the answer gives out, as an app does first.
    fn save(&mut self, actions: &[CfeAction]) {
        for action in actions {
            if let CfeAction::SaveToSecureStore {
                slot: CfeSecureStoreSlot::Session { .. },
                data,
            } = action
            {
                self.session = data.clone();
            }
        }
    }

    fn message(&self, id: &str, body: &[u8], content_type: u8) -> CfeIncomingEvent {
        let frame =
            crate::knst::frame_whole(body, content_type, &[9; 16]).expect("a frame of the fixture");
        CfeIncomingEvent::MessageReceived {
            message_id: id.to_string(),
            from: self.peer_id.clone(),
            data: self.peer.encrypt_to_wire(self.me.clone(), frame).unwrap(),
            sender_certificate: None,
            envelope_session: None,
            envelope: facts("account"),
        }
    }

    fn text(&self, id: &str, text: &str) -> CfeIncomingEvent {
        self.message(id, text.as_bytes(), 1)
    }

    fn deliver(&self, event: &CfeIncomingEvent) -> Result<Vec<CfeAction>, CryptoError> {
        self.core.handle_event(again(event))
    }

    fn launch(&self) -> Vec<CfeAction> {
        self.core
            .handle_event(CfeIncomingEvent::AppLaunched)
            .unwrap()
    }
}

/// The same envelope, delivered once more.
fn again(event: &CfeIncomingEvent) -> CfeIncomingEvent {
    let CfeIncomingEvent::MessageReceived {
        message_id,
        from,
        data,
        envelope,
        ..
    } = event
    else {
        panic!("a message");
    };
    CfeIncomingEvent::MessageReceived {
        message_id: message_id.clone(),
        from: from.clone(),
        data: data.clone(),
        sender_certificate: None,
        envelope_session: None,
        envelope: envelope.clone(),
    }
}

/// `(message id, text, what the envelope said)` of each message handed out.
fn texts(actions: &[CfeAction]) -> Vec<(String, String, EnvelopeFacts)> {
    actions
        .iter()
        .filter_map(|a| match a {
            CfeAction::MessageDecrypted {
                message_id,
                part,
                envelope,
                ..
            } => Some((
                message_id.clone(),
                String::from_utf8(part.body.clone()).unwrap(),
                envelope.clone(),
            )),
            _ => None,
        })
        .collect()
}

fn dropped(actions: &[CfeAction]) -> Vec<(&str, bool)> {
    actions
        .iter()
        .filter_map(|a| match a {
            CfeAction::DuplicateDropped {
                message_id,
                recorded,
            } => Some((message_id.as_str(), *recorded)),
            _ => None,
        })
        .collect()
}

fn gives_out_the_session(actions: &[CfeAction]) -> bool {
    actions.iter().any(|a| {
        matches!(
            a,
            CfeAction::SaveToSecureStore {
                slot: CfeSecureStoreSlot::Session { .. },
                ..
            }
        )
    })
}

fn unavailable<T>(answer: Result<T, CryptoError>) -> bool {
    matches!(answer, Err(CryptoError::StoreUnavailable { .. }))
}

fn hi(id: &str) -> Vec<(String, String, EnvelopeFacts)> {
    vec![(id.to_string(), "hi".to_string(), facts("account"))]
}

/// The app saved the session and died before its row. The launch hands the message out again with
/// what its envelope said; so does the server's redelivery; once handled, neither does.
///
/// Mutations: leave out `keep_opened`'s messages; drop the facts from the row; answer a duplicate
/// without looking for the message; `opened_handled` does nothing.
#[test]
fn a_message_the_app_did_not_handle_comes_again() {
    let mut app = App::with_session();
    let message = app.text("m", "hi");
    let actions = app.deliver(&message).unwrap();
    assert_eq!(texts(&actions), hi("m"));
    app.save(&actions);

    app.restart();
    assert_eq!(texts(&app.launch()), hi("m"));
    let redelivered = app.deliver(&message).unwrap();
    assert_eq!(texts(&redelivered), hi("m"));
    assert_eq!(dropped(&redelivered), []);

    app.core.opened_handled("m".to_string()).unwrap();
    assert_eq!(dropped(&app.deliver(&message).unwrap()), [("m", true)]);
    app.restart();
    assert_eq!(texts(&app.launch()), []);
    assert_eq!(dropped(&app.deliver(&message).unwrap()), [("m", true)]);
}

/// The app died before it saved the session. The message is not lost and not opened twice, and the
/// next one reads on the session that went back.
#[test]
fn a_session_that_went_back_reads_on() {
    let mut app = App::with_session();
    let (first, second) = (app.text("m1", "hi"), app.text("m2", "hi"));
    app.deliver(&first).unwrap();
    app.restart();
    assert_eq!(texts(&app.launch()), hi("m1"));
    assert_eq!(texts(&app.deliver(&second).unwrap()), hi("m2"));
}

/// A store that takes no write: nothing is handed out, nothing is sent and no key state leaves,
/// because every way out carries the spent key. Once it writes again the answer comes whole, the
/// message once.
///
/// Mutations: hand the answer out with the error; take the session from `inner` in
/// `export_session`, `encrypt_to_wire`, `export_one_time_prekeys` or `export_kyber_prekeys`; hand
/// the redelivered copy out beside the first.
#[test]
fn nothing_leaves_until_the_message_is_written() {
    let app = App::with_session();
    let message = app.text("m", "hi");
    DISK_IS_FULL.set(true);
    assert!(unavailable(app.deliver(&message)));
    assert!(unavailable(app.deliver(&message)), "and not a duplicate");
    assert!(unavailable(app.core.export_session(app.peer_id.clone())));
    assert!(unavailable(
        app.core.encrypt_to_wire(app.peer_id.clone(), b"x".to_vec())
    ));
    assert!(unavailable(app.core.export_one_time_prekeys()));
    assert!(unavailable(app.core.export_kyber_prekeys()));
    assert!(unavailable(app.core.retire_session(app.peer_id.clone())));

    DISK_IS_FULL.set(false);
    let actions = app.deliver(&message).unwrap();
    assert_eq!(texts(&actions), hi("m"));
    assert_eq!(dropped(&actions), []);
    assert!(gives_out_the_session(&actions));
    assert!(app.core.export_session(app.peer_id.clone()).is_ok());
}

/// A store that cannot be read — wiped, or not open while the phone is locked — opens nothing: the
/// key is not spent, and the same message reads once there is a store. On the first launch too,
/// when the core has no state to restore.
///
/// Mutation: answer "not processed" when the store does not say.
#[test]
fn without_a_store_to_ask_nothing_is_opened() {
    let app = App::with_session();
    let message = app.text("m", "hi");
    app.store.wipe().unwrap();
    assert!(unavailable(app.deliver(&message)));
    let CfeIncomingEvent::MessageReceived { data, .. } = again(&message) else {
        unreachable!()
    };
    let peer = app.peer_id.clone();
    assert!(
        app.core.decrypt_wire_payload(peer, data).is_ok(),
        "its key is not spent"
    );

    app.core.keep_opened_in(store());
    let next = app.text("next", "hi");
    assert_eq!(texts(&app.deliver(&next).unwrap()), hi("next"));
}

/// No store was given at all: the message is refused with its key unspent, for opened it would be
/// kept nowhere. It reads once there is a store.
///
/// Mutation: route the message when there is no store.
#[test]
fn a_core_with_no_store_opens_nothing() {
    let (peer, peer_id) = named_core();
    let (core, me) = named_core();
    peer.reopen_session(me.clone(), pq_bundle(&core)).unwrap();
    let first = peer.encrypt_to_wire(me.clone(), b"first".to_vec()).unwrap();
    let certificate = certified(&TestServer::new(), &peer, &core);
    core.init_receiving_session_from_wire_payload(certificate, first)
        .unwrap();
    let frame = crate::knst::frame_whole(b"hi", 1, &[9; 16]).unwrap();
    let event = CfeIncomingEvent::MessageReceived {
        message_id: "m".to_string(),
        from: peer_id,
        data: peer.encrypt_to_wire(me, frame).unwrap(),
        sender_certificate: None,
        envelope_session: None,
        envelope: facts("account"),
    };
    assert!(unavailable(core.handle_event(again(&event))));
    core.keep_opened_in(store());
    assert_eq!(texts(&core.handle_event(event).unwrap()), hi("m"));
}

/// The sweep forgets old ids in the store. Mutation: do not carry `ForgetProcessed` out.
#[test]
fn the_sweep_forgets_old_ids_in_the_store() {
    let app = App::with_session();
    let now = crate::orchestration::system_clock().now_ms() as i64;
    let day = 24 * 60 * 60 * 1000;
    for (id, at) in [("old", now - 31 * day), ("recent", now - 29 * day)] {
        app.store
            .mark_processed(id.to_string(), "a".to_string(), at)
            .unwrap();
    }
    app.core
        .handle_event(CfeIncomingEvent::TimerFired {
            timer_id: "gc_sweep".to_string(),
        })
        .unwrap();
    assert!(!app.store.is_processed("old".to_string()).unwrap());
    assert!(app.store.is_processed("recent".to_string()).unwrap());
}

/// A payload nothing can read is recorded by the core too, so a later launch does not read it
/// again. Mutation: leave `MalformedDropped` out of what is written.
#[test]
fn what_cannot_be_read_is_recorded() {
    let app = App::with_session();
    let mut garbage = app.text("m", "hi");
    if let CfeIncomingEvent::MessageReceived { data, .. } = &mut garbage {
        *data = vec![0xFF; 7];
    }
    let actions = app.deliver(&garbage).unwrap();
    assert!(
        actions
            .iter()
            .any(|a| matches!(a, CfeAction::MalformedDropped { .. }))
    );
    assert!(app.store.is_processed("m".to_string()).unwrap());
}

/// A key spent with nothing to show for it: the message may be lost, and the app must not answer
/// "delivered". Mutation: call it recorded.
#[test]
fn a_key_spent_with_no_record_is_said() {
    let app = App::with_session();
    let message = app.text("m", "hi");
    let CfeIncomingEvent::MessageReceived { data, .. } = again(&message) else {
        unreachable!()
    };
    app.core
        .decrypt_wire_payload(app.peer_id.clone(), data)
        .unwrap();
    assert_eq!(dropped(&app.deliver(&message).unwrap()), [("m", false)]);
    assert_eq!(
        dropped(&app.deliver(&message).unwrap()),
        [("m", true)],
        "said once"
    );
}

/// What has an effect is kept; a call signal and a heartbeat are only recorded: a call that was
/// ringing when the app died is over by the next launch.
///
/// Mutation: keep every reading, or only messages, in `is_kept`.
#[test]
fn what_has_no_later_is_not_kept() {
    let mut app = App::with_session();
    // type, kept
    for (content_type, kept) in [
        (1, true),
        (31, true),
        (14, true),
        (27, true),
        (29, true),
        (30, true),
        (12, false),
        (13, false),
        (25, false),
        (26, false),
        (128, false),
        (129, false),
        (200, false),
    ] {
        let id = format!("type-{content_type}");
        let event = app.message(&id, b"body", content_type);
        let actions = app.deliver(&event).unwrap();
        assert!(!actions.is_empty(), "type {content_type}");
        app.save(&actions);
        app.restart();
        let handed_out = app.launch().iter().any(|a| {
            matches!(a,
                CfeAction::MessageDecrypted { message_id, .. }
                | CfeAction::ControlFrameDecrypted { message_id, .. }
                | CfeAction::UnsupportedMessage { message_id, .. }
                | CfeAction::CallSignalDecrypted { message_id, .. } if *message_id == id)
        });
        assert_eq!(handed_out, kept, "type {content_type}");
        app.core.opened_handled(id).unwrap();
        assert_eq!(dropped(&app.deliver(&event).unwrap()).len(), 1);
    }
}

/// The first message of a device: what it says waits in the core with the message, the open writes
/// it before it gives out the burned prekeys, and a message queued behind it is read with no
/// question to the platform (todo 374).
///
/// Mutations: take the prekeys from `inner` in `export_kyber_prekeys`; hand out on launch what the
/// answer already does.
#[test]
fn the_first_message_is_written_before_its_prekeys_go() {
    let (peer, peer_id) = named_core();
    let (core, me) = named_core();
    let certificate = certified(&TestServer::new(), &peer, &core);
    let mut bundle = pq_bundle(&core);
    let one_time = core.generate_kyber_one_time_prekeys(1).unwrap().remove(0);
    bundle.kyber_one_time_prekey_id = Some(one_time.key_id);
    bundle.kyber_one_time_prekey_public = Some(one_time.public_key);
    bundle.kyber_one_time_prekey_created_at = Some(one_time.created_at);
    bundle.kyber_one_time_prekey_signature = Some(one_time.signature);
    bundle.kyber_one_time_prekey_hybrid_signature = Some(one_time.hybrid_signature);
    peer.reopen_session(me.clone(), bundle).unwrap();
    core.keep_opened_in(store());

    let send = |id: &str| {
        let frame = crate::knst::frame_whole(b"hi", 1, &[9; 16]).unwrap();
        core.handle_event(CfeIncomingEvent::MessageReceived {
            message_id: id.to_string(),
            from: peer_id.clone(),
            data: peer.encrypt_to_wire(me.clone(), frame).unwrap(),
            sender_certificate: Some(certificate.clone()),
            envelope_session: None,
            envelope: facts("account"),
        })
        .unwrap()
    };
    assert!(matches!(send("m1")[..], [CfeAction::OpenReceiving { .. }]));
    send("m2");

    DISK_IS_FULL.set(true);
    assert!(unavailable(core.open_receiving(peer_id.clone())));
    assert!(unavailable(core.export_kyber_prekeys()));
    DISK_IS_FULL.set(false);
    let actions = core.handle_event(CfeIncomingEvent::AppLaunched).unwrap();
    assert_eq!(texts(&actions), [hi("m1"), hi("m2")].concat(), "each once");
    assert!(gives_out_the_session(&actions));
}

/// A message in two parts, and the app dies after the last one completed it and before the row. The
/// first part was handled long ago, so the last alone must bring the whole message back; once the
/// message is handled, no part of it stays.
///
/// Mutations: drop the parts as they are joined; keep them once the message is handled.
#[test]
fn a_split_message_survives_until_it_is_handled() {
    let mut app = App::with_session();
    let body = vec![b'a'; 6_000];
    let frames = crate::knst::encode_chunks(&body, 1, &[9; 16]).expect("frames of the fixture");
    let last = frames.len() - 1;
    assert!(last > 0, "the fixture is split");
    let accept = |app: &App, actions: &[CfeAction]| {
        let part = actions
            .iter()
            .find_map(|a| match a {
                CfeAction::MessageDecrypted { part, .. } => Some(part.clone()),
                _ => None,
            })
            .expect("a part");
        app.store
            .accept_message_part("account".to_string(), part, 1)
            .unwrap()
    };
    for (i, frame) in frames.into_iter().enumerate() {
        let event = CfeIncomingEvent::MessageReceived {
            message_id: format!("envelope-{i}"),
            from: app.peer_id.clone(),
            data: app.peer.encrypt_to_wire(app.me.clone(), frame).unwrap(),
            sender_certificate: None,
            envelope_session: None,
            envelope: facts("account"),
        };
        let actions = app.deliver(&event).unwrap();
        app.save(&actions);
        let outcome = accept(&app, &actions);
        if i < last {
            assert_eq!(outcome, LocalPartOutcome::Waiting);
            app.core.opened_handled(format!("envelope-{i}")).unwrap();
        } else {
            assert!(outcome == LocalPartOutcome::Complete { body: body.clone() });
        }
    }

    app.restart();
    let outcome = accept(&app, &app.launch());
    assert!(
        outcome == LocalPartOutcome::Complete { body },
        "whole again"
    );
    app.core.opened_handled(format!("envelope-{last}")).unwrap();
    assert_eq!(
        app.store.give_up_message_parts(i64::MAX).unwrap().len(),
        0,
        "nothing of a handled message waits"
    );
}

/// An answer that waited for the disk comes after the session moved on: the app sent in between
/// and saved what it sent. The late answer must not put the older session over it — after a restart
/// the next message would go under a number already used, and the peer would drop it.
///
/// Mutation: hand the save out as it was made.
#[test]
fn a_late_answer_does_not_bring_back_an_older_session() {
    let mut app = App::with_session();
    let message = app.text("m", "hi");
    DISK_IS_FULL.set(true);
    assert!(unavailable(app.deliver(&message)));
    DISK_IS_FULL.set(false);
    let send = |app: &App| {
        app.core
            .encrypt_to_wire(app.peer_id.clone(), b"out".to_vec())
            .unwrap()
    };
    let read = |app: &App, wire| app.peer.decrypt_wire_payload(app.me.clone(), wire).is_ok();
    assert!(read(&app, send(&app)));
    app.session = app.core.export_session(app.peer_id.clone()).unwrap();

    let late = app.launch();
    assert_eq!(texts(&late), hi("m"));
    assert!(gives_out_the_session(&late));
    app.save(&late);
    app.restart();
    assert!(read(&app, send(&app)), "a number not used before");
}

/// A send reads its own answer and nothing else: what waited comes with the next event that is not
/// a send.
///
/// Mutation: hand it out with the send.
#[test]
fn a_send_is_not_answered_with_an_earlier_message() {
    let app = App::with_session();
    let message = app.text("m", "hi");
    DISK_IS_FULL.set(true);
    assert!(unavailable(app.deliver(&message)));
    DISK_IS_FULL.set(false);
    let sent = app
        .core
        .handle_event(CfeIncomingEvent::OutgoingMessage {
            contact_id: app.peer_id.clone(),
            message_id: "out".to_string(),
            plaintext: crate::knst::frame_whole(b"out", 1, &[8; 16]).unwrap(),
            content_type: 1,
        })
        .unwrap();
    assert!(
        sent.iter()
            .any(|a| matches!(a, CfeAction::SendEncryptedMessage { .. }))
    );
    assert_eq!(texts(&sent), []);
    let next = app
        .core
        .handle_event(CfeIncomingEvent::NetworkReconnected)
        .unwrap();
    assert_eq!(texts(&next), hi("m"));
}
