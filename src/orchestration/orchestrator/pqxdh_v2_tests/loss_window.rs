//! What an app that dies while it carries out the core's actions keeps of a message (todo 428,
//! `decisions/opened-message-is-stored-before-its-key-is-spent.md`).

use super::*;
use std::collections::HashSet;

/// An app's disk: what it wrote before it died is all it has after.
#[derive(Clone)]
struct Disk {
    session: Vec<u8>,
    state: Vec<u8>,
    processed: HashSet<String>,
    /// What the core asked to keep and the app has not handled.
    kept: Vec<(String, Vec<u8>)>,
    rows: Vec<Vec<u8>>,
}

impl Disk {
    /// The effects in the core's order.
    fn carry_out(&mut self, actions: &[Action]) {
        for action in actions {
            match action {
                Action::SaveToSecureStore { slot, data } => match slot {
                    SecureStoreSlot::Session { .. } => self.session = data.as_ref().to_vec(),
                    SecureStoreSlot::OrchestratorState => self.state = data.as_ref().to_vec(),
                },
                Action::KeepOpened {
                    message_id, frame, ..
                } => {
                    self.kept
                        .push((message_id.clone(), frame.expose().to_vec()));
                    self.processed.insert(message_id.clone());
                }
                Action::MessageDecrypted {
                    message_id, part, ..
                } => {
                    self.rows.push(part.body.clone());
                    self.kept.retain(|(id, _)| id != message_id);
                }
                _ => {}
            }
        }
    }

    /// What a launch does first: what was kept and not handled is read again.
    fn handle_kept(&mut self) {
        for (id, frame) in self.kept.clone() {
            let again = decrypted_actions("alice".into(), id, frame, Default::default());
            self.carry_out(&again);
        }
    }
}

fn kind(action: &Action) -> String {
    format!("{action:?}")
        .chars()
        .take_while(char::is_ascii_alphanumeric)
        .collect()
}

/// The app dies after each effect in turn, starts again from its disk, and the server delivers the
/// message once more. It is in the transcript once, whatever the point.
///
/// Until 0.108 two points lost it: the session with the spent key was saved and the row was not, so
/// the redelivery was `DuplicateDropped` (todo 428).
///
/// Mutation: in `read_message`, push `KeepOpened` after the router's actions — the first is the
/// session's save, and it is lost after it.
#[test]
fn a_message_survives_the_app_dying_at_any_point() {
    let (mut alice, mut bob) = (device("alice"), device("bob"));
    open(&mut alice, &mut bob, false);
    let first = alice.encrypt_text_for("bob", b"first").unwrap();
    respond(&mut bob, &alice, "alice", &first).unwrap();
    let keys = bob.lifecycle.keys().to_record();
    let disk = Disk {
        session: bob.lifecycle.export_session_bytes_for("alice").unwrap(),
        state: bob.export_orchestrator_state_cfe().unwrap(),
        processed: HashSet::new(),
        kept: Vec::new(),
        rows: Vec::new(),
    };
    let started_from = |disk: &Disk| {
        let keys = ClassicKeys::from_record(keys.clone(), now()).unwrap();
        let mut app = Orchestrator::new(keys, "bob".to_string());
        app.import_orchestrator_state_cfe(&disk.state).unwrap();
        app.import_session_cfe("alice", &disk.session).unwrap();
        app
    };
    let receive_again = |app: &mut Orchestrator, disk: &Disk, wire: &[u8]| {
        if disk.processed.contains("m") {
            return Vec::new();
        }
        deliver(app, "alice", "m", wire.to_vec())
    };

    let wire = alice.encrypt_text_for("bob", b"second").unwrap();
    let effects = receive_again(&mut started_from(&disk), &disk, &wire);
    assert_eq!(decrypted(&effects).len(), 1, "the fixture: {effects:?}");

    let mut lost = Vec::new();
    for done in 0..=effects.len() {
        let mut disk = disk.clone();
        disk.carry_out(&effects[..done]);
        disk.handle_kept();
        let again = receive_again(&mut started_from(&disk), &disk, &wire);
        disk.carry_out(&again);
        match disk.rows.len() {
            0 => lost.push(kind(&effects[done - 1])),
            n => assert_eq!(n, 1, "shown {n} times after {done} effects"),
        }
    }
    assert!(lost.is_empty(), "lost after {lost:?}");
}

/// A silent frame is kept when its sender does not say it again. A list of joined chats is taken as
/// sent once it has gone (`chat_joins_sent`), so a lost one is lost for good. Mutation: keep every
/// silent frame, or drop `ChatJoins` from those kept.
#[test]
fn a_silent_frame_that_is_not_said_again_is_kept() {
    let (mut alice, mut bob) = (device("alice"), device("bob"));
    open(&mut alice, &mut bob, false);
    let first = alice.encrypt_text_for("bob", b"first").unwrap();
    respond(&mut bob, &alice, "alice", &first).unwrap();
    for (content_type, is_kept) in [(130, true), (30, true), (129, false), (13, false)] {
        let frame = crate::knst::frame_whole(b"", content_type, &[0x5a; 16]).unwrap();
        let wire = alice.encrypt_bytes_for("bob", &frame).unwrap();
        let actions = deliver(&mut bob, "alice", &format!("m{content_type}"), wire);
        assert_eq!(
            actions.iter().any(|a| kind(a) == "KeepOpened"),
            is_kept,
            "type {content_type}: {actions:?}"
        );
    }
}
