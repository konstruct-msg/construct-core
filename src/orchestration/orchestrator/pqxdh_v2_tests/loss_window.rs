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
    rows: Vec<Vec<u8>>,
}

impl Disk {
    /// The effects in the core's order. `PersistAck` writes nothing here, as in both apps: the
    /// mark goes in beside the row.
    fn carry_out(&mut self, actions: &[Action]) {
        for action in actions {
            match action {
                Action::SaveToSecureStore { slot, data } => match slot {
                    SecureStoreSlot::Session { .. } => self.session = data.as_ref().to_vec(),
                    SecureStoreSlot::OrchestratorState => self.state = data.as_ref().to_vec(),
                },
                Action::MessageDecrypted {
                    message_id, part, ..
                } => {
                    self.rows.push(part.body.clone());
                    self.processed.insert(message_id.clone());
                }
                _ => {}
            }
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
/// message once more. It must be in the transcript whatever the point.
///
/// KNOWN LOSS, todo 428: after the session is saved and before the row is, the key is spent and
/// nothing holds the text, so the redelivery is `DuplicateDropped`. `should_panic` names the exact
/// points; when the core stores the message before it gives the session out, this reddens — drop
/// the attribute then.
///
/// Mutation: in `decide_actions`, put what `decrypted_actions` returns before the router's saves —
/// nothing is lost any more and this reddens.
#[test]
#[should_panic(expected = "lost after [\"SaveToSecureStore\", \"NotifyNewMessage\"]")]
fn a_message_survives_the_app_dying_at_any_point() {
    let (mut alice, mut bob) = (device("alice"), device("bob"));
    open(&mut alice, &mut bob, false);
    let first = alice.encrypt_text_for("bob", b"first").unwrap();
    respond(&mut bob, &alice, "alice", &first).unwrap();
    let keys = bob.lifecycle.client.to_private_keys_cfe().unwrap();
    let disk = Disk {
        session: bob.lifecycle.export_session_bytes_for("alice").unwrap(),
        state: bob.export_orchestrator_state_cfe().unwrap(),
        processed: HashSet::new(),
        rows: Vec::new(),
    };
    let started_from = |disk: &Disk| {
        let client =
            ClassicClient::<ClassicSuiteProvider>::from_private_keys_cfe(keys.clone()).unwrap();
        let mut app = Orchestrator::new(client, "bob".to_string());
        app.import_orchestrator_state_cfe(&disk.state).unwrap();
        app.import_session_cfe("alice", &disk.session).unwrap();
        app
    };
    let receive_again = |app: &mut Orchestrator, disk: &Disk, wire: &[u8]| {
        let actions = deliver(app, "alice", "m", wire.to_vec());
        if !matches!(&actions[..], [Action::CheckAckInDb { .. }]) {
            return actions;
        }
        app.handle_event(IncomingEvent::AckDbResult {
            message_id: "m".to_string(),
            is_processed: disk.processed.contains("m"),
        })
    };

    let wire = alice.encrypt_text_for("bob", b"second").unwrap();
    let effects = receive_again(&mut started_from(&disk), &disk, &wire);
    assert_eq!(decrypted(&effects).len(), 1, "the fixture: {effects:?}");

    let mut lost = Vec::new();
    for done in 0..=effects.len() {
        let mut disk = disk.clone();
        disk.carry_out(&effects[..done]);
        let again = receive_again(&mut started_from(&disk), &disk, &wire);
        disk.carry_out(&again);
        match disk.rows.len() {
            0 => lost.push(kind(&effects[done - 1])),
            n => assert_eq!(n, 1, "shown {n} times after {done} effects"),
        }
    }
    assert!(lost.is_empty(), "lost after {lost:?}");
}
