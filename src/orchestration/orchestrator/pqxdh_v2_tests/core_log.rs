//! What the core's log says about a conversation: nothing while it goes well, and one line for
//! what a tester's log is read for.

use super::*;
use crate::core_log::{CoreLogLevel, lines_of};

fn reads(actions: &[Action], text: &[u8]) {
    let read: Vec<Vec<u8>> = decrypted(actions).into_iter().map(|(_, t)| t).collect();
    assert_eq!(read, vec![text.to_vec()], "{actions:?}");
}

/// Both directions, long enough for PQ epochs to turn, with a message arriving late, one coming
/// round twice, both signed prekeys rotated, a restart, and a renewal of the session.
#[test]
fn a_healthy_conversation_writes_no_line() {
    let ((), lines) = lines_of(|| {
        let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
        let server = trusting_server(&mut bob);
        alice.set_trusted_server_keys(vec![server.verifying_key()]);
        converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);

        for round in 0..40 {
            let first = alice.encrypt_text_for(&bob_id, b"first").unwrap();
            let second = alice.encrypt_text_for(&bob_id, b"second").unwrap();
            let id = |n: u8| format!("a{round}-{n}");
            reads(
                &receive(&mut bob, &alice, &alice_id, &server, &id(2), second.clone()),
                b"second",
            );
            reads(
                &receive(&mut bob, &alice, &alice_id, &server, &id(1), first),
                b"first",
            );
            let again = receive(&mut bob, &alice, &alice_id, &server, &id(2), second);
            assert!(decrypted(&again).is_empty());
            let reply = bob.encrypt_text_for(&alice_id, b"reply").unwrap();
            let id = format!("b{round}");
            reads(
                &receive(&mut alice, &bob, &bob_id, &server, &id, reply),
                b"reply",
            );
        }

        let health = bob.lifecycle.client.get_session_health(&alice_id).unwrap();
        assert!(health.pq_epoch > 0, "the PQ ratchet turned: {health:?}");

        let state = bob.export_orchestrator_state_cfe().unwrap();
        bob.import_orchestrator_state_cfe(&state).unwrap();
        let session = bob.export_session_cfe(&alice_id).unwrap();
        bob.import_session_cfe(&alice_id, &session).unwrap();

        // Alice holds the bundle Bob served before he rotated: his core tries both prekeys.
        let (x3dh, kyber) = bundle_of(&mut bob, true);
        let rotated = bob.begin_spk_rotation().unwrap();
        assert!(bob.commit_spk_rotation(rotated.classic.key_id, rotated.kyber.key_id));
        alice
            .reopen_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        let renewed = alice.encrypt_text_for(&bob_id, b"renewed").unwrap();
        reads(
            &receive(&mut bob, &alice, &alice_id, &server, "renewed", renewed),
            b"renewed",
        );
    });
    assert!(lines.is_empty(), "{lines:#?}");
}

/// What task 452 looks for in a tester's log: a state given back its place, by its session.
#[test]
fn a_state_made_current_again_is_one_line() {
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);
    let late = alice.encrypt_text_for(&bob_id, b"late").unwrap();
    let (x3dh, kyber) = bundle_of(&mut bob, true);
    alice
        .reopen_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    let new = alice.encrypt_text_for(&bob_id, b"new").unwrap();
    receive(&mut bob, &alice, &alice_id, &server, "new", new);

    let (actions, lines) = lines_of(|| receive(&mut bob, &alice, &alice_id, &server, "late", late));
    reads(&actions, b"late");
    let [(CoreLogLevel::Warning, area, line)] = &lines[..] else {
        panic!("one warning, not {lines:#?}");
    };
    assert_eq!(area, "crypto::lifecycle");
    let (said, session) = line.split_once(" session_id=").unwrap();
    assert_eq!(
        said,
        format!(
            "a previous state decrypted — promoted to current contact_id={}…",
            &alice_id[..8]
        )
    );
    assert_eq!(session.len(), 8, "{line}");
}

/// The writer's side of a lost message: its own log says a peer could not read it, and names the
/// message, which the reader's log has too.
#[test]
fn a_message_the_peer_could_not_read_is_one_line_at_its_writer() {
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);
    bob.lifecycle.client.remove_session(&alice_id, now());
    let lost = alice.encrypt_text_for(&bob_id, b"lost").unwrap();
    let told = receive(&mut bob, &alice, &alice_id, &server, "lost", lost);
    let payload = error_payload(&told, "lost");

    let (_, lines) = lines_of(|| {
        alice.handle_event(IncomingEvent::DecryptionErrorReceived {
            contact_id: bob_id.clone(),
            payload,
            opened: false,
        })
    });
    assert_eq!(
        lines,
        vec![(
            CoreLogLevel::Warning,
            "orchestration".to_string(),
            format!(
                "the peer could not read a message of ours contact_id={}… message_id=lost \
                 state=Current",
                &bob_id[..8]
            )
        )]
    );
}
