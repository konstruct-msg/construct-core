//! Renewal, decryption errors, and late or duplicate handshakes.

use super::*;

/// A reset is local and sends nothing, so the writer goes on writing on the state the reader
/// dropped. The pair outlives the ratchet: the reader still names the writer and answers it
/// along the same pair, and the writer retires the state and resends.
///
/// Mutation: make `EnvelopeBook::retire_device_except` remove the pairs — this reddens.
#[test]
fn a_reader_that_reset_still_answers_an_envelope_along_its_pair() {
    use crate::crypto::sealed_sender::envelope::EnvelopeKind;
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);
    bob.forget_contact_state(&alice_id);
    let writer_session = alice.lifecycle.active_session_id(&bob_id).unwrap();
    let (x3dh, kyber) = bundle_of(&mut alice, false);
    bob.init_session_with_bundle(&alice_id, x3dh, kyber, false)
        .unwrap();
    let new_reader_session = bob.lifecycle.active_session_id(&alice_id).unwrap();

    let lost = alice.encrypt_text_for(&bob_id, b"lost").unwrap();
    let envelope = alice.seal_envelope(&bob_id, &lost).unwrap();
    let (opened, actions) = deliver_envelope(&mut bob, "lost", &envelope);
    assert!(opened.retired);
    assert_ne!(
        opened.session_id, new_reader_session,
        "the current reader state is not the original pair"
    );
    let (reply, enveloped) = actions
        .iter()
        .find_map(|a| match a {
            Action::SendDecryptionError {
                message_id,
                payload,
                enveloped,
                ..
            } if message_id == "lost" => Some((payload.clone(), *enveloped)),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no decryption error: {actions:?}"));
    assert!(
        enveloped,
        "the answer goes back along the pair, not to an identity key"
    );

    let back = alice
        .open_envelope(&reply)
        .expect("the writer finds the answer by tag");
    assert_eq!(back.kind, EnvelopeKind::DecryptionError);
    assert_eq!(back.device, bob_id);
    assert_eq!(
        back.session_id, writer_session,
        "the error must return on the original pair"
    );
    let answer = alice.handle_event(IncomingEvent::DecryptionErrorReceived {
        contact_id: back.device,
        payload: back.body,
        opened: true,
    });
    assert!(
        answer
            .iter()
            .any(|a| matches!(a, Action::SessionRetired { .. })),
        "{answer:?}"
    );
    assert!(
        answer
            .iter()
            .any(|a| matches!(a, Action::ResendMessage { message_id, .. } if message_id == "lost")),
        "{answer:?}"
    );
}

/// A message no held state reads is answered only to a writer the server vouches for — the
/// check the failed-open path already made. Until 2026-09-28 this path sealed the error to
/// whatever key the certificate named (construct-protocol `DE-1`): an envelope with a
/// certificate no trusted server signed, or one naming another device's key, still drew an
/// error, to a device the sender chose.
///
/// Unanswered is also unrecorded, so the same message with an honest certificate is still
/// answered — a refusal here is not a way to suppress the real writer's error.
///
/// Mutation: seal to `writer_certificate.identity_key` without `vouched_writer` — this reddens.
#[test]
fn an_unread_message_is_answered_only_to_a_writer_the_server_vouches_for() {
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);
    bob.forget_contact_state(&alice_id);

    // Signed by a server Bob does not trust.
    let stranger = TestServer::new();
    let lost = alice.encrypt_text_for(&bob_id, b"lost").unwrap();
    let unsigned = deliver_sealed(
        &mut bob,
        &alice_id,
        certificate(&stranger, &alice),
        "lost",
        lost.clone(),
    );
    assert!(!reports_unreadable(&unsigned), "{unsigned:?}");

    // Signed by the trusted server, but for someone else's key, filed under Alice's device.
    let ((mallory, _), _) = named_pair();
    let misfiled = deliver_sealed(
        &mut bob,
        &alice_id,
        certificate(&server, &mallory),
        "lost",
        lost.clone(),
    );
    assert!(!reports_unreadable(&misfiled), "{misfiled:?}");

    // Neither was recorded: Alice's own certificate still gets her the error.
    let honest = receive(&mut bob, &alice, &alice_id, &server, "lost", lost);
    error_payload(&honest, "lost");
}

/// Bob lost the state; Alice's next message cannot be read. Bob tells her, by the key she
/// wrote with; she retires the state and resends, and the resend opens a new one Bob reads.
/// What END_SESSION did, with the state named instead of guessed.
///
/// Mutation: skip `retire_current` in `handle_decryption_error_received` — the resend goes out
/// on the state Bob cannot read, and this reddens.
#[test]
fn an_unread_message_retires_the_writers_state_and_the_resend_opens_a_new_one() {
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);

    bob.forget_contact_state(&alice_id);
    let lost = alice.encrypt_text_for(&bob_id, b"lost").unwrap();
    let answer = receive(&mut bob, &alice, &alice_id, &server, "lost", lost);
    let payload = error_payload(&answer, "lost");

    let retired = alice.handle_event(IncomingEvent::DecryptionErrorReceived {
        contact_id: bob_id.clone(),
        payload,
        opened: false,
    });
    assert!(retired.iter().any(|a| matches!(
        a,
        Action::SessionRetired { contact_id, without_one_time_prekey: false } if *contact_id == bob_id
    )), "{retired:?}");
    assert!(
        retired.iter().any(|a| matches!(
            a,
            Action::ResendMessage { message_id, .. } if message_id == "lost"
        )),
        "{retired:?}"
    );
    assert!(!alice.has_active_session(&bob_id));

    // What the platform does with `ResendMessage` and no session: open by sending.
    if !alice.has_active_session(&bob_id) {
        let (x3dh, kyber) = bundle_of(&mut bob, true);
        alice
            .init_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
    }
    let again = alice.encrypt_text_for(&bob_id, b"lost").unwrap();
    let got = receive(&mut bob, &alice, &alice_id, &server, "lost-again", again);
    assert_eq!(
        decrypted(&got),
        vec![("lost-again".to_string(), b"lost".to_vec())]
    );
    assert!(!reports_unreadable(&got));
}

/// The same error twice, or an error about a state already replaced, retires nothing: the key
/// is no longer the current state's. And the message is resent once. This is what the 30 s
/// END_SESSION window, the retry budget and the stale-by-timestamp check stood in for.
///
/// Mutation: retire on `RatchetKeyOwner::Previous` too — this reddens.
#[test]
fn a_stale_error_retires_nothing_and_resends_nothing_twice() {
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);

    bob.forget_contact_state(&alice_id);
    let lost = alice.encrypt_text_for(&bob_id, b"lost").unwrap();
    let answer = receive(&mut bob, &alice, &alice_id, &server, "lost", lost);
    let payload = error_payload(&answer, "lost");
    alice.handle_event(IncomingEvent::DecryptionErrorReceived {
        contact_id: bob_id.clone(),
        payload: payload.clone(),
        opened: false,
    });
    let (x3dh, kyber) = bundle_of(&mut bob, true);
    alice
        .init_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    let fresh = alice.lifecycle.active_session_id(&bob_id);

    let again = alice.handle_event(IncomingEvent::DecryptionErrorReceived {
        contact_id: bob_id.clone(),
        payload,
        opened: false,
    });
    assert!(again.is_empty(), "a stale error acted: {again:?}");
    assert_eq!(alice.lifecycle.active_session_id(&bob_id), fresh);
}

/// An error naming a key that is none of ours — forged, or about a state long pruned — does
/// nothing at all.
#[test]
fn an_error_about_no_state_of_ours_does_nothing() {
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);

    let identity = alice
        .get_registration_bundle_fields()
        .unwrap()
        .identity_public;
    let forged = crate::orchestration::decryption_error::DecryptionError {
        ratchet_key: vec![5; 32],
        message_id: "anything".to_string(),
        hint: DecryptionErrorHint::None,
    }
    .seal(&identity)
    .unwrap();
    let answer = alice.handle_event(IncomingEvent::DecryptionErrorReceived {
        contact_id: bob_id.clone(),
        payload: forged,
        opened: false,
    });
    assert!(answer.is_empty(), "{answer:?}");
    assert!(alice.has_active_session(&bob_id));
}

// ── Who can make a writer retire ──────────────────────────────────────────────
//
// An error about a message that came with a certificate arrives in an X25519 box sealed to
// the writer's identity key: anyone can seal one, and the box names no sender — the device it
// is filed under is the platform's. What it can make the writer do rests on the ratchet key it
// names, looked up among the states held with that one device: only the reader of the unread
// message's header has that key.

/// The sending key of `o`'s current state with `peer` — what a genuine error about a message
/// written on it names. A test reads it here; outside, only the reader of the header has it.
fn sending_key(o: &Orchestrator, peer: &str) -> Vec<u8> {
    o.lifecycle
        .client
        .get_session(peer)
        .expect("a current state")
        .messaging_session()
        .sending_ratchet_key()
        .to_vec()
}

/// A decryption error as anyone can make one: sealed to `to`'s public identity key.
fn boxed_error(
    to: &Orchestrator,
    ratchet_key: Vec<u8>,
    message_id: &str,
    hint: DecryptionErrorHint,
) -> Vec<u8> {
    let identity = to.get_registration_bundle_fields().unwrap().identity_public;
    crate::orchestration::decryption_error::DecryptionError {
        ratchet_key,
        message_id: message_id.to_string(),
        hint,
    }
    .seal(&identity)
    .unwrap()
}

fn boxed(o: &mut Orchestrator, contact_id: &str, payload: Vec<u8>) -> Vec<Action> {
    o.handle_event(IncomingEvent::DecryptionErrorReceived {
        contact_id: contact_id.to_string(),
        payload,
        opened: false,
    })
}

/// How many retires and resends `actions` ask for.
fn reactions(actions: &[Action]) -> (usize, usize) {
    let retired = actions
        .iter()
        .filter(|a| matches!(a, Action::SessionRetired { .. }))
        .count();
    let resent = actions
        .iter()
        .filter(|a| matches!(a, Action::ResendMessage { .. }))
        .count();
    (retired, resent)
}

/// Alice converged with `peer` too, so she holds a state with it beside the one with Bob.
fn second_peer(alice: &mut Orchestrator, alice_id: &str) -> (Orchestrator, String) {
    let (mut peer, peer_id) = named_device();
    let server = trusting_server(&mut peer);
    converged(alice, alice_id, &mut peer, &peer_id, &server);
    (peer, peer_id)
}

#[test]
fn a_decryption_error_in_the_certificate_domain_is_rejected() {
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);
    let held = alice.lifecycle.active_session_id(&bob_id);
    let identity = alice
        .get_registration_bundle_fields()
        .unwrap()
        .identity_public;
    let error = DecryptionError {
        ratchet_key: sending_key(&alice, &bob_id),
        message_id: "lost".to_string(),
        hint: DecryptionErrorHint::None,
    };
    let wrong_domain =
        crate::crypto::sealed_sender::seal_to_x25519_public(&error.encode().unwrap(), &identity)
            .unwrap();
    let actions = boxed(&mut alice, &bob_id, wrong_domain);
    assert!(
        matches!(
            actions.as_slice(),
            [Action::NotifyError { code, message }]
                if code == "DECRYPTION_ERROR_UNREADABLE"
                    && message.starts_with("DECRYPTION_ERROR: open failed:")
                    && message.ends_with(&format!("(from {bob_id})"))
        ),
        "wrong-domain box must report an open failure without retire or resend: {actions:?}"
    );
    assert_eq!(alice.lifecycle.active_session_id(&bob_id), held);
}

/// The right ratchet key, filed under another device — one Alice also holds a state with, or
/// one she holds nothing with — retires nothing and resends nothing: the key is looked up among
/// the states with the device the error is filed under, not among all of hers. The same box
/// filed under Bob does retire, so the box is not what was refused.
///
/// Mutation: `ratchet_key_owner` matching the key against every device's current state
/// instead of `contact_id`'s — this reddens.
#[test]
fn a_boxed_error_with_the_right_key_filed_under_another_device_does_nothing() {
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);
    let (_mallory, mallory_id) = second_peer(&mut alice, &alice_id);
    let (_, stranger_id) = named_device();
    let with_bob = alice.lifecycle.active_session_id(&bob_id);
    let with_mallory = alice.lifecycle.active_session_id(&mallory_id);
    let key = sending_key(&alice, &bob_id);

    for from in [&mallory_id, &stranger_id] {
        let forged = boxed_error(&alice, key.clone(), "m0", DecryptionErrorHint::None);
        let answer = boxed(&mut alice, from, forged);
        assert!(answer.is_empty(), "filed under {from}: {answer:?}");
    }
    assert_eq!(alice.lifecycle.active_session_id(&bob_id), with_bob);
    assert_eq!(alice.lifecycle.active_session_id(&mallory_id), with_mallory);
    assert_eq!(sending_key(&alice, &bob_id), key);
    assert_eq!(alice.lifecycle.previous_state_count(&bob_id), 0);
    assert_eq!(alice.lifecycle.previous_state_count(&mallory_id), 0);

    let genuine = boxed_error(&alice, key, "m0", DecryptionErrorHint::None);
    assert_eq!(reactions(&boxed(&mut alice, &bob_id, genuine)), (1, 1));
}

/// A ratchet key that is none of Alice's — whatever the hint asks — changes nothing: the
/// current state stays, so the next send opens no handshake and spends none of Bob's one-time
/// prekeys, and nothing is resent. The keys tried are ones a forger has: zeros, any bytes, and
/// Alice's public identity key.
///
/// Mutation: `ratchet_key_owner` answering `Current` for any key while a current state is
/// held — this reddens.
#[test]
fn a_made_up_ratchet_key_retires_nothing_and_opens_nothing() {
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);
    let with_bob = alice.lifecycle.active_session_id(&bob_id);
    let key = sending_key(&alice, &bob_id);
    let identity = alice
        .get_registration_bundle_fields()
        .unwrap()
        .identity_public;

    for (n, made_up) in [vec![0; 32], vec![5; 32], identity].into_iter().enumerate() {
        for hint in [
            DecryptionErrorHint::None,
            DecryptionErrorHint::PrekeyUnavailable,
        ] {
            let forged = boxed_error(&alice, made_up.clone(), &format!("m{n}"), hint);
            let answer = boxed(&mut alice, &bob_id, forged);
            assert!(answer.is_empty(), "key {n}, {hint:?}: {answer:?}");
        }
    }
    assert_eq!(alice.lifecycle.active_session_id(&bob_id), with_bob);
    assert_eq!(sending_key(&alice, &bob_id), key);
    assert_eq!(alice.lifecycle.previous_state_count(&bob_id), 0);
    assert!(
        alice.has_session_for_sending(&bob_id),
        "the next send would open a new handshake"
    );
}

/// A genuine error replayed after it has done its work — while no state is current, and again
/// once a new state is current and in use — retires nothing more and is not resent again.
///
/// Mutation: drop the `resent_after_error` guard (resend on every error naming a key of ours)
/// — this reddens.
#[test]
fn a_replayed_error_retires_nothing_more_and_resends_nothing_more() {
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);
    bob.forget_contact_state(&alice_id);
    let lost = alice.encrypt_text_for(&bob_id, b"lost").unwrap();
    let answer = receive(&mut bob, &alice, &alice_id, &server, "lost", lost);
    let payload = error_payload(&answer, "lost");

    assert_eq!(
        reactions(&boxed(&mut alice, &bob_id, payload.clone())),
        (1, 1)
    );
    let previous = alice.lifecycle.previous_state_count(&bob_id);

    let replay = boxed(&mut alice, &bob_id, payload.clone());
    assert!(replay.is_empty(), "with no current state: {replay:?}");
    assert!(!alice.has_active_session(&bob_id));
    assert_eq!(alice.lifecycle.previous_state_count(&bob_id), previous);

    let (x3dh, kyber) = bundle_of(&mut bob, true);
    alice
        .init_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    let again = alice.encrypt_text_for(&bob_id, b"lost").unwrap();
    receive(&mut bob, &alice, &alice_id, &server, "lost-again", again);
    let reply = bob.encrypt_text_for(&alice_id, b"got it").unwrap();
    alice.decrypt_text_for(&bob_id, &reply).unwrap();
    let fresh = alice.lifecycle.active_session_id(&bob_id);
    let key = sending_key(&alice, &bob_id);
    let previous = alice.lifecycle.previous_state_count(&bob_id);

    let late = boxed(&mut alice, &bob_id, payload);
    assert!(late.is_empty(), "with a new state in use: {late:?}");
    assert_eq!(alice.lifecycle.active_session_id(&bob_id), fresh);
    assert_eq!(sending_key(&alice, &bob_id), key);
    assert_eq!(alice.lifecycle.previous_state_count(&bob_id), previous);
}

/// The same genuine error many times over, before the platform has acted on any of it, draws
/// one retire and one resend in all.
///
/// Mutation: retire on `RatchetKeyOwner::Previous` as on `Current` — this reddens; so does
/// dropping the `resent_after_error` guard.
#[test]
fn a_burst_of_one_error_draws_one_retire_and_one_resend() {
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);
    bob.forget_contact_state(&alice_id);
    let lost = alice.encrypt_text_for(&bob_id, b"lost").unwrap();
    let answer = receive(&mut bob, &alice, &alice_id, &server, "lost", lost);
    let payload = error_payload(&answer, "lost");

    let all: Vec<Action> = (0..8)
        .flat_map(|_| boxed(&mut alice, &bob_id, payload.clone()))
        .collect();
    assert_eq!(reactions(&all), (1, 1), "{all:?}");
    assert_eq!(alice.lifecycle.previous_state_count(&bob_id), 1);
}

/// An error in a session envelope is filed under the device whose pair opened it. Mallory,
/// who holds a pair with Alice, sends one quoting Alice's key with Bob: it opens as Mallory's,
/// and does nothing. One sealed on a pair Alice does not hold does not open at all.
///
/// Mutation: `ratchet_key_owner` matching the key against every device's current state
/// instead of `contact_id`'s — this reddens.
#[test]
fn an_enveloped_error_names_the_pair_it_came_by_not_the_state_it_quotes() {
    use crate::crypto::sealed_sender::envelope::EnvelopeKind;
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);
    let (mut mallory, mallory_id) = second_peer(&mut alice, &alice_id);
    let with_bob = alice.lifecycle.active_session_id(&bob_id);
    let with_mallory = alice.lifecycle.active_session_id(&mallory_id);
    let key = sending_key(&alice, &bob_id);
    let error = crate::orchestration::decryption_error::DecryptionError {
        ratchet_key: key.clone(),
        message_id: "m0".to_string(),
        hint: DecryptionErrorHint::None,
    }
    .encode()
    .unwrap();

    let on_mallorys_pair = mallory.lifecycle.active_session_id(&alice_id).unwrap();
    let envelope = mallory
        .lifecycle
        .client
        .envelopes()
        .seal_reply(&on_mallorys_pair, &error)
        .unwrap();
    let opened = alice
        .open_envelope(&envelope)
        .expect("Alice holds the pair");
    assert_eq!(opened.kind, EnvelopeKind::DecryptionError);
    assert_eq!(opened.device, mallory_id);
    let answer = alice.handle_event(IncomingEvent::DecryptionErrorReceived {
        contact_id: opened.device,
        payload: opened.body,
        opened: true,
    });
    assert!(answer.is_empty(), "{answer:?}");
    assert_eq!(alice.lifecycle.active_session_id(&bob_id), with_bob);
    assert_eq!(alice.lifecycle.active_session_id(&mallory_id), with_mallory);
    assert_eq!(sending_key(&alice, &bob_id), key);

    let (mut carol, carol_id) = named_device();
    let server_c = trusting_server(&mut carol);
    converged(&mut mallory, &mallory_id, &mut carol, &carol_id, &server_c);
    let not_alices = mallory.lifecycle.active_session_id(&carol_id).unwrap();
    let stray = mallory
        .lifecycle
        .client
        .envelopes()
        .seal_reply(&not_alices, &error)
        .unwrap();
    assert!(alice.open_envelope(&stray).is_none());
}

/// One error per unread message: it is recorded as processed with the error, so a redelivery does
/// not come here to be answered again.
///
/// Mutation: drop the `mark_processed` in the `DecryptionErrorNeeded` arm — this reddens.
#[test]
fn an_unread_message_is_recorded_with_its_error() {
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);

    bob.forget_contact_state(&alice_id);
    let lost = alice.encrypt_text_for(&bob_id, b"lost").unwrap();
    let answer = receive(&mut bob, &alice, &alice_id, &server, "lost", lost);
    assert!(reports_unreadable(&answer));
    assert!(records(&answer, "lost"), "{answer:?}");
}

/// A handshake Bob cannot open because the one-time Kyber key it names is gone: the error
/// says so, and Alice's next open goes without a one-time prekey. What END_SESSION's
/// `OTPK_UNREPRODUCIBLE` reason carried, now inside the sealed error.
///
/// Mutation: always send `DecryptionErrorHint::None` from `open_receiving` — this reddens.
#[test]
fn a_handshake_whose_prekey_is_gone_asks_for_an_open_without_one() {
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    let (x3dh, kyber) = bundle_of(&mut bob, true);
    let burned = kyber
        .one_time_prekey_id
        .expect("the bundle carries a one-time key");
    alice
        .init_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    assert!(bob.lifecycle.consume_kyber_one_time_prekey(burned));

    let m0 = alice.encrypt_text_for(&bob_id, b"hello").unwrap();
    let answer = receive(&mut bob, &alice, &alice_id, &server, "m0", m0);
    let payload = error_payload(&answer, "m0");
    // Given up is answered: a redelivery would ask for a second open and send a second error.
    // Mutation: drop the `mark_processed` beside the error in `open_receiving`.
    assert!(records(&answer, "m0"), "{answer:?}");

    let retired = alice.handle_event(IncomingEvent::DecryptionErrorReceived {
        contact_id: bob_id.clone(),
        payload,
        opened: false,
    });
    assert!(
        retired.iter().any(|a| matches!(
            a,
            Action::SessionRetired {
                without_one_time_prekey: true,
                ..
            }
        )),
        "{retired:?}"
    );
}

/// The open that follows honours the hint itself (todo/253). The bundle Alice opens from still
/// names the one-time key Bob no longer holds — the server does not know it is gone — and the
/// open goes on Bob's signed prekeys, so Bob reads it. The open after that uses one-time keys
/// again.
///
/// Mutation: keep the bundle's one-time keys in `init_session_with_bundle` — Bob cannot open
/// and this reddens. Mutation: never clear the mark — the last assertion reddens.
#[test]
fn the_open_after_the_hint_goes_without_the_missing_prekey() {
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    let (x3dh, kyber) = bundle_of(&mut bob, true);
    let burned = kyber
        .one_time_prekey_id
        .expect("the bundle carries a one-time key");
    alice
        .init_session_with_bundle(&bob_id, x3dh.clone(), kyber.clone(), false)
        .unwrap();
    assert!(bob.lifecycle.consume_kyber_one_time_prekey(burned));
    let m0 = alice.encrypt_text_for(&bob_id, b"hello").unwrap();
    let answer = receive(&mut bob, &alice, &alice_id, &server, "m0", m0);
    alice.handle_event(IncomingEvent::DecryptionErrorReceived {
        contact_id: bob_id.clone(),
        payload: error_payload(&answer, "m0"),
        opened: false,
    });
    assert!(alice.opens_without_one_time_prekey(&bob_id));

    alice
        .reopen_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    let n0 = alice.encrypt_text_for(&bob_id, b"again").unwrap();
    receive(&mut bob, &alice, &alice_id, &server, "n0", n0);

    assert!(
        bob.lifecycle.client.has_session(&alice_id),
        "Bob opened from the second handshake"
    );
    assert!(
        !alice.opens_without_one_time_prekey(&bob_id),
        "the mark goes with the open that honoured it"
    );
}

/// The same for the classical one-time prekey, which the iOS copy of this hint was the only one
/// to drop. Mutation: keep the bundle's classical one-time key — this reddens.
#[test]
fn the_open_after_the_hint_goes_without_the_missing_classical_prekey() {
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    let (mut x3dh, kyber) = bundle_of(&mut bob, false);
    let (id, public) = bob
        .lifecycle
        .client
        .key_manager_mut()
        .generate_one_time_prekeys(1)
        .unwrap()
        .remove(0);
    x3dh.one_time_prekey_id = Some(id);
    x3dh.one_time_prekey_public = Some(ClassicSuiteProvider::kem_public_key_from_bytes(public));
    alice
        .init_session_with_bundle(&bob_id, x3dh.clone(), kyber.clone(), false)
        .unwrap();
    assert_ne!(id, 0, "the bundle contains a one-time prekey");
    assert_eq!(
        alice.lifecycle.client.take_pending_otpk_id(&bob_id),
        0,
        "the header owns the prekey ID; no pending copy is left"
    );
    bob.lifecycle
        .client
        .key_manager_mut()
        .consume_one_time_prekey(id)
        .expect("Bob held it");
    let m0 = alice.encrypt_text_for(&bob_id, b"hello").unwrap();
    assert_eq!(
        crate::wire_payload::unpack(&m0).unwrap().one_time_prekey_id,
        id
    );
    let answer = receive(&mut bob, &alice, &alice_id, &server, "m0", m0);
    alice.handle_event(IncomingEvent::DecryptionErrorReceived {
        contact_id: bob_id.clone(),
        payload: error_payload(&answer, "m0"),
        opened: false,
    });
    assert!(
        alice.opens_without_one_time_prekey(&bob_id),
        "Bob said the prekey is gone"
    );

    alice
        .reopen_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    let n0 = alice.encrypt_text_for(&bob_id, b"again").unwrap();
    receive(&mut bob, &alice, &alice_id, &server, "n0", n0);

    assert!(
        bob.lifecycle.client.has_session(&alice_id),
        "Bob opened from the second handshake"
    );
}

/// Alice reopens over the session they hold. What she sent on the old state before the reopen
/// still decrypts, and the new state's second message, arriving before its first, opens it;
/// the first then decrypts on its skipped key. On the stand (2026-09-27) the second got an
/// END_SESSION.
///
/// Mutation: drop the held session instead of retiring it in `reopen_with` — the message
/// on the old state, delivered after, reddens this.
#[test]
fn a_new_state_opens_from_any_of_its_messages_and_the_old_one_still_reads() {
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    let (x3dh, kyber) = bundle_of(&mut bob, true);
    alice
        .init_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    let m0 = alice.encrypt_text_for(&bob_id, b"hello").unwrap();
    receive(&mut bob, &alice, &alice_id, &server, "m0", m0);
    let reply = bob.encrypt_text_for(&alice_id, b"hi").unwrap();
    alice.decrypt_text_for(&bob_id, &reply).unwrap();

    let late_on_old = alice.encrypt_text_for(&bob_id, b"late").unwrap();
    let (x3dh, kyber) = bundle_of(&mut bob, true);
    alice
        .reopen_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    let n0 = alice.encrypt_text_for(&bob_id, b"n0").unwrap();
    let n1 = alice.encrypt_text_for(&bob_id, b"n1").unwrap();

    let opened = receive(&mut bob, &alice, &alice_id, &server, "n1", n1);
    assert_eq!(decrypted(&opened), vec![("n1".to_string(), b"n1".to_vec())]);
    let earlier = receive(&mut bob, &alice, &alice_id, &server, "n0", n0);
    assert_eq!(
        decrypted(&earlier),
        vec![("n0".to_string(), b"n0".to_vec())]
    );
    let old = receive(&mut bob, &alice, &alice_id, &server, "late", late_on_old);
    assert_eq!(
        decrypted(&old),
        vec![("late".to_string(), b"late".to_vec())]
    );
    for actions in [&opened, &earlier, &old] {
        assert!(!reports_unreadable(actions), "{actions:?}");
    }
}

/// A sibling's copy opens outside the queue (`receiving_from_certificate`), and a state held
/// with that sibling is kept as a previous one, not dropped — what it still has in flight
/// decrypts.
///
/// Mutation: drop the `retire` in `reopen_with` — the late message reddens.
#[test]
fn a_siblings_new_state_opened_outside_the_queue_keeps_the_old_one() {
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    let (x3dh, kyber) = bundle_of(&mut bob, true);
    alice
        .init_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    let m0 = alice.encrypt_text_for(&bob_id, b"m0").unwrap();
    bob.receiving_from_certificate(&certificate(&server, &alice), &m0)
        .unwrap();
    let late = alice.encrypt_text_for(&bob_id, b"late").unwrap();

    let (x3dh, kyber) = bundle_of(&mut bob, true);
    alice
        .reopen_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    let n0 = alice.encrypt_text_for(&bob_id, b"n0").unwrap();
    let (_, plaintext) = bob
        .receiving_from_certificate(&certificate(&server, &alice), &n0)
        .unwrap();
    assert_eq!(text_of(&plaintext), b"n0");
    assert_eq!(bob.lifecycle.previous_state_count(&alice_id), 1);
    assert_eq!(bob.decrypt_text_for(&alice_id, &late).unwrap(), b"late");
}

#[test]
fn a_refused_sibling_reopen_keeps_the_session_current() {
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    let cert = certificate(&server, &alice);
    let (x3dh, kyber) = bundle_of(&mut bob, false);
    alice
        .init_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    let first = alice.encrypt_text_for(&bob_id, b"first").unwrap();
    bob.receiving_from_certificate(&cert, &first).unwrap();
    let held = bob.lifecycle.active_session_id(&alice_id).unwrap();
    let late = alice.encrypt_text_for(&bob_id, b"late").unwrap();

    let (mut x3dh, kyber) = bundle_of(&mut bob, true);
    let (id, public) = bob.generate_otpks(1).unwrap().remove(0);
    x3dh.one_time_prekey_id = Some(id);
    x3dh.one_time_prekey_public = Some(public);
    let (classic_count, kyber_count) = (bob.otpk_count(), bob.kyber_one_time_prekey_count());
    alice
        .reopen_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    let reinit = alice.encrypt_text_for(&bob_id, b"again").unwrap();
    let mut damaged = reinit.clone();
    *damaged.last_mut().unwrap() ^= 1;
    bob.receiving_from_certificate(&cert, &damaged).unwrap_err();

    assert_eq!(
        bob.lifecycle.active_session_id(&alice_id).as_ref(),
        Some(&held)
    );
    assert_eq!(bob.lifecycle.previous_state_count(&alice_id), 0);
    assert_eq!(
        (bob.otpk_count(), bob.kyber_one_time_prekey_count()),
        (classic_count, kyber_count)
    );
    assert_eq!(bob.decrypt_text_for(&alice_id, &late).unwrap(), b"late");

    let (_, plaintext) = bob.receiving_from_certificate(&cert, &reinit).unwrap();
    assert_eq!(text_of(&plaintext), b"again");
    assert_eq!(
        (bob.otpk_count(), bob.kyber_one_time_prekey_count()),
        (classic_count - 1, kyber_count - 1)
    );
    assert_ne!(
        bob.lifecycle.active_session_id(&alice_id).as_ref(),
        Some(&held)
    );
    assert_eq!(bob.lifecycle.previous_state_count(&alice_id), 1);
}

/// A handshake that does not open leaves the session Bob holds exactly as it was; the queue
/// goes, and the platform is told which carriers were tried.
///
/// Mutation: drop the `put_back_session` on a failed attempt — this reddens.
#[test]
fn an_attempt_that_opens_nothing_keeps_the_session_it_found() {
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    let (x3dh, kyber) = bundle_of(&mut bob, false);
    alice
        .init_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    let msg0 = alice.encrypt_text_for(&bob_id, b"first").unwrap();
    respond(&mut bob, &alice, &alice_id, &msg0).unwrap();
    let before = bob.get_session_health(&alice_id).unwrap().session_id;

    // Alice reopens; her handshake arrives damaged in the KEM ciphertext, so no state decrypts
    // it and it cannot open a new one either.
    let (x3dh, kyber) = bundle_of(&mut bob, false);
    alice
        .reopen_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    let mut reinit = alice.encrypt_text_for(&bob_id, b"again").unwrap();
    reinit[crate::wire_payload::HEADER_SIZE + 10] ^= 0x01;
    deliver_sealed(
        &mut bob,
        &alice_id,
        certificate(&server, &alice),
        "m-reinit",
        reinit,
    );
    assert_eq!(bob.router.pending_messages(&alice_id).len(), 1);

    let opened = bob.open_receiving(&alice_id);
    assert!(opened.opened_device.is_none());
    assert_eq!(opened.tried_message_ids, vec!["m-reinit".to_string()]);
    assert_eq!(
        bob.get_session_health(&alice_id).unwrap().session_id,
        before,
        "the held session is untouched"
    );
    assert_eq!(bob.lifecycle.previous_state_count(&alice_id), 0);
    assert!(bob.router.pending_messages(&alice_id).is_empty());
}

/// The first message coming round again — the platform replaying it, or a stream replayed
/// below its cursor — is a duplicate: its key is spent. Read as a failure it would open a new
/// state from its own header or tear the session down.
///
/// Mutation: drop the `MESSAGE_KEY_CONSUMED` arm from the router — this reddens.
#[test]
fn the_first_message_coming_round_again_is_a_duplicate() {
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    let (x3dh, kyber) = bundle_of(&mut bob, true);
    alice
        .init_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    let m0 = alice.encrypt_text_for(&bob_id, b"first").unwrap();
    let m1 = alice.encrypt_text_for(&bob_id, b"second").unwrap();
    let opened = receive(&mut bob, &alice, &alice_id, &server, "m0", m0.clone());
    // The opener is recorded like any read message: a call signal that opened the session is kept
    // nowhere else. Mutation: drop the `mark_processed` in `receiving_opened`.
    assert!(records(&opened, "m0"), "{opened:?}");
    let session = bob.lifecycle.active_session_id(&alice_id).unwrap();

    let again = receive(&mut bob, &alice, &alice_id, &server, "m0-copy", m0);
    assert!(
        again.iter().any(
            |a| matches!(a, Action::DuplicateDropped { message_id, recorded: false } if message_id == "m0-copy")
        ),
        "{again:?}"
    );
    assert!(!reports_unreadable(&again));
    assert!(
        !again
            .iter()
            .any(|a| matches!(a, Action::OpenReceiving { .. })),
        "{again:?}"
    );
    assert_eq!(bob.lifecycle.active_session_id(&alice_id).unwrap(), session);

    let next = receive(&mut bob, &alice, &alice_id, &server, "m1", m1);
    assert_eq!(
        decrypted(&next),
        vec![("m1".to_string(), b"second".to_vec())]
    );
}

/// The peer's own init counts as in flight only while it is fresh — an unopenable handshake
/// must stop answering "in flight" (2026-09-04 18:08).
#[test]
fn a_queued_handshake_is_in_flight_only_while_fresh() {
    let clock = Arc::new(crate::orchestration::clock::MockClock::new(1_000));
    let (mut alice, alice_id) = named_device();
    let mut bob = Orchestrator::new_with_clock(
        ClassicClient::<ClassicSuiteProvider>::new().unwrap(),
        "pending".to_string(),
        clock.clone(),
    );
    bob.lifecycle
        .client
        .key_manager_mut()
        .ensure_hybrid_signature_key()
        .unwrap();
    bob.begin_kyber_spk_rotation().unwrap();
    assert!(bob.commit_kyber_spk_rotation());
    let bob_id = crate::device_id::derive_device_id(
        &bob.get_registration_bundle_fields()
            .unwrap()
            .identity_public,
    );
    bob.set_my_user_id(bob_id.clone());
    let (x3dh, kyber) = bundle_of(&mut bob, false);
    alice
        .init_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    deliver(
        &mut bob,
        &alice_id,
        "m0",
        alice.encrypt_text_for(&bob_id, b"hi").unwrap(),
    );

    assert!(bob.peer_handshake_held(std::slice::from_ref(&alice_id)));
    assert!(!bob.peer_handshake_held(&["someone-else".to_string()]));
    clock.set_ms(1_000 + crate::orchestration::message_router::PEER_INIT_FRESH_MS + 1);
    assert!(
        !bob.peer_handshake_held(&[alice_id]),
        "stale is not in flight"
    );
}

/// A redelivery of a message that waits is not a second carrier.
#[test]
fn a_redelivered_first_message_queues_once() {
    let (mut alice, alice_id) = named_device();
    let (mut bob, bob_id) = named_device();
    let (x3dh, kyber) = bundle_of(&mut bob, false);
    alice
        .init_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    let msg0 = alice.encrypt_text_for(&bob_id, b"first").unwrap();
    deliver(&mut bob, &alice_id, "m0", msg0.clone());
    deliver(&mut bob, &alice_id, "m0", msg0);
    assert_eq!(bob.router.pending_messages(&alice_id).len(), 1);
}
