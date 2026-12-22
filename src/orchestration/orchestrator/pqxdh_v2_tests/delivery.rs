//! Incoming certificates, envelopes, and notification extension reads.

use super::*;
use crate::protobuf_wire::{FieldWriter, bytes_field};

// ── open_receiving: the walk is the core's ─────────────────────────────────

/// First contact: the message waits in the core's queue, and the core opens the session from
/// the key its certificate names — no bundle — answers the opener like a live decrypt, and
/// drains what queued behind it.
///
/// Mutation: skip `after_session_opened` in `receiving_opened` — the second message is not
/// drained and this reddens.
#[test]
fn a_first_contact_opens_from_the_certificate_alone() {
    let (mut alice, alice_id) = named_device();
    let (mut bob, bob_id) = named_device();
    let server = trusting_server(&mut bob);
    let (x3dh, kyber) = bundle_of(&mut bob, true);
    alice
        .init_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    let msg0 = alice.encrypt_text_for(&bob_id, b"first").unwrap();
    let msg1 = alice.encrypt_text_for(&bob_id, b"second").unwrap();

    let cert = certificate(&server, &alice);
    let queued = deliver_sealed(&mut bob, &alice_id, cert.clone(), "m0", msg0);
    assert!(
        queued
            .iter()
            .any(|a| matches!(a, Action::OpenReceiving { contact_id } if *contact_id == alice_id)),
        "{queued:?}"
    );
    deliver_sealed(&mut bob, &alice_id, cert, "m1", msg1);

    let opened = bob.open_receiving(&alice_id);

    assert_eq!(opened.opened_device.as_deref(), Some(alice_id.as_str()));
    assert_eq!(opened.opener_message_id.as_deref(), Some("m0"));
    assert_eq!(
        decrypted(&opened.actions),
        vec![
            ("m0".to_string(), b"first".to_vec()),
            ("m1".to_string(), b"second".to_vec())
        ]
    );
    assert!(opened.actions.iter().any(|a| matches!(
        a,
        Action::SaveToSecureStore {
            slot: SecureStoreSlot::Session { .. },
            ..
        }
    )));
    assert!(bob.router.pending_messages(&alice_id).is_empty());
    assert_eq!(
        bob.get_session_health(&alice_id).unwrap().pq_handshake,
        PqHandshake::InitialV2
    );
}

/// An unsealed message names no key the server vouched for: it cannot open, and the queue goes.
#[test]
fn a_message_without_a_certificate_does_not_open() {
    let (mut alice, alice_id) = named_device();
    let (mut bob, bob_id) = named_device();
    trusting_server(&mut bob);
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

    let opened = bob.open_receiving(&alice_id);
    assert!(opened.opened_device.is_none());
    assert_eq!(opened.tried_message_ids, vec!["m0".to_string()]);
    assert!(
        opened
            .last_error
            .as_deref()
            .is_some_and(|e| e.starts_with("SENDER_CERTIFICATE_MISSING")),
        "{:?}",
        opened.last_error
    );
    assert!(!bob.lifecycle.client.has_session(&alice_id));
    assert!(bob.router.pending_messages(&alice_id).is_empty());
}

/// A failed open gives up the whole queue, and names every message in it: what the platform is not
/// told of, it keeps waiting for. One message for each way a handshake can fail.
///
/// Mutations: drop the `tried.push` of any one way — this reddens.
#[test]
fn a_failed_open_names_every_message_it_gives_up() {
    let (mut alice, alice_id) = named_device();
    let (carol, _) = named_device();
    let (mut bob, bob_id) = named_device();
    let server = trusting_server(&mut bob);
    let (x3dh, kyber) = bundle_of(&mut bob, false);
    alice
        .init_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    let mut flight = || alice.encrypt_text_for(&bob_id, b"hi").unwrap();
    let (no_certificate, forged, misfiled, mut damaged) = (flight(), flight(), flight(), flight());
    *damaged.last_mut().unwrap() ^= 1;

    deliver(&mut bob, &alice_id, "no-certificate", no_certificate);
    for (id, cert, wire) in [
        ("forged", certificate(&TestServer::new(), &alice), forged),
        ("misfiled", certificate(&server, &carol), misfiled),
        ("damaged", certificate(&server, &alice), damaged),
    ] {
        deliver_sealed(&mut bob, &alice_id, cert, id, wire);
    }
    let ids = ["no-certificate", "forged", "misfiled", "damaged"];
    assert_eq!(bob.router.pending_messages(&alice_id).len(), ids.len());

    let opened = bob.open_receiving(&alice_id);

    assert!(opened.opened_device.is_none());
    assert_eq!(opened.tried_message_ids, ids);
    assert!(bob.router.pending_messages(&alice_id).is_empty());
    for id in ids {
        assert!(
            opened
                .actions
                .iter()
                .any(|a| matches!(a, Action::MarkProcessed { message_id } if message_id == id)),
            "{id} is not recorded as processed: {:?}",
            opened.actions
        );
    }
}

/// Anyone who knows Bob's public identity key can seal an envelope to him. A certificate the
/// server did not sign would let them open a session as any account; it opens nothing.
///
/// Mutation: open from `sender_certificate.identity_key` without `identity_for_opening` —
/// this reddens.
#[test]
fn a_certificate_the_server_did_not_sign_does_not_open() {
    let (mut alice, alice_id) = named_device();
    let (mut bob, bob_id) = named_device();
    trusting_server(&mut bob);
    let forger = TestServer::new();
    let (x3dh, kyber) = bundle_of(&mut bob, false);
    alice
        .init_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    let forged = certificate(&forger, &alice);
    deliver_sealed(
        &mut bob,
        &alice_id,
        forged,
        "m0",
        alice.encrypt_text_for(&bob_id, b"hi").unwrap(),
    );

    let opened = bob.open_receiving(&alice_id);
    assert!(opened.opened_device.is_none());
    assert_eq!(
        opened.last_error.as_deref(),
        Some("SENDER_CERTIFICATE_REFUSED: BadSignature")
    );
    assert!(!bob.lifecycle.client.has_session(&alice_id));
}

/// The certificate is sound, but the platform filed the message under another device. The
/// session would be filed under a device the key does not name; nothing opens.
#[test]
fn a_message_filed_under_another_device_does_not_open() {
    let (mut alice, _) = named_device();
    let (_, sibling_id) = named_device();
    let (mut bob, bob_id) = named_device();
    let server = trusting_server(&mut bob);
    let (x3dh, kyber) = bundle_of(&mut bob, false);
    alice
        .init_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    let cert = certificate(&server, &alice);
    deliver_sealed(
        &mut bob,
        &sibling_id,
        cert,
        "m0",
        alice.encrypt_text_for(&bob_id, b"hi").unwrap(),
    );

    let opened = bob.open_receiving(&sibling_id);
    assert!(opened.opened_device.is_none());
    assert!(
        opened
            .last_error
            .as_deref()
            .is_some_and(|e| e.starts_with("SENDER_DEVICE_MISMATCH")),
        "{:?}",
        opened.last_error
    );
    assert!(!bob.lifecycle.client.has_session(&sibling_id));
}

/// Before the platform has handed over a server key nothing can be checked, and that is not a
/// failure: the queue stays, and the same open succeeds once the key is there.
///
/// Mutation: fall through to the drop when `awaiting_server_key` — this reddens.
#[test]
fn a_certificate_waits_for_the_server_key() {
    let (mut alice, alice_id) = named_device();
    let (mut bob, bob_id) = named_device();
    let server = TestServer::new();
    let (x3dh, kyber) = bundle_of(&mut bob, false);
    alice
        .init_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    let cert = certificate(&server, &alice);
    deliver_sealed(
        &mut bob,
        &alice_id,
        cert,
        "m0",
        alice.encrypt_text_for(&bob_id, b"hi").unwrap(),
    );

    let early = bob.open_receiving(&alice_id);
    assert!(early.awaiting_server_key);
    assert!(early.tried_message_ids.is_empty());
    assert_eq!(bob.router.pending_messages(&alice_id).len(), 1);

    bob.set_trusted_server_keys(vec![server.verifying_key()]);
    let opened = bob.open_receiving(&alice_id);
    assert_eq!(opened.opened_device.as_deref(), Some(alice_id.as_str()));
    assert_eq!(
        decrypted(&opened.actions),
        vec![("m0".to_string(), b"hi".to_vec())]
    );
}

/// The heal: the session held is replaced by the one the carrier opens, and the old one is
/// archived rather than lost.
#[test]
fn a_new_handshake_over_a_held_session_opens_beside_it() {
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    let (x3dh, kyber) = bundle_of(&mut bob, false);
    alice
        .init_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    let msg0 = alice.encrypt_text_for(&bob_id, b"first").unwrap();
    respond(&mut bob, &alice, &alice_id, &msg0).unwrap();
    let before = bob.get_session_health(&alice_id).unwrap().session_id;

    // Alice lost her session and re-initialises with the same identity.
    alice.remove_session_by_contact(&bob_id);
    let (x3dh, kyber) = bundle_of(&mut bob, false);
    alice
        .init_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    let reinit = alice.encrypt_text_for(&bob_id, b"again").unwrap();
    let routed = deliver_sealed(
        &mut bob,
        &alice_id,
        certificate(&server, &alice),
        "m-reinit",
        reinit,
    );
    assert!(
        routed
            .iter()
            .any(|a| matches!(a, Action::OpenReceiving { contact_id } if *contact_id == alice_id)),
        "no state decrypts it and it carries the header: it opens, it does not tear down"
    );

    let opened = bob.open_receiving(&alice_id);
    assert_eq!(opened.opened_device.as_deref(), Some(alice_id.as_str()));
    assert_eq!(
        decrypted(&opened.actions),
        vec![("m-reinit".to_string(), b"again".to_vec())]
    );
    assert_ne!(
        bob.get_session_health(&alice_id).unwrap().session_id,
        before
    );
    assert_eq!(bob.lifecycle.previous_state_count(&alice_id), 1);
}

// ── Sessions renew by sending (decisions/sessions-renew-by-sending.md) ────

/// Both sides open at once, each by sending — the crossing the tie-break and the SRI confirm
/// window existed for. Each opens the other's state beside its own, and the first message
/// either side reads on the other's settles both records on one state. No teardown, no
/// message lost.
///
/// Mutation: drop the previous-state loop from `decrypt_ratchet_message` — Bob cannot read
/// Alice's answer on his own state, and this reddens.
#[test]
fn two_sides_opening_at_once_converge_on_one_state() {
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = TestServer::new();
    alice.set_trusted_server_keys(vec![server.verifying_key()]);
    bob.set_trusted_server_keys(vec![server.verifying_key()]);

    let (x3dh, kyber) = bundle_of(&mut bob, true);
    alice
        .init_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    let (x3dh, kyber) = bundle_of(&mut alice, true);
    bob.init_session_with_bundle(&alice_id, x3dh, kyber, false)
        .unwrap();
    let a0 = alice.encrypt_text_for(&bob_id, b"a0").unwrap();
    let b0 = bob.encrypt_text_for(&alice_id, b"b0").unwrap();

    let at_bob = receive(&mut bob, &alice, &alice_id, &server, "a0", a0);
    let at_alice = receive(&mut alice, &bob, &bob_id, &server, "b0", b0);
    assert_eq!(decrypted(&at_bob), vec![("a0".to_string(), b"a0".to_vec())]);
    assert_eq!(
        decrypted(&at_alice),
        vec![("b0".to_string(), b"b0".to_vec())]
    );
    assert_eq!(bob.lifecycle.previous_state_count(&alice_id), 1);
    assert_eq!(alice.lifecycle.previous_state_count(&bob_id), 1);

    // Alice answers on the state Bob opened; Bob holds it as a previous one.
    let a1 = alice.encrypt_text_for(&bob_id, b"a1").unwrap();
    let at_bob = receive(&mut bob, &alice, &alice_id, &server, "a1", a1);
    assert_eq!(decrypted(&at_bob), vec![("a1".to_string(), b"a1".to_vec())]);
    let b1 = bob.encrypt_text_for(&alice_id, b"b1").unwrap();
    let at_alice = receive(&mut alice, &bob, &bob_id, &server, "b1", b1);
    assert_eq!(
        decrypted(&at_alice),
        vec![("b1".to_string(), b"b1".to_vec())]
    );

    assert_eq!(
        alice.get_session_health(&bob_id).unwrap().session_id,
        bob.get_session_health(&alice_id).unwrap().session_id,
        "both records settled on one state"
    );
    for actions in [&at_bob, &at_alice] {
        assert!(!reports_unreadable(actions), "{actions:?}");
    }
}

/// The first message is lost; the second carries the same header and opens the session.
/// Until 2026-09-27 only message 0 could open, and a lost one cost the pair a reset.
///
/// Mutation: skip a carrier whose `message_number` is not 0 in `open_receiving` — this reddens.
#[test]
fn a_lost_first_message_costs_nothing() {
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    let (x3dh, kyber) = bundle_of(&mut bob, true);
    alice
        .init_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    let _lost = alice.encrypt_text_for(&bob_id, b"m0").unwrap();
    let m1 = alice.encrypt_text_for(&bob_id, b"m1").unwrap();
    let m2 = alice.encrypt_text_for(&bob_id, b"m2").unwrap();

    let first = receive(&mut bob, &alice, &alice_id, &server, "m1", m1);
    assert_eq!(decrypted(&first), vec![("m1".to_string(), b"m1".to_vec())]);
    let next = receive(&mut bob, &alice, &alice_id, &server, "m2", m2);
    assert_eq!(decrypted(&next), vec![("m2".to_string(), b"m2".to_vec())]);
    assert!(!reports_unreadable(&first) && !reports_unreadable(&next));
}

// ── First flight sealed whole (decisions/first-flight-sealed-whole.md) ───────────────

/// FF-1: until the peer answers, the initiator's messages are sealed whole under the
/// handshake's hybrid key — its KEM identity key is not readable outside. The second one opens
/// after the first has burned the one-time Kyber prekey it names, and the key is dropped on
/// both sides once the first flights are over.
///
/// Mutation: skip filing the key in `finish_responder_open` — this reddens.
#[test]
fn first_flights_are_sealed_whole_and_the_later_ones_open_after_the_prekey_burns() {
    use crate::crypto::sealed_sender::first_flight::{ciphertext_hash, handshake_of_wire};
    use crate::orchestration::clock::MockClock;

    let (mut alice, alice_id) = named_device();
    let bob_clock = Arc::new(MockClock::new(u64::try_from(now_secs()).unwrap() * 1_000));
    let (mut bob, bob_id) = clocked_device(bob_clock.clone());
    let server = trusting_server(&mut bob);
    let (x3dh, kyber) = bundle_of(&mut bob, true);
    let bob_identity = x3dh.identity_public.clone();
    alice
        .init_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    let m0 = alice.encrypt_text_for(&bob_id, b"hello").unwrap();
    let m1 = alice.encrypt_text_for(&bob_id, b"again").unwrap();
    let s0 = alice
        .seal_first_flight(&bob_id, &bob_identity, &m0, b"certificate")
        .unwrap()
        .unwrap();
    let s1 = alice
        .seal_first_flight(&bob_id, &bob_identity, &m1, b"certificate")
        .unwrap()
        .unwrap();
    let kem_identity = alice
        .lifecycle
        .client
        .key_manager()
        .kem_identity_public()
        .unwrap();
    assert!(
        !s0.windows(32).any(|w| w == &kem_identity[..32]),
        "the initiator's KEM identity key is readable outside the box"
    );
    assert!(
        alice
            .seal_first_flight(&alice_id, &bob_identity, &m0, b"c")
            .is_err(),
        "a key that does not derive to the device is refused"
    );

    let held_otpks = bob.kyber_one_time_prekey_count();
    let o0 = bob.open_first_flight(&s0).unwrap();
    assert_eq!(o0.certificate, b"certificate");
    assert_eq!(o0.wire_payload, m0);
    assert_eq!(
        bob.kyber_one_time_prekey_count(),
        held_otpks,
        "opening the box does not burn the prekey"
    );
    bob_clock.advance_ms(2_000);
    let actions = receive(&mut bob, &alice, &alice_id, &server, "m0", o0.wire_payload);
    assert!(!reports_unreadable(&actions), "{actions:?}");
    let responder_session = bob.lifecycle.active_session_id(&alice_id).unwrap();
    let filed = bob
        .lifecycle
        .client
        .envelopes()
        .first_flight_of_session(&responder_session)
        .unwrap();
    assert_eq!(
        filed.handshake_at,
        bob_clock.now_secs(),
        "the responder files the key at session acceptance, not at box open"
    );
    assert_eq!(
        filed.ciphertext_hash,
        handshake_of_wire(&m0).unwrap().ciphertext_hash()
    );
    assert_eq!(
        bob.kyber_one_time_prekey_count() + 1,
        held_otpks,
        "accepting the first message burns the named prekey"
    );

    let o1 = bob
        .open_first_flight(&s1)
        .expect("a later first flight opens after its one-time prekey was burned");
    assert_eq!(o1.wire_payload, m1);
    let actions = receive(&mut bob, &alice, &alice_id, &server, "m1", o1.wire_payload);
    assert!(!reports_unreadable(&actions), "{actions:?}");

    // Bob still needs the first-flight key to receive, but his answer is a ratchet envelope.
    let reply = bob.encrypt_text_for(&alice_id, b"hi").unwrap();
    let envelope = bob
        .seal_envelope(&alice_id, &reply)
        .expect("retaining the receive key must not block the responder's envelope");
    let opened = alice.open_envelope(&envelope).unwrap();
    assert_eq!(opened.body, reply);
    assert_eq!(
        alice.decrypt_text_for(&bob_id, &opened.body).unwrap(),
        b"hi"
    );
    let m2 = alice.encrypt_text_for(&bob_id, b"proved").unwrap();
    assert!(handshake_of_wire(&m2).is_none());
    assert_eq!(
        alice.seal_first_flight(&bob_id, &bob_identity, &m2, b"c"),
        Ok(None),
        "a message that is not a first flight goes another way"
    );
    assert!(alice.seal_envelope(&bob_id, &m2).is_some());
    let hash = ciphertext_hash(handshake_of_wire(&m0).unwrap().kem_ciphertext);
    assert!(
        alice
            .lifecycle
            .client
            .envelopes()
            .first_flight_by_handshake(&hash)
            .is_none()
    );
    assert!(
        bob.lifecycle
            .client
            .envelopes()
            .first_flight_by_handshake(&hash)
            .is_some()
    );

    // Alice's message on the answered chain proves her: Bob's are over too.
    bob.decrypt_text_for(&alice_id, &m2).unwrap();
    assert!(
        bob.lifecycle
            .client
            .envelopes()
            .first_flight_by_handshake(&hash)
            .is_none()
    );
}

#[test]
fn sealing_a_first_flight_requires_the_current_handshake() {
    let ((mut alice, _), (mut bob, bob_id)) = named_pair();
    let (x3dh, kyber) = bundle_of(&mut bob, false);
    let identity = x3dh.identity_public.clone();
    alice
        .init_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    let old = alice.encrypt_text_for(&bob_id, b"old state").unwrap();
    assert!(
        alice
            .seal_first_flight(&bob_id, &identity, &old, b"certificate")
            .unwrap()
            .is_some()
    );

    let (x3dh, kyber) = bundle_of(&mut bob, false);
    alice
        .reopen_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    let current = alice.encrypt_text_for(&bob_id, b"current state").unwrap();
    let result = alice.seal_first_flight(&bob_id, &identity, &old, b"certificate");
    assert_eq!(
        result.err().as_deref(),
        Some("FIRST_FLIGHT_OTHER_HANDSHAKE: the payload was written on another state")
    );
    let sealed = alice
        .seal_first_flight(&bob_id, &identity, &current, b"certificate")
        .unwrap()
        .unwrap();
    assert_eq!(
        bob.open_first_flight(&sealed).unwrap().wire_payload,
        current
    );
}

/// A device on a clock the test moves, named by its key.
fn clocked_device(clock: Arc<crate::orchestration::clock::MockClock>) -> (Orchestrator, String) {
    let mut o =
        Orchestrator::new_with_clock(ClassicClient::new().unwrap(), "pending".to_string(), clock);
    o.lifecycle
        .client
        .key_manager_mut()
        .ensure_hybrid_signature_key()
        .unwrap();
    o.begin_kyber_spk_rotation().unwrap();
    assert!(o.commit_kyber_spk_rotation());
    let id = crate::device_id::derive_device_id(
        &o.get_registration_bundle_fields().unwrap().identity_public,
    );
    o.set_my_user_id(id.clone());
    (o, id)
}

/// An unanswered handshake past `MAX_UNANSWERED_HANDSHAKE_AGE_SECS` is not written on: its
/// first flights could outlive the prekey they are sealed to. The platform's pre-send question
/// retires it, and a new state is opened as for any missing session.
///
/// Mutation: drop the `retire_stale_handshake` call in `has_session_for_sending` — this
/// reddens.
#[test]
fn an_unanswered_handshake_past_its_age_is_not_written_on() {
    use crate::crypto::keys::MAX_UNANSWERED_HANDSHAKE_AGE_SECS;
    let clock = Arc::new(crate::orchestration::clock::MockClock::new(1_000_000));
    let (mut alice, _) = clocked_device(clock.clone());
    let (mut bob, bob_id) = named_device();
    let (x3dh, kyber) = bundle_of(&mut bob, true);
    alice
        .init_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();

    clock.advance_ms((MAX_UNANSWERED_HANDSHAKE_AGE_SECS - 1) * 1000);
    assert!(
        alice.has_session_for_sending(&bob_id),
        "one second short of the limit"
    );

    clock.advance_ms(1000);
    assert!(
        !alice.has_session_for_sending(&bob_id),
        "written on past its age"
    );
    assert!(
        alice.lifecycle.previous_state_count(&bob_id) >= 1,
        "kept to read a late answer"
    );

    // The sweep does the same without being asked.
    let (x3dh, kyber) = bundle_of(&mut bob, true);
    alice
        .init_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    clock.advance_ms(MAX_UNANSWERED_HANDSHAKE_AGE_SECS * 1000);
    let actions = alice.handle_event(IncomingEvent::TimerFired {
        timer_id: "gc_sweep".to_string(),
    });
    assert!(!alice.has_active_session(&bob_id));
    let retired = alice.lifecycle.export_session_bytes_for(&bob_id).unwrap();
    assert!(
        actions.iter().any(|a| matches!(
            a,
            Action::SaveToSecureStore { slot: SecureStoreSlot::Session { contact_id }, data }
                if contact_id == &bob_id && data.as_ref() == retired.as_slice()
        )),
        "the sweep must save the record after retirement"
    );
}

/// A receipt goes to every device of the person it answers that can read it now. The stand of
/// 2026-12-17 (todo 422): Android wrote it to one, and the device that had sent the message never
/// learned it arrived.
///
/// Mutations: `.take(1)`; drop the filter; ask `has_active_session`.
#[test]
fn a_receipt_goes_to_every_device_with_a_session() {
    use crate::crypto::keys::MAX_UNANSWERED_HANDSHAKE_AGE_SECS;
    let clock = Arc::new(crate::orchestration::clock::MockClock::new(1_000_000));
    let (mut alice, _) = clocked_device(clock.clone());
    let open = |alice: &mut Orchestrator| {
        let (mut bob, bob_id) = named_device();
        let (x3dh, kyber) = bundle_of(&mut bob, true);
        alice
            .init_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        bob_id
    };
    let stale = open(&mut alice);
    clock.advance_ms(MAX_UNANSWERED_HANDSHAKE_AGE_SECS * 1000);
    let phone = open(&mut alice);
    let desktop = open(&mut alice);
    let (_, new) = named_device();

    let person = [&desktop, &stale, &new, &phone, &desktop, &String::new()].map(String::clone);
    assert_eq!(alice.plan_control(&person), vec![desktop, phone]);
}

/// An answered session has no handshake to age: it is never retired for it.
#[test]
fn an_answered_session_is_never_retired_for_its_age() {
    let clock = Arc::new(crate::orchestration::clock::MockClock::new(1_000_000));
    let (mut alice, alice_id) = clocked_device(clock.clone());
    let (mut bob, bob_id) = named_device();
    let server = trusting_server(&mut bob);
    converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);
    clock.advance_ms(365 * 24 * 3600 * 1000);
    assert!(alice.has_session_for_sending(&bob_id));
}

/// A first flight whose handshake this device cannot reconstruct — a Kyber prekey no longer
/// held, and no earlier first flight filed its key — does not open, and names no one.
#[test]
fn a_first_flight_to_a_prekey_not_held_does_not_open() {
    let ((mut alice, _), (mut bob, bob_id)) = named_pair();
    let (x3dh, kyber) = bundle_of(&mut bob, true);
    let bob_identity = x3dh.identity_public.clone();
    let otpk = kyber.one_time_prekey_id.unwrap();
    alice
        .init_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    let m0 = alice.encrypt_text_for(&bob_id, b"hello").unwrap();
    let s0 = alice
        .seal_first_flight(&bob_id, &bob_identity, &m0, b"c")
        .unwrap()
        .unwrap();
    assert!(bob.lifecycle.consume_kyber_one_time_prekey(otpk));
    let err = bob.open_first_flight(&s0).unwrap_err();
    assert!(err.starts_with("FIRST_FLIGHT_KEY_UNAVAILABLE"), "{err}");
}

/// Once both sides hold the state, a message goes in an envelope with no certificate: the tag
/// names the writer and the body is the wire payload.
#[test]
fn an_established_session_writes_envelopes_the_reader_finds_by_tag() {
    use crate::crypto::sealed_sender::envelope::EnvelopeKind;
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);

    let wire = alice.encrypt_text_for(&bob_id, b"m1").unwrap();
    let envelope = alice
        .seal_envelope(&bob_id, &wire)
        .expect("an established session seals envelopes");
    let (opened, actions) = deliver_envelope(&mut bob, "m1", &envelope);
    assert_eq!(opened.device, alice_id);
    assert_eq!(opened.kind, EnvelopeKind::Ratchet);
    assert!(!opened.retired);
    assert_eq!(
        decrypted(&actions),
        vec![("m1".to_string(), b"m1".to_vec())]
    );
    assert!(
        alice.open_envelope(&envelope).is_none(),
        "not the writer's own to open"
    );
}

// ── The notification extension's peek (decisions/notification-extension-reads-only.md) ──

/// A `SealedInner` carrying `envelope`, as the server returns it.
fn sealed_envelope(envelope: &[u8]) -> Vec<u8> {
    bytes_field(21, envelope)
}

/// The sender certificate's protobuf, as the server would have issued it. The reader is
/// `decode_sender_certificate`; this is the test's writer.
fn encode_cert(cert: &SenderCertificate) -> Vec<u8> {
    let mut w = FieldWriter::default();
    w.bytes(1, cert.user_id.as_bytes());
    w.bytes(2, cert.domain.as_bytes());
    w.bytes(3, &cert.identity_key);
    w.bytes(4, cert.device_id.as_bytes());
    w.int(5, cert.issued_at);
    w.int(6, cert.expires_at);
    w.bytes(7, &cert.signature);
    w.bytes(8, &cert.server_kid);
    w.bytes(9, &cert.server_signature_hybrid);
    w.out
}

/// `open_sealed` returns the route `SealedInner` names and its answer, for every route the
/// platform used to branch on by hand. Garbage names no writer and is refused.
///
/// Mutation: route a first flight to the certificate path — the trust and payload redden.
#[test]
fn open_sealed_names_the_writer_on_every_route() {
    use crate::crypto::sealed_sender::CertificateVerdict;

    // Session envelope: the writer is the device whose pair matched.
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);
    let wire = alice.encrypt_text_for(&bob_id, b"hello").unwrap();
    let envelope = alice.seal_envelope(&bob_id, &wire).unwrap();
    match bob.open_sealed(&sealed_envelope(&envelope)).unwrap() {
        SealedOpen::SessionEnvelope {
            writer_device,
            body,
            kind,
            retired,
            ..
        } => {
            assert_eq!(writer_device, alice_id);
            assert_eq!(body, wire);
            assert_eq!(
                kind,
                crate::crypto::sealed_sender::envelope::EnvelopeKind::Ratchet
            );
            assert!(!retired);
        }
        other => panic!("expected a session envelope, got {other:?}"),
    }

    // First flight: the certificate inside names the writer.
    let ((mut a2, a2_id), (mut b2, b2_id)) = named_pair();
    let server2 = trusting_server(&mut b2);
    let (x3dh, kyber) = bundle_of(&mut b2, true);
    let b2_identity = x3dh.identity_public.clone();
    a2.init_session_with_bundle(&b2_id, x3dh, kyber, false)
        .unwrap();
    let m0 = a2.encrypt_text_for(&b2_id, b"first").unwrap();
    let cert = certificate(&server2, &a2);
    let cert_bytes = encode_cert(&cert);
    let sealed = a2
        .seal_first_flight(&b2_id, &b2_identity, &m0, &cert_bytes)
        .unwrap()
        .unwrap();
    match b2.open_sealed(&bytes_field(22, &sealed)).unwrap() {
        SealedOpen::FirstFlight {
            writer_account,
            writer_device,
            certificate,
            trust,
            first_flight_payload,
            content_type,
        } => {
            assert_eq!(writer_account, "account");
            assert_eq!(writer_device, a2_id);
            assert_eq!(certificate, cert);
            assert_eq!(trust, CertificateVerdict::Vouched);
            assert_eq!(first_flight_payload, m0);
            assert_eq!(content_type, 0);
        }
        other => panic!("expected a first flight, got {other:?}"),
    }

    // Sender certificate sealed to this device: the wire payload travels beside it.
    let ((a3, a3_id), (mut b3, _b3_id)) = named_pair();
    let server3 = trusting_server(&mut b3);
    let b3_identity = b3.get_registration_bundle_fields().unwrap().identity_public;
    let cert = certificate(&server3, &a3);
    let sealed_cert =
        crate::crypto::sealed_sender::seal_to_x25519_public(&encode_cert(&cert), &b3_identity)
            .unwrap();
    let inner = [bytes_field(3, &sealed_cert), bytes_field(4, b"body")].concat();
    match b3.open_sealed(&inner).unwrap() {
        SealedOpen::CertSealed {
            writer_account,
            writer_device,
            certificate,
            trust,
            content_type,
            encrypted_payload,
        } => {
            assert_eq!(writer_account, "account");
            assert_eq!(writer_device, a3_id);
            assert_eq!(certificate, cert);
            assert_eq!(trust, CertificateVerdict::Vouched);
            assert_eq!(content_type, 0);
            assert_eq!(encrypted_payload, b"body");
        }
        other => panic!("expected a sealed certificate, got {other:?}"),
    }

    // Nothing naming a writer is refused, as is garbage.
    assert!(b3.open_sealed(&[]).is_err());
    assert!(b3.open_sealed(&[0xff, 0xff]).is_err());
}

/// What the extension builds from the Keychain: the key record and the orchestrator state.
fn peek_of(reader: &Orchestrator, reader_id: &str) -> Orchestrator {
    Orchestrator::for_peek(
        &reader.export_private_keys_cfe().unwrap(),
        reader_id.to_string(),
        Some(&reader.export_orchestrator_state_cfe().unwrap()),
    )
    .unwrap()
}

/// The stored session states of `reader`, as the Keychain hands them over.
fn stored_sessions(reader: &Orchestrator) -> impl FnMut(&str) -> Option<Vec<u8>> + '_ {
    |device| reader.lifecycle.export_session_bytes_for(device).ok()
}

/// The extension's three answers on an established session: a message the app announces is
/// `Visible`, a receipt is `Control`, and after the peek the app opens both itself, on its own
/// state, as if the peek never happened.
///
/// Mutation: make `peek_envelope` return `Visible` for any decrypt — the receipt reddens.
#[test]
fn a_peek_tells_a_message_from_a_receipt_and_leaves_both_to_the_app() {
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);

    let text = alice.encrypt_text_for(&bob_id, b"hello").unwrap();
    let text = alice.seal_envelope(&bob_id, &text).unwrap();
    let receipt_frame = crate::knst::frame_whole(b"receipt", 14, &[0x5a; 16]).unwrap();
    let receipt = alice.encrypt_bytes_for(&bob_id, &receipt_frame).unwrap();
    let receipt = alice.seal_envelope(&bob_id, &receipt).unwrap();

    let mut peek = peek_of(&bob, &bob_id);
    let mut sessions = stored_sessions(&bob);
    assert_eq!(
        peek.peek_sealed("t", &sealed_envelope(&text), &mut sessions),
        PeekVerdict::Visible
    );
    assert_eq!(
        peek.peek_sealed("r", &sealed_envelope(&receipt), &mut sessions),
        PeekVerdict::Control
    );
    drop(sessions);

    let (_, actions) = deliver_envelope(&mut bob, "t", &text);
    assert_eq!(
        decrypted(&actions),
        vec![("t".to_string(), b"hello".to_vec())]
    );
    let (_, actions) = deliver_envelope(&mut bob, "r", &receipt);
    assert!(
        actions.iter().any(|a| matches!(
            a,
            Action::ControlFrameDecrypted {
                message_id,
                control: crate::knst::ControlType::DeliveryReceipt,
                ..
            } if message_id == "r"
        )),
        "the app still reads the receipt after the peek: {actions:?}"
    );
}

/// What the app already processed is not news: its key is spent in the state the app saved,
/// and the router calls the copy a duplicate.
///
/// Mutation: map `RoutingDecision::Duplicate` to `Unreadable` — this reddens.
#[test]
fn a_peek_ignores_what_the_app_already_read() {
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);

    let wire = alice.encrypt_text_for(&bob_id, b"read").unwrap();
    let envelope = alice.seal_envelope(&bob_id, &wire).unwrap();
    let (_, actions) = deliver_envelope(&mut bob, "read", &envelope);
    assert_eq!(decrypted(&actions).len(), 1);

    let mut peek = peek_of(&bob, &bob_id);
    assert_eq!(
        peek.peek_sealed(
            "read",
            &sealed_envelope(&envelope),
            &mut stored_sessions(&bob)
        ),
        PeekVerdict::AlreadyHandled
    );
}

/// A DECRYPTION_ERROR comes back in an envelope like any message; it is the protocol talking
/// to itself, never something to announce.
#[test]
fn a_decryption_error_is_control() {
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);
    bob.forget_contact_state(&alice_id);

    let lost = alice.encrypt_text_for(&bob_id, b"lost").unwrap();
    let envelope = alice.seal_envelope(&bob_id, &lost).unwrap();
    let (_, actions) = deliver_envelope(&mut bob, "lost", &envelope);
    let reply = actions
        .iter()
        .find_map(|a| match a {
            Action::SendDecryptionError { payload, .. } => Some(payload.clone()),
            _ => None,
        })
        .expect("the reader answers along the pair");

    let mut peek = peek_of(&alice, &alice_id);
    assert_eq!(
        peek.peek_sealed(
            "err",
            &sealed_envelope(&reply),
            &mut stored_sessions(&alice)
        ),
        PeekVerdict::Control
    );
}

/// Every doubt shows the alert: no stored state for the writer, a route a peek does not take,
/// a delivery that is not a `SealedInner` at all, an envelope no pair here matches, an envelope
/// that opens on something that is not a message.
///
/// Mutation: answer `AlreadyHandled` when the opened envelope does not parse — the last reddens.
#[test]
fn whatever_a_peek_cannot_read_is_unreadable() {
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);
    let wire = alice.encrypt_text_for(&bob_id, b"m").unwrap();
    let envelope = alice.seal_envelope(&bob_id, &wire).unwrap();

    let mut peek = peek_of(&bob, &bob_id);
    assert_eq!(
        peek.peek_sealed("m", &sealed_envelope(&envelope), &mut |_| None),
        PeekVerdict::Unreadable,
        "no stored state for the writer"
    );
    let mut peek = peek_of(&bob, &bob_id);
    let mut sessions = stored_sessions(&bob);
    assert_eq!(
        peek.peek_sealed("ff", &bytes_field(22, b"first flight"), &mut sessions),
        PeekVerdict::Unreadable,
        "a first flight is not peeked"
    );
    let cut = alice.seal_envelope(&bob_id, &wire[..20]).unwrap();
    assert_eq!(
        peek.peek_sealed("cut", &sealed_envelope(&cut), &mut sessions),
        PeekVerdict::Unreadable,
        "the envelope opens, its body does not parse"
    );
    assert_eq!(
        peek.peek_sealed("junk", &[0xff, 0xff], &mut sessions),
        PeekVerdict::Unreadable
    );
    let mut stranger = peek_of(&alice, &alice_id);
    assert_eq!(
        stranger.peek_sealed(
            "m",
            &sealed_envelope(&envelope),
            &mut stored_sessions(&alice)
        ),
        PeekVerdict::Unreadable,
        "the writer's own envelope matches no pair on its side"
    );
}

/// The object the extension holds, over the bytes the Keychain holds: the key record, the
/// orchestrator state (the envelope book) and the session states, fetched by device
/// through the callback.
///
/// Mutation: drop `orchestrator_state` in `NotificationPeek::new` — the receipt and the text
/// both read `Unreadable` (no envelope book to find the writer in).
#[cfg(any(feature = "ios", feature = "mac", feature = "android"))]
#[test]
fn the_extension_peeks_through_the_ffi_object() {
    struct Stored(std::collections::HashMap<String, Vec<u8>>);
    impl crate::PeekSessionSource for Stored {
        fn session(&self, device_id: String) -> Option<Vec<u8>> {
            self.0.get(&device_id).cloned()
        }
    }

    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);
    let receipt_frame = crate::knst::frame_whole(b"receipt", 14, &[0x5a; 16]).unwrap();
    let receipt = alice.encrypt_bytes_for(&bob_id, &receipt_frame).unwrap();
    let receipt = alice.seal_envelope(&bob_id, &receipt).unwrap();
    let text = alice.encrypt_text_for(&bob_id, b"hi").unwrap();
    let text = alice.seal_envelope(&bob_id, &text).unwrap();

    let peek = crate::NotificationPeek::new(
        bob.export_private_keys_cfe().unwrap(),
        bob_id.clone(),
        Some(bob.export_orchestrator_state_cfe().unwrap()),
    )
    .unwrap();
    let stored = || {
        Box::new(Stored(
            [(
                alice_id.clone(),
                bob.lifecycle.export_session_bytes_for(&alice_id).unwrap(),
            )]
            .into(),
        ))
    };
    assert_eq!(
        peek.peek("r".into(), sealed_envelope(&receipt), stored()),
        PeekVerdict::Control
    );
    assert_eq!(
        peek.peek("t".into(), sealed_envelope(&text), stored()),
        PeekVerdict::Visible
    );
    assert!(
        crate::NotificationPeek::new(b"not a key record".to_vec(), bob_id, None).is_err(),
        "a key record that does not decode builds nothing"
    );
}

/// Several deliveries from one session are peeked in server order on one instance, whose
/// ratchet advances in memory as the app's will.
#[test]
fn a_peek_reads_a_run_of_messages_in_order() {
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);
    let envelopes: Vec<Vec<u8>> = (0..3)
        .map(|i| {
            let wire = alice
                .encrypt_text_for(&bob_id, format!("m{i}").as_bytes())
                .unwrap();
            alice.seal_envelope(&bob_id, &wire).unwrap()
        })
        .collect();

    let mut peek = peek_of(&bob, &bob_id);
    let mut sessions = stored_sessions(&bob);
    for (i, envelope) in envelopes.iter().enumerate() {
        assert_eq!(
            peek.peek_sealed(&format!("m{i}"), &sealed_envelope(envelope), &mut sessions),
            PeekVerdict::Visible,
            "message {i}"
        );
    }
}

/// Until the peer answers, the handshake header rides on every message and the peer has no
/// session to find a tag in: the first flight goes with a certificate.
///
/// Mutation: drop the first-flight check in `Client::seal_session_envelope` — this reddens.
#[test]
fn the_first_flight_is_not_an_envelope() {
    let ((mut alice, _), (mut bob, bob_id)) = named_pair();
    let (x3dh, kyber) = bundle_of(&mut bob, true);
    alice
        .init_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    let m0 = alice.encrypt_text_for(&bob_id, b"hello").unwrap();
    assert!(alice.seal_envelope(&bob_id, &m0).is_none());
}

#[test]
fn local_removal_drops_the_ratchet_but_retires_its_envelope_pair() {
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    converged(&mut alice, &alice_id, &mut bob, &bob_id, &server);
    let session_id = bob.lifecycle.active_session_id(&alice_id).unwrap();
    let previous_count = bob.lifecycle.previous_state_count(&alice_id);
    let wire = alice.encrypt_text_for(&bob_id, b"late").unwrap();
    let envelope = alice.seal_envelope(&bob_id, &wire).unwrap();
    assert!(!bob.open_envelope(&envelope).unwrap().retired);
    let reply = bob.encrypt_text_for(&alice_id, b"reply").unwrap();
    assert!(bob.seal_envelope(&alice_id, &reply).is_some());

    assert!(bob.remove_session_by_contact(&alice_id));
    assert!(
        bob.seal_envelope(&alice_id, &reply).is_none(),
        "a retained pair cannot seal a ratchet body without its current session"
    );
    assert!(bob.get_session_health(&alice_id).is_none());
    assert_eq!(
        bob.lifecycle.previous_state_count(&alice_id),
        previous_count,
        "local removal does not archive the ratchet"
    );
    assert!(!bob.remove_session_by_contact(&alice_id));

    let opened = bob
        .open_envelope(&envelope)
        .expect("the pair still names its writer");
    assert!(opened.retired, "the pair outlives the ratchet as retired");
    assert_eq!(opened.device, alice_id);
    assert_eq!(opened.session_id, session_id);
    assert_eq!(opened.body, wire);
}
