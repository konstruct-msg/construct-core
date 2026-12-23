//! What gets old: the PQ epoch, a replaced prekey, a skipped key. Every age is counted on the
//! orchestrator's clock, so these tests wait a week by moving it.

use super::*;
use crate::limits::{
    MAX_SKIPPED_MESSAGE_AGE_SECONDS, PQ_RATCHET_MAX_AGE_SECONDS, SPK_RETENTION_AFTER_ROTATION_SECS,
};
use crate::utils::time::NOW;
use crate::wire_payload::ratchet::PqRatchetWireField;

fn clock() -> Arc<MockClock> {
    Arc::new(MockClock::new(NOW * 1_000))
}

/// `alice` opens a session with `bob`, new or in place of the one they have, and he answers.
fn open_and_answer(alice: &mut Orchestrator, alice_id: &str, bob: &mut Orchestrator, bob_id: &str) {
    let (x3dh, kyber) = bundle_of(bob, false);
    alice
        .init_session_with_bundle(bob_id, x3dh, kyber, false)
        .unwrap();
    let first = alice.encrypt_text_for(bob_id, b"hello").unwrap();
    respond(bob, alice, alice_id, &first).unwrap();
    assert_eq!(
        bob.get_session_health(alice_id).unwrap().last_ratchet_at,
        bob.clock.now_secs(),
        "opened at the clock's time"
    );
    let reply = bob.encrypt_text_for(alice_id, b"hi").unwrap();
    alice.decrypt_text_for(bob_id, &reply).unwrap();
}

/// Two devices on one clock with a session answered both ways.
fn talking(clock: &Arc<MockClock>) -> ((Orchestrator, String), (Orchestrator, String)) {
    let (mut alice, alice_id) = clocked_device(clock.clone());
    let (mut bob, bob_id) = clocked_device(clock.clone());
    open_and_answer(&mut alice, &alice_id, &mut bob, &bob_id);
    ((alice, alice_id), (bob, bob_id))
}

/// `device` started again, on `clock`, from the records the app had saved.
fn restarted_on(clock: &Arc<MockClock>, device: &Orchestrator, id: &str) -> Orchestrator {
    let record = crate::cfe::decode_as::<crate::cfe::CfePrivateKeysV1>(
        &device.export_private_keys_cfe().unwrap(),
        crate::cfe::CfeMessageType::PrivateKeys,
    )
    .unwrap();
    let client = ClassicClient::from_private_keys_cfe(record, clock.now_secs()).unwrap();
    let mut o = Orchestrator::new_with_clock(client, id.to_string(), clock.clone());
    o.import_kyber_prekeys_cfe(&device.export_kyber_prekeys_cfe().unwrap())
        .unwrap();
    o.import_orchestrator_state_cfe(&device.export_orchestrator_state_cfe().unwrap())
        .unwrap();
    o
}

/// PQR-1 on the orchestrator's clock: a conversation in one direction gets a new PQ epoch when the
/// old one is a week old, and not a second before.
///
/// Mutation: encrypt or open the session at any other time than the clock's — this reddens.
#[test]
fn a_week_old_pq_epoch_is_renewed_by_the_next_message() {
    let clock = clock();
    let ((mut alice, alice_id), (mut bob, bob_id)) = talking(&clock);
    let proposes = |wire: &[u8]| {
        matches!(
            crate::wire_payload::unpack(wire).unwrap().pq_ratchet_field,
            Some(PqRatchetWireField::PublicKey { .. })
        )
    };

    clock.advance_ms((PQ_RATCHET_MAX_AGE_SECONDS - 1) * 1_000);
    let young = alice.encrypt_text_for(&bob_id, b"young").unwrap();
    assert!(!proposes(&young), "a second short of a week");
    bob.decrypt_text_for(&alice_id, &young).unwrap();

    clock.advance_ms(1_000);
    let old = alice.encrypt_text_for(&bob_id, b"old").unwrap();
    assert!(proposes(&old), "a week old");
    bob.decrypt_text_for(&alice_id, &old).unwrap();

    // The answer completes the exchange, and the new epoch is young again.
    let answer = bob.encrypt_text_for(&alice_id, b"answer").unwrap();
    alice.decrypt_text_for(&bob_id, &answer).unwrap();
    clock.advance_ms((PQ_RATCHET_MAX_AGE_SECONDS - 1) * 1_000);
    let next = alice.encrypt_text_for(&bob_id, b"next").unwrap();
    assert!(!proposes(&next), "the age starts at the exchange");
    let next = crate::wire_payload::unpack(&next).unwrap();
    assert_eq!(next.pq_message_epoch, 1);
}

/// A first message to signed prekeys replaced since then opens for two weeks from their
/// replacement, also after a restart, and not at the two weeks themselves. The Kyber key has the
/// same window when it is replaced alone; the envelope of a first flight opens with it only.
///
/// Mutation: retire a key at any other time than the clock's, or judge a restored one by another.
#[test]
fn a_replaced_prekey_opens_for_exactly_its_window() {
    let window = SPK_RETENTION_AFTER_ROTATION_SECS;
    for (kyber_alone, waited, opens) in [
        (false, window - 1, true),
        (false, window, false),
        (true, window - 1, true),
        (true, window, false),
    ] {
        let case = format!("Kyber alone: {kyber_alone}, after {waited} s");
        let clock = clock();
        let (mut alice, alice_id) = clocked_device(clock.clone());
        let (mut bob, bob_id) = clocked_device(clock.clone());
        let (x3dh, kyber) = bundle_of(&mut bob, false);
        let bob_identity = x3dh.identity_public.clone();
        alice
            .init_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap();
        let first = alice.encrypt_text_for(&bob_id, b"slow").unwrap();
        let sealed = alice
            .seal_first_flight(&bob_id, &bob_identity, &first, b"certificate")
            .unwrap()
            .unwrap();

        // The keys lived a while before they were replaced: the window is not from their birth.
        clock.advance_ms(3 * 24 * 3600 * 1_000);
        if kyber_alone {
            bob.begin_kyber_spk_rotation().unwrap();
            assert!(bob.commit_kyber_spk_rotation());
        } else {
            let rotation = bob.begin_spk_rotation().unwrap();
            assert!(bob.commit_spk_rotation(rotation.classic.key_id, rotation.kyber.key_id));
        }
        clock.advance_ms(waited * 1_000);

        let mut bob = restarted_on(&clock, &bob, &bob_id);
        assert_eq!(
            bob.lifecycle.client.key_manager().old_prekeys_count(),
            usize::from(opens && !kyber_alone),
            "{case}: the classic key"
        );
        assert_eq!(bob.open_first_flight(&sealed).is_ok(), opens, "{case}");
        let opened = respond(&mut bob, &alice, &alice_id, &first);
        assert_eq!(opened.is_ok(), opens, "{case}: {opened:?}");
    }
}

/// A Kyber prekey is signed with the moment it was made, by the clock: a peer refuses one that
/// is too old.
///
/// Mutation: make any of the three at another time — this reddens.
#[test]
fn a_kyber_prekey_is_stamped_by_the_clock() {
    let clock = clock();
    let (mut bob, _) = clocked_device(clock.clone());
    let step = |created_at: u64| {
        assert_eq!(created_at, clock.now_secs());
        clock.advance_ms(3_600 * 1_000);
    };
    step(bob.current_kyber_spk_upload().unwrap().unwrap().created_at);
    step(bob.begin_kyber_spk_rotation().unwrap().created_at);
    assert!(bob.commit_kyber_spk_rotation());
    step(bob.begin_spk_rotation().unwrap().kyber.created_at);
    step(bob.generate_kyber_one_time_prekeys(1).unwrap()[0].created_at);
}

/// The key of a message that was passed over reads it for a week from when it was passed over,
/// also after a restart, and whether its state is the current one, was replaced and made current
/// again by the message that passed over it, or was replaced a day later.
///
/// Mutation: decrypt on either state, or restore either, at any other time than the clock's.
#[test]
fn a_skipped_key_is_kept_for_exactly_its_week() {
    const DAY: u64 = 24 * 3600;
    let week = MAX_SKIPPED_MESSAGE_AGE_SECONDS as u64;
    for state in ["current", "promoted", "previous"] {
        for (waited, reads) in [(week - 1, true), (week, false)] {
            let clock = clock();
            let ((mut alice, alice_id), (mut bob, bob_id)) = talking(&clock);
            let late = alice.encrypt_text_for(&bob_id, b"late").unwrap();
            let ahead = alice.encrypt_text_for(&bob_id, b"ahead").unwrap();
            clock.advance_ms(DAY * 1_000);
            let replace = |alice: &mut Orchestrator, bob: &mut Orchestrator| {
                assert!(alice.lifecycle.retire_current(&bob_id));
                open_and_answer(alice, &alice_id, bob, &bob_id);
                assert_eq!(bob.lifecycle.previous_state_count(&alice_id), 1);
            };
            if state == "promoted" {
                replace(&mut alice, &mut bob);
            }
            bob.decrypt_text_for(&alice_id, &ahead).unwrap();
            clock.advance_ms(DAY * 1_000);
            if state == "previous" {
                replace(&mut alice, &mut bob);
            }
            clock.advance_ms((waited - DAY) * 1_000);

            let mut restarted = restarted_on(&clock, &bob, &bob_id);
            restarted
                .import_session_cfe(&alice_id, &bob.export_session_cfe(&alice_id).unwrap())
                .unwrap();
            let read = restarted.decrypt_text_for(&alice_id, &late);
            assert_eq!(read.is_ok(), reads, "{state}, after {waited} s: {read:?}");
        }
    }
}

/// A session dropped here still names its writer for the week the server may hold what was
/// written on it, counted from the drop.
///
/// Mutation: retire its envelope pair at any other time than the clock's — this reddens.
#[test]
fn a_dropped_session_names_its_writer_for_exactly_the_queue_window() {
    use crate::limits::QUEUE_TTL_SECS;
    let clock = clock();
    let ((mut alice, alice_id), (mut bob, bob_id)) = talking(&clock);
    let wire = alice.encrypt_text_for(&bob_id, b"to nobody").unwrap();
    let envelope = alice
        .lifecycle
        .client
        .seal_session_envelope(&bob_id, &wire)
        .unwrap();
    clock.advance_ms(24 * 3600 * 1_000);
    assert!(bob.remove_session_by_contact(&alice_id));

    clock.advance_ms((QUEUE_TTL_SECS - 1) * 1_000);
    let opened = restarted_on(&clock, &bob, &bob_id).open_envelope(&envelope);
    assert!(opened.expect("a second short of the window").retired);
    clock.advance_ms(1_000);
    let restarted = restarted_on(&clock, &bob, &bob_id);
    assert!(restarted.open_envelope(&envelope).is_none());
}
