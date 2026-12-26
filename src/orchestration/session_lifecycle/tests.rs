use super::*;
use crate::crypto::keys::ClassicKeys;
use crate::utils::time::now;

/// What the platform does before restoring any session: load the orchestrator state, which
/// carries the envelope book. A session restored without it is refused
/// (`SESSION_PREDATES_ENVELOPE`), as one made before the envelope is.
fn carry_orchestrator_state(from: &SessionLifecycleManager, to: &mut SessionLifecycleManager) {
    let blob = from.export_orchestrator_state_cfe().unwrap();
    to.import_orchestrator_state_cfe(&blob).unwrap();
}

/// A message to `peer` on the current state.
fn write(sender: &mut SessionLifecycleManager, peer: &str, text: &[u8]) -> EncryptedRatchetMessage {
    sender.encrypt_with_prekey_header(peer, text).unwrap().0
}

#[test]
fn test_new_manager_has_no_sessions() {
    let keys = ClassicKeys::generate(now()).unwrap();
    let mgr = SessionLifecycleManager::new(keys, "alice".to_string());
    assert!(!mgr.has_active_session("bob"));
    assert_eq!(mgr.my_user_id(), "alice");
}

#[test]
fn forget_contact_state_clears_pq_state() {
    let keys = ClassicKeys::generate(now()).unwrap();
    let mut mgr = SessionLifecycleManager::new(keys, "alice".to_string());
    mgr.pin_hybrid_identity("bob", [7; 32]);

    mgr.forget_contact_state("bob");

    assert!(mgr.pinned_hybrid_identity("bob").is_none());
}

/// Establish a real X3DH session between two lifecycle managers.
/// Returns (alice_mgr, bob_mgr, alice_device_id, bob_device_id).
fn make_session_pair() -> (
    SessionLifecycleManager,
    SessionLifecycleManager,
    String,
    String,
) {
    use crate::device_id::derive_device_id;

    let device = || {
        let keys = ClassicKeys::generate(now()).unwrap();
        let id = derive_device_id(&keys.registration_bundle().identity_public);
        (SessionLifecycleManager::new(keys, id.clone()), id)
    };
    let (mut alice, alice_device_id) = device();
    let (mut bob, bob_device_id) = device();
    reopen(&mut alice, &mut bob, &alice_device_id, &bob_device_id);

    (alice, bob, alice_device_id, bob_device_id)
}

// ── Previous states (decisions/sessions-renew-by-sending.md) ─────────────
//
// A record keeps the states a newer one replaced, and a decrypt tries them all. Each test
// below builds real ratchets: a state that "decrypts" only because nothing checked it is the
// vacuous pass this file has been bitten by before.

/// Alice opens a state, over the one she holds if any, and Bob opens it from her first
/// message, each keeping the replaced state as a previous one. The new state's first message
/// is consumed by Bob's open.
fn reopen(
    alice: &mut SessionLifecycleManager,
    bob: &mut SessionLifecycleManager,
    alice_id: &str,
    bob_id: &str,
) {
    alice.open_classical(bob_id, &bob.keys().registration_bundle());
    let first = write(alice, bob_id, b"new state");
    let alice_identity = alice.keys().registration_bundle().identity_public;
    let read = bob.open_classical_from_first_message(alice_id, &alice_identity, &first);
    assert_eq!(read, b"new state");
}

fn lifecycle_pair_with_clock(
    clock: Arc<crate::orchestration::clock::MockClock>,
) -> (
    SessionLifecycleManager,
    SessionLifecycleManager,
    String,
    String,
) {
    let (alice, bob, alice_id, bob_id) = make_session_pair();
    let mut alice = alice;
    let mut bob = bob;
    alice.clock = clock.clone();
    bob.clock = clock;
    (alice, bob, alice_id, bob_id)
}

/// A message the peer wrote on a state we replaced still decrypts, and the state it decrypted
/// on becomes current: the peer is talking on it, so it is the one to answer on.
///
/// Mutation: return the current state's error without trying the previous ones — this
/// reddens. Mutation: decrypt on a previous state without promoting it — the last assertion
/// reddens.
#[test]
fn a_message_on_a_replaced_state_decrypts_and_promotes_it() {
    let (mut alice, mut bob, alice_id, bob_id) = make_session_pair();
    let on_old = write(&mut alice, &bob_id, b"old");
    let old_state = bob.active_session_id(&alice_id).unwrap();

    reopen(&mut alice, &mut bob, &alice_id, &bob_id);
    assert_ne!(bob.active_session_id(&alice_id).unwrap(), old_state);
    assert_eq!(bob.previous_state_count(&alice_id), 1);

    let plaintext = bob.decrypt_ratchet_message(&alice_id, &on_old).unwrap();
    assert_eq!(plaintext, b"old");
    assert_eq!(bob.active_session_id(&alice_id).unwrap(), old_state);
    assert_eq!(
        bob.previous_state_count(&alice_id),
        1,
        "the state it displaced is kept in turn"
    );
}

/// PQR-4's measurement on real ratchets: Alice writes and Bob answers until Bob has moved
/// two epochs past the one Alice held two messages back on. The one followed by later
/// messages of its epoch left a skipped key and opens late, counted as an older epoch; the
/// last of its epoch left nothing and is counted as lost to eviction.
///
/// Mutation: drop either `record_*` call in `decrypt_ratchet_message` — this reddens.
#[test]
fn reorder_stats_count_late_epochs_and_evictions() {
    let (mut alice, mut bob, alice_id, bob_id) = make_session_pair();
    let epoch_of = |m: &EncryptedRatchetMessage| m.pq_message_epoch;

    let mut mid_epoch = None; // (epoch, message) with later messages of its epoch delivered
    let mut last_of_epoch = None; // the last message Alice sent on its epoch
    let mut pending: Option<EncryptedRatchetMessage> = None;
    for round in 0..400 {
        let next = write(&mut alice, &bob_id, b"a");
        if let Some(held) = pending.take() {
            let target = mid_epoch.as_ref().map(|(e, _)| *e);
            if mid_epoch.is_none() && epoch_of(&held) >= 1 && epoch_of(&next) == epoch_of(&held) {
                mid_epoch = Some((epoch_of(&held), held));
            } else if last_of_epoch.is_none()
                && target.is_some_and(|e| epoch_of(&held) == e)
                && epoch_of(&next) > epoch_of(&held)
            {
                last_of_epoch = Some(held);
            } else {
                bob.decrypt_ratchet_message(&alice_id, &held).unwrap();
            }
        }
        pending = Some(next);

        let oldest = bob
            .active_session_health(&alice_id)
            .and_then(|s| s.pq_oldest_chain_epoch);
        let target = mid_epoch.as_ref().map(|(e, _)| *e);
        if last_of_epoch.is_some() && oldest.zip(target).is_some_and(|(o, e)| o > e) {
            break;
        }
        let reply = write(&mut bob, &alice_id, b"b");
        alice.decrypt_ratchet_message(&bob_id, &reply).unwrap();
        assert!(round < 399, "Bob never moved two epochs past the held ones");
    }

    let before = bob.reorder_stats();
    let (_, late) = mid_epoch.expect("a mid-epoch message was held");
    assert_eq!(bob.decrypt_ratchet_message(&alice_id, &late).unwrap(), b"a");
    let after_late = bob.reorder_stats();
    assert_eq!(after_late.older_epoch, before.older_epoch + 1);
    assert!(after_late.max_epoch_lag >= 2);

    let lost = last_of_epoch.expect("the last message of the epoch was held");
    assert!(bob.decrypt_ratchet_message(&alice_id, &lost).is_err());
    assert_eq!(bob.reorder_stats().evicted_epoch_failures, 1);
}

/// A key already used in a previous state is a duplicate, and a duplicate promotes nothing —
/// a replay must not be able to pull the record back onto an old state.
///
/// Mutation: skip the `MESSAGE_KEY_CONSUMED` arm in the previous-state loop — this reddens.
#[test]
fn a_key_used_in_a_previous_state_is_a_duplicate_and_promotes_nothing() {
    let (mut alice, mut bob, alice_id, bob_id) = make_session_pair();
    let on_old = write(&mut alice, &bob_id, b"old");
    bob.decrypt_ratchet_message(&alice_id, &on_old).unwrap();

    reopen(&mut alice, &mut bob, &alice_id, &bob_id);
    let current = bob.active_session_id(&alice_id).unwrap();

    let err = bob.decrypt_ratchet_message(&alice_id, &on_old).unwrap_err();
    assert!(
        err.starts_with(crate::crypto::messaging::double_ratchet::MESSAGE_KEY_CONSUMED),
        "{err}"
    );
    assert_eq!(bob.active_session_id(&alice_id).unwrap(), current);
}

/// A second copy from a chain the current state has left is a duplicate on the record too,
/// so the router drops it instead of answering it as unreadable — what three messages of an
/// iOS log on 2026-11-21 were answered with (`AEAD decryption failed`).
#[test]
fn a_repeat_from_a_left_chain_is_a_duplicate_on_the_record() {
    let (mut alice, mut bob, alice_id, bob_id) = make_session_pair();
    let first = write(&mut alice, &bob_id, b"first");
    bob.decrypt_ratchet_message(&alice_id, &first).unwrap();
    let answer = write(&mut bob, &alice_id, b"answer");
    alice.decrypt_ratchet_message(&bob_id, &answer).unwrap();
    let next = write(&mut alice, &bob_id, b"next");
    bob.decrypt_ratchet_message(&alice_id, &next).unwrap();

    let err = bob.decrypt_ratchet_message(&alice_id, &first).unwrap_err();
    assert!(
        err.starts_with(crate::crypto::messaging::double_ratchet::MESSAGE_KEY_CONSUMED),
        "{err}"
    );
}

/// Previous states are part of the record: saved with the current one and loaded with it.
///
/// Mutation: drop the `previous` list in `export_session_bytes_for` — this reddens.
#[test]
fn previous_states_survive_a_save_and_load() {
    let (mut alice, mut bob, alice_id, bob_id) = make_session_pair();
    let on_old = write(&mut alice, &bob_id, b"old");
    reopen(&mut alice, &mut bob, &alice_id, &bob_id);

    let saved = bob.export_session_bytes_for(&alice_id).unwrap();
    let keys = ClassicKeys::generate(now()).unwrap();
    let mut restored = SessionLifecycleManager::new(keys, bob_id.clone());
    carry_orchestrator_state(&bob, &mut restored);
    restored.import_session_bytes(&alice_id, &saved).unwrap();

    assert_eq!(restored.previous_state_count(&alice_id), 1);
    assert_eq!(
        restored
            .decrypt_ratchet_message(&alice_id, &on_old)
            .unwrap(),
        b"old"
    );
}

#[test]
fn restore_drops_only_the_previous_state_without_an_envelope_pair() {
    use crate::cfe::{CfeMessageType, encode};
    use zeroize::Zeroizing;

    let (mut alice, mut bob, alice_id, bob_id) = make_session_pair();
    let old_id = bob.active_session_id(&alice_id).unwrap();
    reopen(&mut alice, &mut bob, &alice_id, &bob_id);
    let current_id = bob.active_session_id(&alice_id).unwrap();
    let message = write(&mut alice, &bob_id, b"on the current session");
    let saved = Zeroizing::new(bob.export_session_bytes_for(&alice_id).unwrap());
    let coordination = Zeroizing::new(bob.export_orchestrator_state_cfe().unwrap());
    let mut record = decode_orchestrator_state(&coordination);
    assert_eq!(record.envelope_book.len(), 2);
    record
        .envelope_book
        .retain(|entry| entry.session_id != old_id);
    assert_eq!(record.envelope_book.len(), 1);
    let coordination = Zeroizing::new(encode(CfeMessageType::OrchestratorState, &record).unwrap());

    let keys = ClassicKeys::generate(now()).unwrap();
    let mut restored = SessionLifecycleManager::new(keys, bob_id);
    restored
        .import_orchestrator_state_cfe(&coordination)
        .unwrap();
    restored.import_session_bytes(&alice_id, &saved).unwrap();
    assert_eq!(restored.previous_state_count(&alice_id), 0);
    assert_eq!(restored.active_session_id(&alice_id), Some(current_id));
    assert_eq!(
        restored
            .decrypt_ratchet_message(&alice_id, &message)
            .unwrap(),
        b"on the current session"
    );
}

/// A replaced state is kept for `PREVIOUS_STATE_TTL_SECONDS` and no longer.
///
/// Mutation: skip the age filter in `prune_previous` — this reddens.
#[test]
fn a_replaced_state_is_dropped_after_its_ttl() {
    let clock = Arc::new(crate::orchestration::clock::MockClock::new(1_000_000_000));
    let (mut alice, mut bob, alice_id, bob_id) = lifecycle_pair_with_clock(clock.clone());
    let late = write(&mut alice, &bob_id, b"late");
    reopen(&mut alice, &mut bob, &alice_id, &bob_id);

    clock.advance_ms(PREVIOUS_STATE_TTL_SECONDS * 1000 + 1000);
    assert!(bob.decrypt_ratchet_message(&alice_id, &late).is_err());
    assert_eq!(bob.previous_state_count(&alice_id), 0);
}

/// A replaced state is kept a week from its replacement: through the week's last second, and
/// dropped at the week itself.
///
/// Mutation: change any factor of `PREVIOUS_STATE_TTL_SECONDS`, or `<` → `<=` in
/// `prune_previous` — this reddens.
#[test]
fn a_replaced_state_is_kept_for_exactly_a_week() {
    use crate::crypto::sealed_sender::book::RETIRED_RETENTION_SECS;
    use crate::crypto::sealed_sender::envelope::EnvelopeKind;

    assert_eq!(PREVIOUS_STATE_TTL_SECONDS, 604_800);
    let clock = Arc::new(crate::orchestration::clock::MockClock::new(1_000_000_000));
    let (mut alice, mut bob, alice_id, bob_id) = lifecycle_pair_with_clock(clock.clone());
    let seal = |sender: &SessionLifecycleManager, body: &[u8]| {
        let id = sender.active_session_id(&bob_id).unwrap();
        sender
            .envelopes
            .seal(&id, EnvelopeKind::Ratchet, body)
            .unwrap()
    };
    let late = seal(&alice, b"late");
    reopen(&mut alice, &mut bob, &alice_id, &bob_id);
    let current = seal(&alice, b"current");

    clock.advance_ms((PREVIOUS_STATE_TTL_SECONDS - 1) * 1000);
    bob.prune_previous(&alice_id);
    assert_eq!(bob.previous_state_count(&alice_id), 1);
    assert!(
        !bob.open_envelope(&late).unwrap().retired,
        "a held previous pair is not retired"
    );

    clock.advance_ms(1000);
    bob.prune_previous(&alice_id);
    assert_eq!(bob.previous_state_count(&alice_id), 0);
    let opened = bob
        .open_envelope(&late)
        .expect("the pair outlives the previous ratchet");
    assert!(opened.retired, "pruning the old ratchet retires its pair");
    assert_eq!(opened.body, b"late");
    assert!(
        !bob.open_envelope(&current).unwrap().retired,
        "the current pair stays live"
    );

    clock.advance_ms(RETIRED_RETENTION_SECS * 1000);
    bob.forget_contact_state("another-device");
    assert!(
        bob.open_envelope(&late).is_none(),
        "forgetting a contact still prunes expired pairs"
    );
    assert!(!bob.open_envelope(&current).unwrap().retired);
}

/// A state a late message made current again is written on for as long as it lives, so its
/// envelope pair stays live too: past the retention of a retired pair the session still seals,
/// still names its writer, and still loads after a restart. Until 0.120.2 the promotion retired
/// the pair, and a week later the conversation had no envelope: what the peer wrote was from
/// nobody, and the record was refused as made before the envelope.
///
/// Mutation: retire the replaced state in `install_current` before the new one is current.
#[test]
fn a_state_that_became_current_again_keeps_its_envelope() {
    use crate::crypto::sealed_sender::book::RETIRED_RETENTION_SECS;
    use crate::crypto::sealed_sender::envelope::EnvelopeKind;

    let clock = Arc::new(crate::orchestration::clock::MockClock::new(1_000_000_000));
    let (mut alice, mut bob, alice_id, bob_id) = lifecycle_pair_with_clock(clock.clone());
    let session = alice.active_session_id(&bob_id).unwrap();
    let on_it = |body: &[u8]| {
        alice
            .envelopes
            .seal(&session, EnvelopeKind::Ratchet, body)
            .unwrap()
    };
    let (soon, a_week_later) = (on_it(b"soon"), on_it(b"a week later"));
    let late = write(&mut alice, &bob_id, b"late");
    reopen(&mut alice, &mut bob, &alice_id, &bob_id);
    assert_ne!(bob.active_session_id(&alice_id), Some(session.clone()));

    bob.decrypt_ratchet_message(&alice_id, &late).unwrap();
    assert_eq!(bob.active_session_id(&alice_id), Some(session));
    assert!(!bob.open_envelope(&soon).unwrap().retired);

    clock.advance_ms(RETIRED_RETENTION_SECS * 1000);
    let record = bob.export_session_bytes_for(&alice_id).unwrap();
    let keys = ClassicKeys::generate(clock.now_secs()).unwrap();
    let mut restarted =
        SessionLifecycleManager::new_with_clock(keys, bob_id.clone(), clock.clone());
    carry_orchestrator_state(&bob, &mut restarted);
    restarted.import_session_bytes(&alice_id, &record).unwrap();
    let opened = restarted
        .open_envelope(&a_week_later)
        .expect("the writer is still named");
    assert_eq!(opened.device, alice_id);
    assert!(!opened.retired);
}

/// A record saved by a core before 0.120.2 after such a promotion: the current state's pair is
/// marked retired in it. Loading the session within the retention makes the pair live again.
///
/// Mutation: leave `retired_at` of a held pair in `retire_device_except`.
#[test]
fn a_held_state_whose_pair_was_retired_gets_it_back_on_load() {
    use crate::crypto::sealed_sender::book::RETIRED_RETENTION_SECS;

    let clock = Arc::new(crate::orchestration::clock::MockClock::new(1_000_000_000));
    let (mut alice, mut bob, alice_id, bob_id) = lifecycle_pair_with_clock(clock.clone());
    reopen(&mut alice, &mut bob, &alice_id, &bob_id);
    let session = bob.active_session_id(&alice_id).unwrap();
    bob.envelopes.retire_session(&session, clock.now_secs());

    clock.advance_ms((RETIRED_RETENTION_SECS - 1) * 1000);
    let keys = ClassicKeys::generate(clock.now_secs()).unwrap();
    let mut restarted =
        SessionLifecycleManager::new_with_clock(keys, bob_id.clone(), clock.clone());
    carry_orchestrator_state(&bob, &mut restarted);
    let record = bob.export_session_bytes_for(&alice_id).unwrap();
    restarted.import_session_bytes(&alice_id, &record).unwrap();

    clock.advance_ms(RETIRED_RETENTION_SECS * 1000);
    restarted.forget_contact_state("another-device");
    assert!(restarted.envelopes.has_session(&session));
}

/// A wire payload whose sealed box cannot hold the 12-byte nonce is refused as such, not
/// sliced; one of exactly 12 bytes (an empty ciphertext) goes on to the decrypt.
///
/// Mutation: split at 13 bytes in `EncryptedRatchetMessage::from_wire` — this reddens.
#[test]
fn a_sealed_box_shorter_than_its_nonce_is_refused_and_twelve_bytes_are_read() {
    let wire = |len: usize| WireMessage {
        dh_public_key: [9; 32],
        suite_id: 1,
        sealed_box: vec![0; len],
        ..Default::default()
    };
    let keys = ClassicKeys::generate(now()).unwrap();
    let mut mgr = SessionLifecycleManager::new(keys, "alice".to_string());

    let err = mgr.decrypt_message("bob", &wire(11)).unwrap_err();
    assert!(err.starts_with("sealed_box too short"), "{err}");
    let err = mgr.decrypt_message("bob", &wire(12)).unwrap_err();
    assert!(err.starts_with("No active session"), "{err}");
}

/// A stored SPK epoch of 0 is "a server that has not migrated", which admits anything: it is
/// not loaded as a known epoch.
///
/// Mutation: `>` → `>=` in the `spk_epochs` filter of `import_orchestrator_state_cfe` — this
/// reddens.
#[test]
fn a_stored_spk_epoch_of_zero_is_not_loaded() {
    let keys = ClassicKeys::generate(now()).unwrap();
    let mut mgr = SessionLifecycleManager::new(keys, "alice".to_string());
    mgr.spk_epochs.insert("bob".to_string(), 0);
    mgr.spk_epochs.insert("carol".to_string(), 4);
    let bytes = mgr.export_orchestrator_state_cfe().unwrap();

    let keys = ClassicKeys::generate(now()).unwrap();
    let mut restored = SessionLifecycleManager::new(keys, "alice".to_string());
    restored.import_orchestrator_state_cfe(&bytes).unwrap();
    assert_eq!(restored.known_spk_epoch("bob"), None);
    assert_eq!(restored.known_spk_epoch("carol"), Some(4));
}

/// No more than `MAX_PREVIOUS_STATES` are kept; the oldest go first.
///
/// Mutation: skip the `truncate` in `prune_previous` — this reddens.
#[test]
fn no_more_than_the_cap_of_previous_states_is_kept() {
    let (mut alice, mut bob, alice_id, bob_id) = make_session_pair();
    let on_first = write(&mut alice, &bob_id, b"first");
    for _ in 0..=MAX_PREVIOUS_STATES {
        reopen(&mut alice, &mut bob, &alice_id, &bob_id);
    }
    assert_eq!(bob.previous_state_count(&alice_id), MAX_PREVIOUS_STATES);
    assert!(
        bob.decrypt_ratchet_message(&alice_id, &on_first).is_err(),
        "the oldest state went first"
    );
}

// ── Retiring on the peer's decryption error (variant B) ──────────────────

fn sending_key(mgr: &SessionLifecycleManager, peer: &str) -> Vec<u8> {
    mgr.current[peer].sending_ratchet_key().to_vec()
}

/// A decryption error is acted on only when its key is the current state's. Mutation: answer
/// `Current` for a previous state's key — this reddens.
#[test]
fn a_ratchet_key_names_the_state_that_sends_with_it() {
    let (mut alice, _bob, _alice_id, bob_id) = make_session_pair();
    let key = sending_key(&alice, &bob_id);
    assert_eq!(
        alice.ratchet_key_owner(&bob_id, &key),
        RatchetKeyOwner::Current
    );
    assert_eq!(
        alice.ratchet_key_owner(&bob_id, &[1; 32]),
        RatchetKeyOwner::Unknown
    );

    assert!(alice.retire_current(&bob_id));
    assert_eq!(
        alice.ratchet_key_owner(&bob_id, &key),
        RatchetKeyOwner::Previous
    );
    assert!(
        !alice.retire_current(&bob_id),
        "nothing current is left to retire"
    );
}

/// The peer said it cannot read the retired state; a late message on it still reads, and the
/// state stays retired, so the next send opens a new one. Mutation: drop the `held_back`
/// check in `decrypt_ratchet_message` — this reddens.
#[test]
fn a_retired_state_reads_but_is_not_made_current_again() {
    let (mut alice, mut bob, alice_id, bob_id) = make_session_pair();
    let late = write(&mut bob, &alice_id, b"late");
    alice.retire_current(&bob_id);

    assert_eq!(
        alice.decrypt_ratchet_message(&bob_id, &late).unwrap(),
        b"late"
    );
    assert!(!alice.has_active_session(&bob_id));
    assert!(alice.previous_state_count(&bob_id) > 0);
}

/// Until the next send opens a state, the record is only previous states, and it must survive
/// a restart that way. Mutation: export the retired state as current — this reddens.
#[test]
fn a_record_with_no_current_state_survives_save_and_load() {
    let (mut alice, mut bob, alice_id, bob_id) = make_session_pair();
    let late = write(&mut bob, &alice_id, b"late");
    alice.retire_current(&bob_id);

    let saved = alice.export_session_bytes_for(&bob_id).unwrap();
    alice.previous.remove(&bob_id);
    alice.import_session_bytes(&bob_id, &saved).unwrap();

    assert!(!alice.has_active_session(&bob_id));
    assert_eq!(alice.previous_state_count(&bob_id), 1);
    assert_eq!(
        alice.decrypt_ratchet_message(&bob_id, &late).unwrap(),
        b"late"
    );
    assert!(
        !alice.has_active_session(&bob_id),
        "still held back after the reload"
    );
}

#[test]
fn test_export_session_bytes_for_produces_valid_cfe() {
    let (alice, _bob, _alice_id, bob_device_id) = make_session_pair();
    let bytes = alice.export_session_bytes_for(&bob_device_id).unwrap();
    // Must start with CFE magic.
    assert_eq!(&bytes[..2], b"CF");
    // Must be decodable back to CfeSessionStateV1.
    let state = crate::cfe::decode_as::<crate::cfe::CfeSessionStateV1>(
        &bytes,
        crate::cfe::CfeMessageType::SessionState,
    )
    .unwrap();
    assert_eq!(state.ver, 1);
    assert!(!state.contact_id.is_empty());
}

#[test]
fn test_export_bytes_import_bytes_round_trip() {
    // The restoring manager must be the same identity that exported. Until 2026-08-26 this
    // test restored into a manager whose local id was the literal `"alice"` rather than
    // Alice's device id, and passed: it asserted the session was *present*, and presence is
    // not usability — the restored session would have built its AD with the wrong name and
    // failed every decrypt. `verify_record_identity` is what turns that into a visible failure.
    let (alice, _bob, alice_id, bob_device_id) = make_session_pair();
    let bytes = alice.export_session_bytes_for(&bob_device_id).unwrap();

    let keys = ClassicKeys::generate(now()).unwrap();
    let mut restored = SessionLifecycleManager::new(keys, alice_id);
    carry_orchestrator_state(&alice, &mut restored);
    restored
        .import_session_bytes(&bob_device_id, &bytes)
        .unwrap();
    assert!(restored.has_active_session(&bob_device_id));
}

/// A session whose envelope keys are not in the book — made by a core older than the
/// envelope, or restored without the orchestrator state — is refused: nothing can be sealed
/// on it, and the platform treats it as absent so the next send opens one.
///
/// Mutation: skip the pair check in `import_session_bytes`.
#[test]
fn a_session_with_no_envelope_keys_is_refused() {
    let (alice, _bob, alice_id, bob_device_id) = make_session_pair();
    let bytes = alice.export_session_bytes_for(&bob_device_id).unwrap();
    let keys = ClassicKeys::generate(now()).unwrap();
    let mut restored = SessionLifecycleManager::new(keys, alice_id);
    let err = restored
        .import_session_bytes(&bob_device_id, &bytes)
        .unwrap_err();
    assert!(err.starts_with(SESSION_PREDATES_ENVELOPE), "{err}");
    assert!(!restored.has_active_session(&bob_device_id));
}

// ── Import verifies the record's own identity ────────────────────────────
//
// A session record carries `contact_id` and `local_uid` inside it, and every import path
// also takes a `contact_id` argument. Until 2026-08-26 the argument simply won: a blob
// loaded under the wrong name was imported without complaint and failed later, as a
// permanent AEAD error on a session that looked healthy. Each test below names the
// mutation of `verify_record_identity` that must redden it.

/// Mutation: drop the `contact_id` comparison — this reddens.
#[test]
fn test_import_rejects_a_record_saved_for_another_contact() {
    let (alice, _bob, alice_id, bob_device_id) = make_session_pair();
    let bytes = alice.export_session_bytes_for(&bob_device_id).unwrap();

    let keys = ClassicKeys::generate(now()).unwrap();
    let mut restored = SessionLifecycleManager::new(keys, alice_id);
    let stranger = "0".repeat(32);

    let err = restored
        .import_session_bytes(&stranger, &bytes)
        .expect_err("a record for Bob must not import as a session with someone else");
    assert!(err.contains("identity mismatch"), "unexpected error: {err}");
    assert!(
        !restored.has_active_session(&stranger),
        "a rejected import must leave no session behind"
    );
}

/// Mutation: drop the `local_user_id` comparison — this reddens.
///
/// This is the half that catches the addressing drift: the record was written while we were
/// one identity and is being loaded while we are another, so the AD it will build no longer
/// mirrors what the peer builds.
#[test]
fn test_import_rejects_a_record_made_by_another_local_identity() {
    let (alice, _bob, _alice_id, bob_device_id) = make_session_pair();
    let bytes = alice.export_session_bytes_for(&bob_device_id).unwrap();

    let keys = ClassicKeys::generate(now()).unwrap();
    let mut restored = SessionLifecycleManager::new(keys, "1".repeat(32));

    let err = restored
        .import_session_bytes(&bob_device_id, &bytes)
        .expect_err("a record made by another identity must not import");
    assert!(err.contains("identity mismatch"), "unexpected error: {err}");
    assert!(!restored.has_active_session(&bob_device_id));
}

#[test]
fn test_import_rejects_a_previous_state_made_by_another_local_identity() {
    use crate::cfe::{CfeMessageType, CfeSessionStateV1, decode_as, encode};
    use zeroize::Zeroizing;

    let (mut alice, mut bob, alice_id, bob_id) = make_session_pair();
    let late = write(&mut alice, &bob_id, b"late on the old state");
    reopen(&mut alice, &mut bob, &alice_id, &bob_id);
    let saved = Zeroizing::new(bob.export_session_bytes_for(&alice_id).unwrap());
    let mut record = decode_as::<CfeSessionStateV1>(&saved, CfeMessageType::SessionState).unwrap();
    assert_eq!(record.previous.len(), 1);
    record.previous[0].state.local_uid = "another-local-identity".to_owned();
    let bad = Zeroizing::new(encode(CfeMessageType::SessionState, &record).unwrap());

    let err = bob.import_session_bytes(&alice_id, &bad).unwrap_err();
    assert!(
        err.starts_with("session identity mismatch: record was made by"),
        "{err}"
    );
    let after = Zeroizing::new(bob.export_session_bytes_for(&alice_id).unwrap());
    assert!(
        saved.as_slice() == after.as_slice(),
        "neither the current nor previous state changes"
    );
    assert_eq!(
        bob.decrypt_ratchet_message(&alice_id, &late).unwrap(),
        b"late on the old state"
    );
}

/// Diagnostics name the mismatch without writing either identifier out in full — the
/// mismatch is exactly the case where both would otherwise reach a log.
///
/// Mutation: format the whole id instead of `id_prefix` — this reddens.
#[test]
fn test_the_mismatch_error_does_not_carry_a_whole_identifier() {
    let (alice, _bob, alice_id, bob_device_id) = make_session_pair();
    let bytes = alice.export_session_bytes_for(&bob_device_id).unwrap();

    let keys = ClassicKeys::generate(now()).unwrap();
    let mut restored = SessionLifecycleManager::new(keys, alice_id.clone());
    let err = restored
        .import_session_bytes(&"0".repeat(32), &bytes)
        .unwrap_err();

    assert!(
        !err.contains(&bob_device_id),
        "leaked the record's contact id: {err}"
    );
    assert!(
        err.contains(&bob_device_id[..8]),
        "should still say which contact: {err}"
    );
}

/// Mutation: reject instead of skipping when a side is empty — this reddens.
///
/// The core's own id is empty until `set_my_user_id` runs, and startup imports sessions.
/// Refusing them would discard live ratchet state to enforce a comparison that cannot
/// conclude anything.
#[test]
fn test_import_skips_the_local_id_check_before_the_identity_is_set() {
    let (alice, _bob, _alice_id, bob_device_id) = make_session_pair();
    let bytes = alice.export_session_bytes_for(&bob_device_id).unwrap();

    let keys = ClassicKeys::generate(now()).unwrap();
    let mut restored = SessionLifecycleManager::new(keys, String::new());
    carry_orchestrator_state(&alice, &mut restored);

    restored
        .import_session_bytes(&bob_device_id, &bytes)
        .expect("an unset local identity cannot disprove the record");
    assert!(restored.has_active_session(&bob_device_id));
}

/// A session made before `set_my_user_id` ran has no local id in its record. Empty means
/// "not known then", not "this belongs to someone else".
///
/// Mutation: reject a record with an empty `local_uid` — this reddens.
#[test]
fn test_import_accepts_a_record_with_no_local_user_id() {
    use crate::cfe::{CfeMessageType, CfeSessionStateV1, decode_as, encode};
    let (alice, _bob, alice_id, bob_device_id) = make_session_pair();
    let bytes = alice.export_session_bytes_for(&bob_device_id).unwrap();
    let mut record: CfeSessionStateV1 = decode_as(&bytes, CfeMessageType::SessionState).unwrap();
    record.local_uid.clear();
    let bytes = encode(CfeMessageType::SessionState, &record).unwrap();

    let keys = ClassicKeys::generate(now()).unwrap();
    let mut restored = SessionLifecycleManager::new(keys, alice_id);
    carry_orchestrator_state(&alice, &mut restored);
    restored
        .import_session_bytes(&bob_device_id, &bytes)
        .expect("a record with no local id must still load");
    assert!(restored.has_active_session(&bob_device_id));
}

fn decode_orchestrator_state(bytes: &[u8]) -> crate::cfe::CfeOrchestratorStateV1 {
    crate::cfe::decode_as::<crate::cfe::CfeOrchestratorStateV1>(
        bytes,
        crate::cfe::CfeMessageType::OrchestratorState,
    )
    .expect("orchestrator state decodes")
}

#[test]
fn restoring_the_envelope_book_replaces_it_and_drops_expired_pairs() {
    use crate::crypto::sealed_sender::book::{EnvelopeBook, RETIRED_RETENTION_SECS};
    use crate::crypto::sealed_sender::envelope::{EnvelopeKind, EnvelopePair};
    use crate::orchestration::clock::MockClock;
    use zeroize::Zeroizing;

    let now = RETIRED_RETENTION_SECS + 10;
    let clock = Arc::new(MockClock::new(now * 1_000));
    let fresh = || {
        SessionLifecycleManager::new_with_clock(
            ClassicKeys::generate(now).unwrap(),
            "alice".to_owned(),
            clock.clone(),
        )
    };
    let mut source = fresh();
    let book = &mut source.envelopes;
    for (root, id) in [(1, "expired"), (2, "late"), (3, "active")] {
        book.register("bob", id, EnvelopePair::derive(&[root; 32], "alice", "bob"));
    }
    book.retire_session("expired", now - RETIRED_RETENTION_SECS);
    book.retire_session("late", now - RETIRED_RETENTION_SECS + 1);
    let saved = Zeroizing::new(source.export_orchestrator_state_cfe().unwrap());
    assert_eq!(decode_orchestrator_state(&saved).envelope_book.len(), 3);

    let mut restored = fresh();
    restored.envelopes.register(
        "carol",
        "local-only",
        EnvelopePair::derive(&[4; 32], "alice", "carol"),
    );
    restored.import_orchestrator_state_cfe(&saved).unwrap();
    let exported = Zeroizing::new(restored.export_orchestrator_state_cfe().unwrap());
    let record = decode_orchestrator_state(&exported);
    let ids: Vec<_> = record
        .envelope_book
        .iter()
        .map(|e| e.session_id.as_str())
        .collect();
    assert_eq!(
        ids,
        ["active", "late"],
        "restore replaces the book and prunes at the retention boundary"
    );

    let mut peer = EnvelopeBook::new();
    peer.register(
        "alice",
        "late",
        EnvelopePair::derive(&[2; 32], "bob", "alice"),
    );
    let envelope = peer
        .seal("late", EnvelopeKind::Ratchet, b"late body")
        .unwrap();
    let opened = restored
        .open_envelope(&envelope)
        .expect("the restored pair opens the late envelope");
    assert!(opened.retired);
    assert_eq!(
        (opened.session_id.as_str(), opened.device.as_str()),
        ("late", "bob")
    );
    assert_eq!(opened.body, b"late body");
}

#[test]
fn the_coordination_record_carries_but_does_not_set_the_local_id() {
    use crate::cfe::{CfeMessageType, encode};
    use zeroize::Zeroizing;

    let (mut alice, mut bob, alice_id, bob_id) = make_session_pair();
    let bytes = Zeroizing::new(alice.export_orchestrator_state_cfe().unwrap());
    let mut state = decode_orchestrator_state(&bytes);
    assert_eq!(state.my_user_id, alice_id, "export names the live device");
    assert_eq!(alice.my_user_id(), alice_id);

    // The saved field is compatibility data, not authority over the active identity.
    state.my_user_id = "another-device".to_owned();
    let saved = Zeroizing::new(encode(CfeMessageType::OrchestratorState, &state).unwrap());
    alice.import_orchestrator_state_cfe(&saved).unwrap();
    assert_eq!(
        alice.my_user_id(),
        alice_id,
        "restore does not change the live device"
    );
    let restored = Zeroizing::new(alice.export_orchestrator_state_cfe().unwrap());
    assert_eq!(decode_orchestrator_state(&restored).my_user_id, alice_id);

    reopen(&mut alice, &mut bob, &alice_id, &bob_id);
    let message = write(&mut alice, &bob_id, b"on the same identity");
    assert_eq!(
        bob.decrypt_ratchet_message(&alice_id, &message).unwrap(),
        b"on the same identity"
    );
}

#[test]
fn an_orchestrator_state_blob_of_a_later_version_is_refused_not_misread() {
    use crate::cfe::{CfeMessageType, CfeOrchestratorStateV1};
    let keys = ClassicKeys::generate(now()).unwrap();
    let mut mgr = SessionLifecycleManager::new(keys, "alice".to_string());
    let bytes = mgr.export_orchestrator_state_cfe().unwrap();
    let mut state =
        crate::cfe::decode_as::<CfeOrchestratorStateV1>(&bytes, CfeMessageType::OrchestratorState)
            .unwrap();
    assert_eq!(state.ver, 1);
    state.ver = 2;
    let later = crate::cfe::encode(CfeMessageType::OrchestratorState, &state).unwrap();
    let err = mgr.import_orchestrator_state_cfe(&later).unwrap_err();
    assert!(err.contains("version 2"), "{err}");
}

/// A blob written before 2026-10-20 carries the prekey tracker under `ptk` (and, in
/// general, keys this build no longer knows); the named-map codec ignores them and the rest
/// of the state is restored (TODO 199).
#[test]
fn an_orchestrator_state_blob_with_the_retired_ptk_key_still_imports() {
    use crate::cfe::{CfeAckRecordV1, CfeMessageType};
    use serde::Serialize;
    #[derive(Serialize)]
    struct WithPtk {
        ver: u8,
        uid: String,
        acks: Vec<CfeAckRecordV1>,
        locks: Vec<String>,
        ptk: Vec<(String, u32)>,
        spke: Vec<crate::cfe::CfeSpkEpochV1>,
    }
    let old = WithPtk {
        ver: 1,
        uid: "alice".to_string(),
        acks: vec![CfeAckRecordV1 {
            message_id: "old-msg".to_string(),
        }],
        locks: vec!["bob".to_string()],
        ptk: vec![("bob".to_string(), 42)],
        spke: vec![crate::cfe::CfeSpkEpochV1 {
            device_id: "bob".to_string(),
            epoch: 3,
        }],
    };
    let bytes = crate::cfe::encode(CfeMessageType::OrchestratorState, &old).unwrap();
    let keys = ClassicKeys::generate(now()).unwrap();
    let mut mgr = SessionLifecycleManager::new(keys, "alice".to_string());
    mgr.import_orchestrator_state_cfe(&bytes).unwrap();
    assert_eq!(mgr.known_spk_epoch("bob"), Some(3));
}
