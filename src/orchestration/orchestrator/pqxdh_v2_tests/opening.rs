//! Opening, first-flight authentication, and upgrades of existing sessions.

use super::*;

// ── The initiator proves its KEM identity key (decisions/responder-authenticates-initiator-by-kem.md)

/// `wire` repacked without the answer to the KEM identity key — what a carrier that rebuilds
/// a message from components delivers.
fn without_answer(wire: &[u8]) -> Vec<u8> {
    let message = WireMessage {
        identity_proof_ciphertext: None,
        ..crate::wire_payload::unpack(wire).unwrap()
    };
    crate::wire_payload::pack(&message).unwrap()
}

#[test]
fn the_responder_knows_the_initiator_once_it_reads_the_answer() {
    let (mut alice, mut bob) = (device("alice"), device("bob"));
    open(&mut alice, &mut bob, false);
    let msg0 = alice.encrypt_text_for("bob", b"first").unwrap();
    let first = crate::wire_payload::unpack(&msg0).unwrap();
    assert_eq!(
        first.kem_identity,
        Some(alice.lifecycle.keys().kem_identity_public().unwrap()),
        "the first flight names the initiator's KEM identity key"
    );
    respond(&mut bob, &alice, "alice", &msg0).unwrap();
    assert_eq!(
        bob.get_session_health("alice").unwrap().pq_authentication,
        PqAuthentication::Received,
        "not proven by the first flight"
    );

    let reply = bob.encrypt_text_for("alice", b"reply").unwrap();
    let answer = crate::wire_payload::unpack(&reply).unwrap();
    assert_eq!(
        answer.identity_proof_ciphertext.map(|c| c.len()),
        Some(1568)
    );
    assert_eq!(alice.decrypt_text_for("bob", &reply).unwrap(), b"reply");

    let proof = alice.encrypt_text_for("bob", b"proof").unwrap();
    assert_eq!(bob.decrypt_text_for("alice", &proof).unwrap(), b"proof");
    assert_eq!(
        bob.get_session_health("alice").unwrap().pq_authentication,
        PqAuthentication::ReceivedProven
    );
    let after = bob.encrypt_text_for("alice", b"after").unwrap();
    assert_eq!(
        crate::wire_payload::unpack(&after)
            .unwrap()
            .identity_proof_ciphertext,
        None,
        "the answer stops once the initiator proved itself"
    );
    assert_eq!(alice.decrypt_text_for("bob", &after).unwrap(), b"after");
}

/// The point of it: a sender holding everything but the KEM identity key — the X25519 key and
/// a session that opened — cannot read the reply.
#[test]
fn an_initiator_without_the_kem_identity_key_cannot_read_the_answer() {
    let (mut alice, mut bob) = (device("alice"), device("bob"));
    let original = crate::crypto::SecretBytes::new(another_hybrid_key());
    alice
        .import_hybrid_signature_private_key(original.expose().to_vec())
        .unwrap();
    open(&mut alice, &mut bob, false);
    let msg0 = alice.encrypt_text_for("bob", b"first").unwrap();
    respond(&mut bob, &alice, "alice", &msg0).unwrap();
    let reply = bob.encrypt_text_for("alice", b"reply").unwrap();

    alice
        .import_hybrid_signature_private_key(another_hybrid_key())
        .unwrap();
    assert!(alice.decrypt_text_for("bob", &reply).is_err());
    assert_eq!(
        bob.get_session_health("alice").unwrap().pq_authentication,
        PqAuthentication::Received
    );
    alice
        .import_hybrid_signature_private_key(original.expose().to_vec())
        .unwrap();
    assert_eq!(
        alice.decrypt_text_for("bob", &reply).unwrap(),
        b"reply",
        "a refusal must not consume the reply"
    );
}

/// The answer must reach the core with the message: without it the reply does not read, and
/// nothing is lost — the same reply with it still does.
#[test]
fn a_reply_that_lost_its_answer_does_not_read() {
    let (mut alice, mut bob) = (device("alice"), device("bob"));
    open(&mut alice, &mut bob, false);
    let msg0 = alice.encrypt_text_for("bob", b"first").unwrap();
    respond(&mut bob, &alice, "alice", &msg0).unwrap();
    let reply = bob.encrypt_text_for("alice", b"reply").unwrap();

    let err = alice
        .decrypt_text_for("bob", &without_answer(&reply))
        .unwrap_err();
    assert!(err.contains("KEM identity answer missing"), "{err}");
    assert_eq!(alice.decrypt_text_for("bob", &reply).unwrap(), b"reply");
}

#[test]
fn a_first_flight_that_names_no_kem_identity_key_is_refused() {
    let (mut alice, mut bob) = (device("alice"), device("bob"));
    open(&mut alice, &mut bob, false);
    let mut message = alice.encrypt_message_for("bob", b"old").unwrap();
    assert!(message.kem_identity.take().is_some());
    let stripped = crate::wire_payload::pack(&message).unwrap();
    let err = respond(&mut bob, &alice, "alice", &stripped).unwrap_err();
    assert!(err.starts_with("KEM_IDENTITY_REQUIRED"), "{err}");
    assert!(!bob.lifecycle.has_active_session("alice"));
}

/// Swapped in transit, the key is not pinned: it is bound into the root key, so the first
/// message stops decrypting.
#[test]
fn a_kem_identity_key_swapped_in_transit_fails_the_first_message() {
    let (mut alice, mut bob) = (device("alice"), device("bob"));
    open(&mut alice, &mut bob, false);
    let mut message = alice.encrypt_message_for("bob", b"first").unwrap();
    let mut mallory = device("mallory");
    let theirs = mallory.lifecycle.keys_mut().kem_identity_public().unwrap();
    assert!(message.kem_identity.replace(theirs).is_some());
    let swapped = crate::wire_payload::pack(&message).unwrap();
    assert!(respond(&mut bob, &alice, "alice", &swapped).is_err());
    assert!(bob.lifecycle.pinned_kem_identity("alice").is_none());
}

/// Once pinned, a device that names another KEM identity key does not open a state — the case
/// where the X25519 key and the certificate are an adversary's to present, and this key is not.
#[test]
fn a_changed_kem_identity_key_is_refused_and_the_held_session_kept() {
    let (mut alice, mut bob) = (device("alice"), device("bob"));
    open(&mut alice, &mut bob, false);
    let msg0 = alice.encrypt_text_for("bob", b"first").unwrap();
    respond(&mut bob, &alice, "alice", &msg0).unwrap();
    let held = bob.lifecycle.active_session_id("alice");

    alice
        .lifecycle
        .keys_mut()
        .set_hybrid_signature_private(another_hybrid_key())
        .unwrap();
    alice.lifecycle.remove_current("bob");
    open(&mut alice, &mut bob, false);
    let renewal = alice.encrypt_text_for("bob", b"renewal").unwrap();
    let err = respond(&mut bob, &alice, "alice", &renewal).unwrap_err();
    assert!(err.starts_with("KEM_IDENTITY_CHANGED"), "{err}");
    assert_eq!(bob.lifecycle.active_session_id("alice"), held);
}

/// Both halves of the proof live in the session record: an initiator that restarts before the
/// reply, and a responder that restarts before the proof, still complete it.
#[test]
fn the_proof_survives_a_restart_on_both_sides() {
    let (mut alice, mut bob) = (device("alice"), device("bob"));
    open(&mut alice, &mut bob, false);
    let msg0 = alice.encrypt_text_for("bob", b"first").unwrap();
    respond(&mut bob, &alice, "alice", &msg0).unwrap();

    let restart = |o: &mut Orchestrator, peer: &str| {
        let bytes = o.lifecycle.export_session_bytes_for(peer).unwrap();
        o.lifecycle.remove_current(peer);
        o.lifecycle.import_session_bytes(peer, &bytes).unwrap();
    };
    restart(&mut alice, "bob");
    restart(&mut bob, "alice");

    let reply = bob.encrypt_text_for("alice", b"reply").unwrap();
    assert!(
        crate::wire_payload::unpack(&reply)
            .unwrap()
            .identity_proof_ciphertext
            .is_some()
    );
    assert_eq!(alice.decrypt_text_for("bob", &reply).unwrap(), b"reply");
    restart(&mut alice, "bob");
    let proof = alice.encrypt_text_for("bob", b"proof").unwrap();
    assert_eq!(bob.decrypt_text_for("alice", &proof).unwrap(), b"proof");
    assert_eq!(
        bob.get_session_health("alice").unwrap().pq_authentication,
        PqAuthentication::ReceivedProven
    );
}

/// The pin is part of the orchestrator state the platform persists.
#[test]
fn the_kem_identity_pin_survives_a_restart() {
    let (mut alice, mut bob) = (device("alice"), device("bob"));
    open(&mut alice, &mut bob, false);
    let msg0 = alice.encrypt_text_for("bob", b"first").unwrap();
    respond(&mut bob, &alice, "alice", &msg0).unwrap();
    let pinned = *bob.lifecycle.pinned_kem_identity("alice").unwrap();

    let state = bob.lifecycle.export_orchestrator_state_cfe().unwrap();
    let mut restarted = device("bob");
    restarted
        .lifecycle
        .import_orchestrator_state_cfe(&state)
        .unwrap();
    assert_eq!(
        restarted.lifecycle.pinned_kem_identity("alice"),
        Some(&pinned)
    );
}

/// The key derives from the hybrid key the private-key record already carries, so a restore
/// from that record names the same key — no new storage to lose.
#[test]
fn the_kem_identity_key_is_restored_with_the_private_keys() {
    let alice = device("alice");
    let keys = alice.lifecycle.keys();
    let restored = ClassicKeys::from_record(keys.to_record(), now()).unwrap();
    assert_eq!(
        restored.kem_identity_public().unwrap(),
        keys.kem_identity_public().unwrap()
    );
}

#[test]
fn a_session_is_post_quantum_from_the_first_message() {
    let (mut alice, mut bob) = (device("alice"), device("bob"));
    open(&mut alice, &mut bob, true);
    let otpks_before = bob.kyber_one_time_prekey_count();

    let msg0 = alice.encrypt_text_for("bob", b"first").unwrap();
    let wire = crate::wire_payload::unpack(&msg0).unwrap();
    assert_eq!(
        wire.suite_id,
        crate::crypto::SuiteID::PQ_RATCHET.as_u16(),
        "suite 3, bit stripped"
    );
    assert_eq!(wire.kem_ciphertext.as_ref().map(Vec::len), Some(1568));
    assert!(
        wire.kyber_otpk_id >= crate::crypto::kyber_prekeys::KYBER_OTPK_ID_START,
        "the one-time key"
    );

    // Keep the handshake header valid but fail authentication of the first message.
    let mut bad_message = msg0.clone();
    *bad_message.last_mut().unwrap() ^= 1;
    assert!(respond(&mut bob, &alice, "alice", &bad_message).is_err());
    assert!(
        bob.lifecycle.pinned_kem_identity("alice").is_none(),
        "a failed open does not pin the initiator's KEM identity"
    );
    assert_eq!(bob.kyber_one_time_prekey_count(), otpks_before);
    assert!(
        bob.take_kyber_prekeys_to_persist().is_none(),
        "a failed open has no burn to persist"
    );

    let plaintext = respond(&mut bob, &alice, "alice", &msg0).unwrap();
    assert_eq!(plaintext, b"first");
    let identity = wire.kem_identity.as_deref().unwrap();
    let fingerprint = crate::orchestration::pq_prekey_plan::kem_identity_fingerprint(identity);
    assert_eq!(
        bob.lifecycle.pinned_kem_identity("alice"),
        Some(&fingerprint),
        "the successful open pins the KEM identity from the first flight"
    );
    assert_eq!(
        bob.kyber_one_time_prekey_count(),
        otpks_before - 1,
        "the one-time key is burned"
    );
    assert!(
        bob.take_kyber_prekeys_to_persist().is_some(),
        "and the burn must be persisted"
    );
    assert!(bob.take_kyber_prekeys_to_persist().is_none(), "once");

    let a = alice.get_session_health("bob").unwrap();
    let b = bob.get_session_health("alice").unwrap();
    assert_eq!(
        (a.pq_handshake, a.pq_authentication),
        (PqHandshake::InitialV2, PqAuthentication::Authenticated)
    );
    assert_eq!(
        (b.pq_handshake, b.pq_authentication),
        (PqHandshake::InitialV2, PqAuthentication::Received)
    );
    assert!(a.is_pq_strengthened && b.is_pq_strengthened);
}

/// The whole first flight repeats the header, so the responder can open the session from
/// whichever message reaches it first; the peer's first answer ends it.
#[test]
fn the_first_flight_repeats_the_header_until_the_peer_answers() {
    let (mut alice, mut bob) = (device("alice"), device("bob"));
    open(&mut alice, &mut bob, false);
    let lost = alice.encrypt_text_for("bob", b"lost").unwrap();
    let wire0 = crate::wire_payload::unpack(&lost).unwrap();
    let msg1 = alice.encrypt_text_for("bob", b"second").unwrap();
    let wire1 = crate::wire_payload::unpack(&msg1).unwrap();
    assert!(wire1.kem_ciphertext.is_some());
    assert!(wire0.kem_identity.is_some());
    assert_eq!(
        wire1.kyber_otpk_id, wire0.kyber_otpk_id,
        "same Kyber prekey throughout the first flight"
    );
    assert_eq!(wire1.kem_ciphertext, wire0.kem_ciphertext);
    assert_eq!(wire1.kem_identity, wire0.kem_identity);
    assert_eq!(
        wire1.message_number,
        wire0.message_number + 1,
        "one ratchet step per send"
    );
    assert!(
        wire1.kyber_otpk_id < crate::crypto::kyber_prekeys::KYBER_OTPK_ID_START,
        "no one-time key: the SPK"
    );

    let plaintext = respond(&mut bob, &alice, "alice", &msg1).unwrap();
    assert_eq!(plaintext, b"second", "opened from the second message");

    let err = bob
        .encrypt_text_for("bob-to-alice-unused", b"x")
        .unwrap_err();
    assert_eq!(err, "No session with contact: bob-to-alice-unused");
    let reply = bob.encrypt_text_for("alice", b"reply").unwrap();
    assert!(
        crate::wire_payload::unpack(&reply)
            .unwrap()
            .kem_ciphertext
            .is_none(),
        "the responder sends no header"
    );
    let decrypted = alice
        .lifecycle
        .decrypt_message("bob", &crate::wire_payload::unpack(&reply).unwrap())
        .unwrap();
    assert_eq!(text_of(&decrypted.plaintext), b"reply");

    let after = alice.encrypt_text_for("bob", b"after").unwrap();
    let wire = crate::wire_payload::unpack(&after).unwrap();
    assert!(wire.kem_ciphertext.is_none(), "answered: no header");
    let decrypted = bob
        .lifecycle
        .decrypt_message("alice", &crate::wire_payload::unpack(&after).unwrap())
        .unwrap();
    assert_eq!(text_of(&decrypted.plaintext), b"after");
}

/// The first message's key depends on the ML-KEM secret: a different ciphertext (a different
/// secret, by implicit rejection) cannot open it.
#[test]
fn the_first_message_cannot_be_opened_without_the_kem_secret() {
    let (mut alice, mut bob) = (device("alice"), device("bob"));
    open(&mut alice, &mut bob, false);
    let mut msg0 = alice.encrypt_text_for("bob", b"secret").unwrap();
    // The ciphertext starts right after the 52-byte header.
    msg0[crate::wire_payload::HEADER_SIZE + 10] ^= 0x01;
    assert!(respond(&mut bob, &alice, "alice", &msg0).is_err());
    assert!(
        bob.get_session_health("alice").is_none(),
        "no session left behind"
    );
}

#[test]
fn a_session_is_refused_before_anything_is_created() {
    let (mut alice, mut bob) = (device("alice"), device("bob"));
    let (x3dh, mut kyber) = bundle_of(&mut bob, false);
    kyber.pre_key_hybrid_signature = None;
    let err = alice
        .init_session_with_bundle("bob", x3dh.clone(), kyber, false)
        .unwrap_err();
    assert!(
        err.to_string()
            .starts_with("PQ_REQUIRED: HybridSignatureMissing"),
        "{err}"
    );
    assert!(alice.get_session_health("bob").is_none());

    let err = alice
        .init_session_with_bundle("bob", x3dh, KyberBundleKeys::default(), false)
        .unwrap_err();
    assert!(
        err.to_string()
            .starts_with("PQ_REQUIRED: HybridIdentityMissing"),
        "{err}"
    );
    assert!(alice.get_session_health("bob").is_none());
}

/// The hybrid identity key is pinned on first use and survives a restart; a bundle with
/// another one — properly bound by Ed25519, which is what a quantum adversary could forge — is
/// refused.
#[test]
fn a_changed_hybrid_identity_is_refused_across_a_restart() {
    let (mut alice, mut bob) = (device("alice"), device("bob"));
    open(&mut alice, &mut bob, false);
    let state = alice.export_orchestrator_state_cfe().unwrap();

    let mut restarted = device("alice");
    restarted.import_orchestrator_state_cfe(&state).unwrap();

    let (x3dh, mut kyber) = bundle_of(&mut bob, false);
    // Bob's Ed25519 key binds a hybrid key that is not his.
    let (_, foreign) = crate::crypto::hybrid_signature::generate_keypair();
    let km = bob.lifecycle.keys();
    let bind = Orchestrator::build_hybrid_identity_bind_message(&foreign);
    kyber.hybrid_identity_signature = Some(km.sign(&bind).unwrap());
    kyber.hybrid_identity_key = Some(foreign);
    let err = restarted
        .init_session_with_bundle("bob", x3dh, kyber, false)
        .unwrap_err();
    assert!(
        err.to_string()
            .starts_with("PQ_REQUIRED: HybridIdentityChanged"),
        "{err}"
    );
}

#[test]
fn a_burned_one_time_key_cannot_open_a_second_session() {
    let (mut alice, mut bob) = (device("alice"), device("bob"));
    open(&mut alice, &mut bob, true);
    let msg0 = alice.encrypt_text_for("bob", b"once").unwrap();
    let key_id = crate::wire_payload::unpack(&msg0).unwrap().kyber_otpk_id;
    assert_eq!(respond(&mut bob, &alice, "alice", &msg0).unwrap(), b"once");
    bob.lifecycle.remove_current("alice");
    let err = respond(&mut bob, &alice, "alice", &msg0).unwrap_err();
    assert_eq!(
        err,
        format!("PQXDH_KEY_UNAVAILABLE: Kyber prekey {key_id} is not held")
    );
}

/// An attempt is not a use: a first message tried against the wrong key leaves both one-time
/// prekeys it names, the pins, the envelope book and the held session as they were. The right key
/// then opens it and burns both.
///
/// The field failure this pins (2026-09-06, three devices on two accounts): the prekey was burned
/// before the first attempt, so the wrong candidate consumed the key the right one needed and the
/// message was unreadable from then on.
///
/// Mutations that redden it: burn either prekey before the handshake has closed; pin the KEM
/// identity key before it; keep either prekey after a success.
#[test]
fn a_failed_open_changes_nothing_and_a_successful_one_burns_the_prekeys() {
    let (mut alice, mut bob, mallory) = (device("alice"), device("bob"), device("mallory"));
    let (mut x3dh, kyber) = bundle_of(&mut bob, true);
    let (id, public) = bob
        .lifecycle
        .keys_mut()
        .generate_one_time_prekeys(1)
        .unwrap()
        .remove(0);
    x3dh.one_time_prekey_id = Some(id);
    x3dh.one_time_prekey_public = Some(public);
    alice
        .init_session_with_bundle("bob", x3dh, kyber, false)
        .unwrap();
    let first = alice.encrypt_text_for("bob", b"hello").unwrap();
    classical(&mut bob, &mut alice, "alice");
    let one_time_prekeys = |o: &Orchestrator| {
        let keys = o.lifecycle.keys();
        (
            keys.one_time_prekey_count(),
            keys.kyber_one_time_prekey_count(),
        )
    };
    let held = bob.lifecycle.active_session_id("alice");
    let before = bob.export_orchestrator_state_cfe().unwrap();
    assert_eq!(one_time_prekeys(&bob), (1, 1), "setup");

    let refused = respond(&mut bob, &mallory, "alice", &first).unwrap_err();
    assert!(refused.starts_with("All 1 prekey(s) failed"), "{refused}");
    assert_eq!(one_time_prekeys(&bob), (1, 1));
    assert_eq!(bob.lifecycle.active_session_id("alice"), held);
    assert_eq!(bob.lifecycle.previous_state_count("alice"), 0);
    assert!(
        bob.export_orchestrator_state_cfe().unwrap() == before,
        "no pin is made and no envelope pair filed"
    );
    assert!(bob.take_kyber_prekeys_to_persist().is_none());

    assert_eq!(
        respond(&mut bob, &alice, "alice", &first).unwrap(),
        b"hello"
    );
    assert_eq!(one_time_prekeys(&bob), (0, 0));
    assert!(bob.take_kyber_prekeys_to_persist().is_some());
    assert_eq!(bob.lifecycle.previous_state_count("alice"), 1);
}

/// The open refuses a bundle whose classical or Kyber signed prekey is past its age, whatever the
/// platform checked before, and `allow_stale` is what lets it through. A Kyber prekey is judged
/// even when the server gave no time for the classical one.
///
/// Mutations that redden it: drop the age check in `open_from_bundle`; skip the Kyber time in
/// `stale_prekey_age_secs`; ignore `allow_stale`.
#[test]
fn a_stale_bundle_opens_only_when_the_caller_allows_it() {
    let mut bob = device("bob");
    let old = now() - crate::limits::SPK_MAX_AGE_SECS - 100;
    for (spk, kyber_spk) in [(old, 0), (0, old)] {
        let (mut x3dh, kyber) = bundle_of(&mut bob, false);
        x3dh.spk_uploaded_at = spk;
        x3dh.kyber_spk_uploaded_at = kyber_spk;

        let mut alice = device("alice");
        let refused = alice
            .init_session_with_bundle("bob", x3dh.clone(), kyber.clone(), false)
            .unwrap_err()
            .to_string();
        assert!(refused.contains("stale"), "{refused}");
        assert!(!alice.has_active_session("bob"));

        alice
            .init_session_with_bundle("bob", x3dh, kyber, true)
            .unwrap();
        assert!(alice.has_active_session("bob"));
    }
}

/// `init_session_with_bundle` does not replace a held session; `reopen_session_with_bundle` does.
///
/// Mutation: drop the check in `init_session_with_bundle` — this reddens.
#[test]
fn a_first_open_does_not_replace_a_held_session() {
    let (mut alice, mut bob) = (device("alice"), device("bob"));
    open(&mut alice, &mut bob, false);
    let held = alice.lifecycle.active_session_id("bob");
    let (x3dh, kyber) = bundle_of(&mut bob, false);

    let refused = alice
        .init_session_with_bundle("bob", x3dh, kyber, false)
        .unwrap_err()
        .to_string();
    assert!(refused.contains("already exists"), "{refused}");
    assert_eq!(alice.lifecycle.active_session_id("bob"), held);
}

/// Nothing opens before the platform has named this device: the id goes into every message's
/// associated data. A session restored before that is not written on either.
///
/// Mutation: drop the check in `open_from_bundle`, `open_from_first_message` or
/// `usable_session` — this reddens.
#[test]
fn a_device_without_an_id_opens_and_writes_nothing() {
    let (mut alice, mut bob) = (device("alice"), device("bob"));
    let (x3dh, kyber) = bundle_of(&mut bob, false);
    let mut unnamed = device("");
    let refused = unnamed
        .init_session_with_bundle("bob", x3dh, kyber, false)
        .unwrap_err()
        .to_string();
    assert!(refused.contains("id is not set"), "{refused}");

    open(&mut alice, &mut bob, false);
    let first = alice.encrypt_text_for("bob", b"hello").unwrap();
    bob.set_my_user_id(String::new());
    let refused = respond(&mut bob, &alice, "alice", &first).unwrap_err();
    assert!(refused.contains("id is not set"), "{refused}");

    alice.set_my_user_id(String::new());
    let refused = alice.encrypt_text_for("bob", b"again").unwrap_err();
    assert!(refused.contains("id is not set"), "{refused}");
}

/// A first message without the v2 handshake — what a pre-cutover build sends — is refused.
#[test]
fn a_first_message_without_the_handshake_is_refused() {
    let (mut alice, mut bob) = (device("alice"), device("bob"));
    open(&mut alice, &mut bob, false);
    let message = WireMessage {
        one_time_prekey_id: 0,
        kyber_otpk_id: 0,
        kem_ciphertext: None,
        kem_identity: None,
        ..alice.encrypt_message_for("bob", b"old").unwrap()
    };
    let stripped = crate::wire_payload::pack(&message).unwrap();
    let err = respond(&mut bob, &alice, "alice", &stripped).unwrap_err();
    assert!(err.starts_with("PQXDH_REQUIRED"), "{err}");
}

/// A sealed box shorter than its nonce is refused, on the first message and on a later one,
/// and nothing reads past it. Mutation: `<` → `==` in either length check (a box of 5 bytes
/// then slices 12).
#[test]
fn a_sealed_box_shorter_than_its_nonce_is_refused() {
    let (mut alice, mut bob) = (device("alice"), device("bob"));
    open(&mut alice, &mut bob, false);
    let shortened = |wire: &[u8]| {
        let mut message = crate::wire_payload::unpack(wire).unwrap();
        message.sealed_box.truncate(5);
        crate::wire_payload::pack(&message).unwrap()
    };
    let first = alice.encrypt_text_for("bob", b"first").unwrap();
    let err = respond(&mut bob, &alice, "alice", &shortened(&first)).unwrap_err();
    assert!(err.contains("sealed_box too short"), "{err}");

    respond(&mut bob, &alice, "alice", &first).unwrap();
    let reply = bob.encrypt_text_for("alice", b"reply").unwrap();
    let err = alice
        .decrypt_text_for("bob", &shortened(&reply))
        .unwrap_err();
    assert!(err.contains("sealed_box too short"), "{err}");
    assert_eq!(alice.decrypt_text_for("bob", &reply).unwrap(), b"reply");
}

/// A session still in its first flights — the initiator before the answer, the responder
/// before the initiator's proof — is refused without their key: the initiator could not seal
/// the later ones and the responder could not open them. Each side meets one of the two
/// conditions, never both.
///
/// Mutation: `||` → `&&` in the ratchet's `needs_first_flight_key` — this reddens.
#[test]
fn a_session_in_its_first_flights_without_their_key_is_refused() {
    use crate::crypto::kyber_prekey_auth::PqAuthentication;
    let (mut alice, mut bob) = (device("alice"), device("bob"));
    open(&mut alice, &mut bob, false);
    let msg0 = alice.encrypt_text_for("bob", b"first").unwrap();
    respond(&mut bob, &alice, "alice", &msg0).unwrap();

    for (o, peer, initiator) in [(&mut alice, "bob", true), (&mut bob, "alice", false)] {
        let ratchet = o.lifecycle.current_session(peer);
        assert_eq!(ratchet.prekey_header().is_some(), initiator);
        assert_eq!(
            ratchet.pq_authentication() == PqAuthentication::Received,
            !initiator
        );
        let bytes = o.lifecycle.export_session_bytes_for(peer).unwrap();
        let session_id = o.lifecycle.active_session_id(peer).unwrap();
        o.lifecycle.remove_current(peer);
        o.lifecycle.envelopes_mut().clear_first_flight(&session_id);

        let err = o.lifecycle.import_session_bytes(peer, &bytes).unwrap_err();
        assert!(
            err.starts_with(crate::orchestration::session_lifecycle::SESSION_PREDATES_ENVELOPE)
                && err.contains("first flights"),
            "{peer}: {err}"
        );
    }
}

/// The header lives in the session record: an initiator that restarts between opening the
/// session and sending still sends it.
#[test]
fn the_header_survives_a_session_restore() {
    let (mut alice, mut bob) = (device("alice"), device("bob"));
    open(&mut alice, &mut bob, false);
    let saved = alice.lifecycle.export_session_bytes_for("bob").unwrap();
    alice.lifecycle.remove_current("bob");
    alice.lifecycle.import_session_bytes("bob", &saved).unwrap();
    let msg0 = alice.encrypt_text_for("bob", b"after restart").unwrap();
    assert!(
        crate::wire_payload::unpack(&msg0)
            .unwrap()
            .kem_ciphertext
            .is_some()
    );
    let plaintext = respond(&mut bob, &alice, "alice", &msg0).unwrap();
    assert_eq!(plaintext, b"after restart");
    assert_eq!(
        alice.get_session_health("bob").unwrap().pq_handshake,
        PqHandshake::InitialV2
    );
}

// ── Upgrading sessions opened before the cutover (design §6) ─────────────────────────────

/// A session as a pre-cutover build left it: classical X3DH, no ML-KEM ever applied.
fn classical(me: &mut Orchestrator, peer: &mut Orchestrator, contact_id: &str) {
    let (x3dh, _) = bundle_of(peer, false);
    me.lifecycle.open_classical(contact_id, &x3dh);
    assert_eq!(
        me.get_session_health(contact_id).unwrap().pq_handshake,
        PqHandshake::None
    );
}

#[test]
fn diagnostics_report_only_the_active_session() {
    use crate::crypto::SuiteID;
    use crate::crypto::messaging::double_ratchet::DoubleRatchetSession;

    let (mut alice, mut bob, mut carol) = (device("alice"), device("bob"), device("carol"));
    assert_eq!(alice.get_session_suite_id("bob"), 0);
    assert!(alice.get_session_health("bob").is_none());

    // New sessions use the PQ ratchet even when their handshake is classical. Restore
    // a fixture tagged with the older suite to exercise reporting different suite IDs.
    classical(&mut alice, &mut carol, "carol");
    let mut legacy = alice
        .lifecycle
        .current_session("carol")
        .to_record()
        .unwrap();
    legacy.suite_id = SuiteID::CLASSIC.as_u16() as u8;
    let legacy = DoubleRatchetSession::from_record(legacy, now()).unwrap();
    alice.lifecycle.set_current_session("carol", legacy);

    open(&mut alice, &mut bob, false);
    let sent_before = alice.get_session_health("bob").unwrap().messages_sent;
    let wire = alice.encrypt_text_for("bob", b"hello").unwrap();
    assert_eq!(respond(&mut bob, &alice, "alice", &wire).unwrap(), b"hello");
    assert_eq!(
        alice.get_session_suite_id("carol"),
        SuiteID::CLASSIC.as_u16()
    );
    assert_eq!(
        alice.get_session_suite_id("bob"),
        SuiteID::PQ_RATCHET.as_u16()
    );
    let health = alice.get_session_health("bob").unwrap();
    assert_eq!(
        health.session_id,
        bob.get_session_health("alice").unwrap().session_id
    );
    assert_eq!(health.messages_sent, sent_before + 1);

    // The retired ratchet is still held for late messages but not reported as current.
    assert!(alice.lifecycle.retire_current("bob"));
    assert_eq!(alice.get_session_suite_id("bob"), 0);
    assert!(alice.get_session_health("bob").is_none());
    assert_eq!(
        alice.get_session_suite_id("carol"),
        SuiteID::CLASSIC.as_u16()
    );
}

/// A session whose v1 deferred contribution did land, as its record reads after the upgrade.
fn deferred_v1(me: &mut Orchestrator, peer: &mut Orchestrator, contact_id: &str) {
    use crate::crypto::messaging::double_ratchet::DoubleRatchetSession;
    classical(me, peer, contact_id);
    let mut record = me
        .lifecycle
        .current_session(contact_id)
        .to_record()
        .unwrap();
    record.pq_handshake = Some(PqHandshake::DeferredV1.as_u8());
    let session = DoubleRatchetSession::from_record(record, now()).unwrap();
    me.lifecycle.remove_current(contact_id);
    me.lifecycle.set_current_session(contact_id, session);
    assert_eq!(
        me.get_session_health(contact_id).unwrap().pq_handshake,
        PqHandshake::DeferredV1
    );
}

fn sweep(o: &mut Orchestrator) -> Vec<Action> {
    o.handle_event(IncomingEvent::TimerFired {
        timer_id: "pq_upgrade_sweep".to_string(),
    })
}

fn opened(actions: &[Action]) -> Vec<String> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::OpenSession { contact_id } => Some(contact_id.clone()),
            _ => None,
        })
        .collect()
}

fn rearmed(actions: &[Action]) -> bool {
    actions.iter().any(|a| {
        matches!(a, Action::ScheduleTimer { timer_id, delay_ms }
            if timer_id == "pq_upgrade_sweep" && *delay_ms == PQ_UPGRADE_BATCH_INTERVAL_MS)
    })
}

/// Mutation: let `pq_upgrade_candidates` return sessions that are not classical — this
/// reddens (the deferred and already-upgraded ones would be reopened).
#[test]
fn the_upgrade_sweep_reopens_only_classical_sessions() {
    let (mut zed, mut bob) = (device("zed"), device("bob"));
    classical(&mut zed, &mut bob, "amy");
    classical(&mut zed, &mut bob, "bob");
    deferred_v1(&mut zed, &mut bob, "cat");
    let (x3dh, kyber) = bundle_of(&mut bob, false);
    zed.init_session_with_bundle("dan", x3dh, kyber, false)
        .unwrap();
    // "zed" < "zzz": until 2026-09-27 only the higher id reopened. Both do now — the two new
    // states cross like any two openings and the record keeps both.
    classical(&mut zed, &mut bob, "zzz");

    let launched = zed.handle_event(IncomingEvent::AppLaunched);
    assert!(
        launched
            .iter()
            .any(|a| matches!(a, Action::ScheduleTimer { timer_id, delay_ms }
        if timer_id == "pq_upgrade_sweep" && *delay_ms == PQ_UPGRADE_SWEEP_DELAY_MS))
    );

    let first = sweep(&mut zed);
    assert_eq!(opened(&first), ["amy", "bob", "zzz"]);
    assert!(!rearmed(&first));
    // The sweep's ask holds the lock: a second open with the same device waits.
    assert!(!zed.opens.begin("bob"));
    // Once per launch, even while the sessions are still classical.
    assert!(opened(&sweep(&mut zed)).is_empty());
}

/// The next launch asks again for a session that is still classical — the peer may have
/// updated since — and not for one the upgrade already replaced.
#[test]
fn a_new_launch_asks_again_for_what_is_still_classical() {
    let (mut zed, mut bob) = (device("zed"), device("bob"));
    classical(&mut zed, &mut bob, "amy");
    classical(&mut zed, &mut bob, "bob");
    assert_eq!(opened(&sweep(&mut zed)), ["amy", "bob"]);
    let (x3dh, kyber) = bundle_of(&mut bob, false);
    zed.reopen_session_with_bundle("bob", x3dh, kyber, false)
        .unwrap();

    let mut relaunched = device("zed");
    // The envelope book loads with the orchestrator state before any session.
    relaunched
        .import_orchestrator_state_cfe(&zed.export_orchestrator_state_cfe().unwrap())
        .unwrap();
    for contact_id in ["amy", "bob"] {
        let saved = zed.lifecycle.export_session_bytes_for(contact_id).unwrap();
        relaunched
            .lifecycle
            .import_session_bytes(contact_id, &saved)
            .unwrap();
    }
    assert_eq!(opened(&sweep(&mut relaunched)), ["amy"]);
}

/// Two full batches: the second sweep takes exactly one batch and asks for no third.
/// Mutation: rearm when the candidates are `>=` a batch.
#[test]
fn the_upgrade_sweep_goes_in_batches() {
    let (mut zed, mut bob) = (device("zed"), device("bob"));
    let contacts: Vec<String> = (0..PQ_UPGRADE_BATCH * 2)
        .map(|i| format!("c{i:02}"))
        .collect();
    for contact_id in &contacts {
        classical(&mut zed, &mut bob, contact_id);
    }
    let first = sweep(&mut zed);
    assert_eq!(opened(&first), contacts[..PQ_UPGRADE_BATCH]);
    assert!(rearmed(&first));
    let second = sweep(&mut zed);
    assert_eq!(opened(&second), contacts[PQ_UPGRADE_BATCH..]);
    assert!(!rearmed(&second));
}

/// The case the upgrade meets while the peer is still on an old build: its bundle has no
/// Kyber-1024 key. The working session must survive the refusal.
///
/// Mutation: retire the current state in `open_from_bundle` before the new one is built.
#[test]
fn a_refused_reopen_keeps_the_session_held() {
    let (mut zed, mut bob) = (device("zed"), device("bob"));
    classical(&mut zed, &mut bob, "bob");
    let before = zed.lifecycle.active_session_id("bob").unwrap();

    let (x3dh, _) = bundle_of(&mut bob, false);
    let err = zed
        .reopen_session_with_bundle("bob", x3dh, KyberBundleKeys::default(), false)
        .unwrap_err();
    assert!(err.to_string().starts_with("PQ_REQUIRED"), "{err}");
    assert_eq!(zed.lifecycle.active_session_id("bob").unwrap(), before);
    assert_eq!(
        zed.get_session_health("bob").unwrap().pq_handshake,
        PqHandshake::None
    );
    zed.encrypt_text_for("bob", b"still here").unwrap();

    // The PQ bundle now passes planning, but X3DH must still reject the SPK signature.
    let (mut x3dh, kyber) = bundle_of(&mut bob, false);
    x3dh.signature[0] ^= 1;
    let err = zed
        .reopen_session_with_bundle("bob", x3dh, kyber, false)
        .unwrap_err();
    assert!(
        err.to_string()
            .starts_with("Invalid signed prekey signature:"),
        "{err}"
    );
    assert_eq!(zed.lifecycle.active_session_id("bob").unwrap(), before);
    assert_eq!(zed.lifecycle.previous_state_count("bob"), 0);
    assert!(zed.lifecycle.pinned_hybrid_identity("bob").is_none());
}

#[test]
fn an_accepted_reopen_is_v2_and_the_peer_opens_it() {
    let (mut zed, mut bob) = (device("zed"), device("bob"));
    classical(&mut zed, &mut bob, "bob");
    let before = zed.lifecycle.active_session_id("bob").unwrap();

    let (x3dh, kyber) = bundle_of(&mut bob, true);
    zed.reopen_session_with_bundle("bob", x3dh, kyber, false)
        .unwrap();
    assert_ne!(zed.lifecycle.active_session_id("bob").unwrap(), before);
    assert_eq!(
        zed.get_session_health("bob").unwrap().pq_handshake,
        PqHandshake::InitialV2
    );
    assert!(zed.pq_upgrade_candidates().is_empty());

    let msg0 = zed.encrypt_text_for("bob", b"upgraded").unwrap();
    let plaintext = respond(&mut bob, &zed, "zed", &msg0).unwrap();
    assert_eq!(plaintext, b"upgraded");
    assert_eq!(
        bob.get_session_health("zed").unwrap().pq_handshake,
        PqHandshake::InitialV2
    );
}

// ── The answer to OpenSession is an event ─────────────────────────────────

fn answer_open(
    o: &mut Orchestrator,
    contact_id: &str,
    bundle: Result<SessionBundle, String>,
) -> Vec<Action> {
    o.handle_event(IncomingEvent::SessionBundleFetched {
        contact_id: contact_id.to_string(),
        bundle: Box::new(bundle),
    })
}

fn still_opening(o: &mut Orchestrator, contact_id: &str) -> bool {
    o.opens.contains(contact_id)
}

/// The upgrade asks, the platform answers with the bundle, and the core settles all of it:
/// the record is saved, the open is over, the session is v2. Until 2026-09-28 the platform
/// called `reopen_session`, which returns an id and nothing else — Android never saved the
/// record, neither platform drained what waited, and the open held its lock for its full 30 s.
///
/// Mutations that redden it: do not end the open in `handle_session_bundle_fetched`; answer
/// the success with no actions.
#[test]
fn an_answered_open_session_saves_the_record_and_ends_the_opening() {
    let (mut zed, mut bob) = (device("zed"), device("bob"));
    classical(&mut zed, &mut bob, "bob");
    assert_eq!(opened(&sweep(&mut zed)), ["bob"]);
    assert!(still_opening(&mut zed, "bob"));

    let (x3dh, kyber) = bundle_of(&mut bob, true);
    let answer = answer_open(
        &mut zed,
        "bob",
        Ok(SessionBundle {
            x3dh,
            kyber,
            stale_age_secs: None,
        }),
    );

    assert!(saves_the_record(&answer, "bob"), "{answer:?}");
    assert!(
        answer.iter().any(
            |a| matches!(a, Action::NotifySessionCreated { contact_id } if contact_id == "bob")
        )
    );
    assert!(!still_opening(&mut zed, "bob"));
    assert_eq!(
        zed.get_session_health("bob").unwrap().pq_handshake,
        PqHandshake::InitialV2
    );
    assert_eq!(zed.lifecycle.previous_state_count("bob"), 1);
}

/// A peer still on an old build: its bundle has no Kyber-1024 key. The held session stays,
/// the open is over now rather than at its time-out, and the reason carries the core's prefix
/// so a platform can say "the peer has not updated" rather than "broken".
#[test]
fn a_refused_open_session_keeps_the_session_and_ends_the_opening() {
    let (mut zed, mut bob) = (device("zed"), device("bob"));
    classical(&mut zed, &mut bob, "bob");
    let before = zed.lifecycle.active_session_id("bob").unwrap();
    sweep(&mut zed);

    let (x3dh, _) = bundle_of(&mut bob, false);
    let answer = answer_open(
        &mut zed,
        "bob",
        Ok(SessionBundle {
            x3dh,
            kyber: KyberBundleKeys::default(),
            stale_age_secs: None,
        }),
    );

    assert!(
        answer
            .iter()
            .any(|a| matches!(a, Action::NotifyError { code, message }
        if code == "OPEN_SESSION_REFUSED" && message.contains("PQ_REQUIRED"))),
        "{answer:?}"
    );
    assert!(!saves_the_record(&answer, "bob"));
    assert!(!still_opening(&mut zed, "bob"));
    assert_eq!(zed.lifecycle.active_session_id("bob").unwrap(), before);
}

/// A bundle refused at the FFI boundary (stale, malformed) and a bundle that could not be
/// fetched at all end the open the same way: at once, with the held session untouched.
///
/// Mutation: make `SessionBundleUnavailable` a no-op — the open outlives the answer, and
/// this reddens.
#[test]
fn an_open_session_without_a_usable_bundle_ends_at_once() {
    let (mut zed, mut bob) = (device("zed"), device("bob"));
    classical(&mut zed, &mut bob, "bob");
    let before = zed.lifecycle.active_session_id("bob").unwrap();

    sweep(&mut zed);
    let refused = answer_open(&mut zed, "bob", Err("PeerSpkStale".to_string()));
    assert!(
        refused.iter().any(
            |a| matches!(a, Action::NotifyError { code, .. } if code == "OPEN_SESSION_REFUSED")
        )
    );
    assert!(!still_opening(&mut zed, "bob"));

    assert!(zed.opens.begin("bob"));
    let unavailable = zed.handle_event(IncomingEvent::SessionBundleUnavailable {
        contact_id: "bob".to_string(),
    });
    assert!(unavailable.is_empty(), "{unavailable:?}");
    assert!(!still_opening(&mut zed, "bob"));
    assert_eq!(zed.lifecycle.active_session_id("bob").unwrap(), before);
}

/// The peer's own new state crosses our upgrade: its message carries a header nothing held
/// reads, and it waits behind our open. The answer to `OpenSession` drains it — it asks
/// for the receiving open, and the message is read. Until 2026-09-28 nothing drained this
/// queue after a reopen: the message sat until a reconnect or a restart.
///
/// Mutation: drop the drain from `after_session_opened` — this reddens.
#[test]
fn what_waited_behind_the_open_is_read_once_it_is_answered() {
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut alice);
    bob.set_trusted_server_keys(vec![server.verifying_key()]);
    converged(&mut bob, &bob_id, &mut alice, &alice_id, &server);

    // What the upgrade sweep does for a device: the lock, then `OpenSession`.
    assert!(alice.opens.begin(&bob_id));

    let (x3dh, kyber) = bundle_of(&mut alice, true);
    bob.reopen_session_with_bundle(&alice_id, x3dh, kyber, false)
        .unwrap();
    let crossing = bob.encrypt_text_for(&alice_id, b"crossing").unwrap();
    let waited = receive(&mut alice, &bob, &bob_id, &server, "crossing", crossing);
    assert!(
        waited
            .iter()
            .any(|a| matches!(a, Action::MessageQueuedPendingInit { .. })),
        "{waited:?}"
    );
    assert!(decrypted(&waited).is_empty());

    let (x3dh, kyber) = bundle_of(&mut bob, true);
    let mut answer = answer_open(
        &mut alice,
        &bob_id,
        Ok(SessionBundle {
            x3dh,
            kyber,
            stale_age_secs: None,
        }),
    );
    assert!(
        answer
            .iter()
            .any(|a| matches!(a, Action::OpenReceiving { contact_id } if *contact_id == bob_id)),
        "{answer:?}"
    );
    answer.extend(alice.open_receiving(&bob_id).actions);
    assert_eq!(
        decrypted(&answer),
        vec![("crossing".to_string(), b"crossing".to_vec())]
    );
}

// ── A first send asks the core to open ───────────────────────────────────

fn need(o: &mut Orchestrator, contact_id: &str) -> Vec<Action> {
    o.handle_event(IncomingEvent::SessionNeeded {
        contact_id: contact_id.to_string(),
    })
}

fn fresh(
    x3dh: crate::crypto::handshake::x3dh::X3DHPublicKeyBundle,
    kyber: KyberBundleKeys,
) -> SessionBundle {
    SessionBundle {
        x3dh,
        kyber,
        stale_age_secs: None,
    }
}

/// A bundle whose signed prekey was uploaded `age_secs` ago, as the FFI boundary hands it on:
/// the age set, and the X3DH half old enough that the inner gate refuses it unless the open
/// is allowed to be stale.
fn stale(peer: &mut Orchestrator, age_secs: u64) -> SessionBundle {
    let (mut x3dh, kyber) = bundle_of(peer, true);
    x3dh.spk_uploaded_at = now() - age_secs;
    SessionBundle {
        x3dh,
        kyber,
        stale_age_secs: Some(age_secs),
    }
}

fn at_risk(actions: &[Action], contact_id: &str) -> bool {
    actions
        .iter()
        .any(|a| matches!(a, Action::SessionOpenedAtRisk { contact_id: c } if c == contact_id))
}

fn refused(actions: &[Action]) -> bool {
    actions
        .iter()
        .any(|a| matches!(a, Action::NotifyError { code, .. } if code == "OPEN_SESSION_REFUSED"))
}

/// Two first sends to one device (Android, 2026-11-12): the first is told to open, the second
/// to wait for it. Once the open is answered the session is held, the next send is told so,
/// and nothing asks for a second bundle — a second would spend another of the peer's one-time
/// prekeys and, before this, failed in `init_session` with "Session already exists".
///
/// Mutations that redden it: answer `OpenSession` to every `SessionNeeded`; drop the held
/// check from `handle_session_needed`.
#[test]
fn two_first_sends_open_one_session() {
    let (mut zed, mut bob) = (device("zed"), device("bob"));

    assert_eq!(opened(&need(&mut zed, "bob")), ["bob"]);
    let second = need(&mut zed, "bob");
    assert!(
        matches!(second.as_slice(), [Action::OpenInFlight { contact_id }] if contact_id == "bob"),
        "{second:?}"
    );

    let (x3dh, kyber) = bundle_of(&mut bob, true);
    let answer = answer_open(&mut zed, "bob", Ok(fresh(x3dh, kyber)));
    assert!(saves_the_record(&answer, "bob"), "{answer:?}");
    assert!(!at_risk(&answer, "bob"));
    assert!(zed.lifecycle.has_active_session("bob"));
    assert_eq!(zed.lifecycle.previous_state_count("bob"), 0);

    let after = need(&mut zed, "bob");
    assert!(
        matches!(after.as_slice(), [Action::SessionHeld { contact_id }] if contact_id == "bob"),
        "{after:?}"
    );
}

/// A first open whose bundle could not be fetched ends at once, so the next send opens rather
/// than waiting out the TTL behind an open that is over.
#[test]
fn a_first_open_without_a_bundle_lets_the_next_send_open() {
    let mut zed = device("zed");
    assert_eq!(opened(&need(&mut zed, "bob")), ["bob"]);
    zed.handle_event(IncomingEvent::SessionBundleUnavailable {
        contact_id: "bob".to_string(),
    });
    assert_eq!(opened(&need(&mut zed, "bob")), ["bob"]);
}

/// The app died while it fetched a bundle. Nobody runs that open any more, so after the restart
/// nothing waits behind it: a send opens, and a first message from the peer opens receiving.
/// Until 0.101.2 the lock was saved with the state, and the message waited for an open that
/// would never end — until another message came after the TTL.
///
/// Mutation: restore the openings with the state — this reddens.
#[test]
fn nothing_waits_behind_an_open_the_last_run_left() {
    let (mut zed, mut bob) = (device("zed"), device("bob"));
    need(&mut zed, "bob");
    let state = zed.export_orchestrator_state_cfe().unwrap();
    let restart = || {
        let mut restarted = device("zed");
        restarted.import_orchestrator_state_cfe(&state).unwrap();
        restarted
    };

    assert_eq!(opened(&need(&mut restart(), "bob")), ["bob"]);

    let mut restarted = restart();
    let (x3dh, kyber) = bundle_of(&mut restarted, false);
    bob.reopen_session_with_bundle("zed", x3dh, kyber, false)
        .unwrap();
    let first = bob.encrypt_text_for("zed", b"first").unwrap();
    let answer = deliver(&mut restarted, "bob", "m1", first);
    assert!(
        matches!(answer.first(), Some(Action::OpenReceiving { contact_id }) if contact_id == "bob"),
        "{answer:?}"
    );
}

/// No session held, and the peer has been away for longer than a rotation takes to reach the
/// key server: the first open goes at risk rather than not at all, and says so. Before 0.77.0
/// the app made this call itself, around `init_session_allowing_stale`.
///
/// Mutations that redden it: open strictly whatever the age; drop `SessionOpenedAtRisk`.
#[test]
fn a_first_open_from_a_long_stale_bundle_opens_at_risk() {
    use crate::limits::SPK_MAX_AGE_SECS;
    use crate::orchestration::stale_spk_plan::SPK_ROTATION_GRACE_SECS;
    let (mut zed, mut bob) = (device("zed"), device("bob"));
    need(&mut zed, "bob");

    let bundle = stale(&mut bob, SPK_MAX_AGE_SECS + SPK_ROTATION_GRACE_SECS + 3600);
    let answer = answer_open(&mut zed, "bob", Ok(bundle));

    assert!(at_risk(&answer, "bob"), "{answer:?}");
    assert!(saves_the_record(&answer, "bob"));
    assert!(zed.lifecycle.has_active_session("bob"));
    assert!(!still_opening(&mut zed, "bob"));
}

/// Just past the limit the peer may have rotated already: the open is refused, so the next
/// send fetches again, and the refusal ends the open.
///
/// Mutation: open at risk from the limit itself (skip `plan_stale_spk`) — this reddens.
#[test]
fn a_first_open_from_a_just_stale_bundle_is_refused() {
    use crate::limits::SPK_MAX_AGE_SECS;
    let (mut zed, mut bob) = (device("zed"), device("bob"));
    need(&mut zed, "bob");

    let bundle = stale(&mut bob, SPK_MAX_AGE_SECS + 60);
    let answer = answer_open(&mut zed, "bob", Ok(bundle));

    assert!(refused(&answer), "{answer:?}");
    assert!(!at_risk(&answer, "bob"));
    assert!(!zed.lifecycle.has_active_session("bob"));
    assert!(!still_opening(&mut zed, "bob"));
}

/// A session held: a stale bundle never replaces it, however long the peer has been away —
/// the held one still works, and the reopen is the upgrade's, not a send's.
///
/// Mutation: drop the held check from `opens_stale_bundle` — this reddens.
#[test]
fn a_stale_bundle_never_replaces_a_held_session() {
    use crate::limits::SPK_MAX_AGE_SECS;
    use crate::orchestration::stale_spk_plan::SPK_ROTATION_GRACE_SECS;
    let (mut zed, mut bob) = (device("zed"), device("bob"));
    classical(&mut zed, &mut bob, "bob");
    let before = zed.lifecycle.active_session_id("bob").unwrap();
    sweep(&mut zed);

    let bundle = stale(&mut bob, SPK_MAX_AGE_SECS + SPK_ROTATION_GRACE_SECS + 3600);
    let answer = answer_open(&mut zed, "bob", Ok(bundle));

    assert!(refused(&answer), "{answer:?}");
    assert!(!at_risk(&answer, "bob"));
    assert_eq!(zed.lifecycle.active_session_id("bob").unwrap(), before);
}
