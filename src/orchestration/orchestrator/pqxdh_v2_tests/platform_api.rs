//! Store-facing actions, local key inventory, and device-link APIs.

use super::*;

// ── SPK rotation epoch, per device (TODO 176) ───────────────────────────────────

/// A bundle whose SPK rotation epoch goes back behind what this device admitted from the
/// same peer device is a replay and opens nothing; equal or higher opens, 0 claims nothing,
/// and another device of the peer is counted on its own.
///
/// Mutation: drop the `spk_epoch_regression` check at the top of `init_session_with_bundle`
/// — the epoch-4 reopen succeeds.
#[test]
fn a_bundle_whose_spk_epoch_went_backwards_is_refused_per_device() {
    let (mut alice, _) = named_device();
    let (mut bob, bob_id) = named_device();
    let (mut carol, carol_id) = named_device();
    let bundle = |peer: &mut Orchestrator, epoch: u32| {
        let (mut x3dh, kyber) = bundle_of(peer, true);
        x3dh.spk_rotation_epoch = epoch;
        (x3dh, kyber)
    };

    let (x3dh, kyber) = bundle(&mut bob, 5);
    alice
        .init_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    assert_eq!(alice.lifecycle.known_spk_epoch(&bob_id), Some(5));

    let (x3dh, kyber) = bundle(&mut bob, 4);
    let err = alice
        .reopen_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap_err();
    assert!(
        err.to_string()
            .starts_with(crate::orchestration::SPK_EPOCH_REGRESSED),
        "{err}"
    );
    assert!(alice.has_active_session(&bob_id), "the held session stays");
    assert_eq!(
        alice.spk_epoch_regression(&bob_id, 4),
        Some(crate::orchestration::SpkEpochRegressed {
            received: 4,
            known: 5
        })
    );

    for epoch in [5, 0, 7] {
        let (x3dh, kyber) = bundle(&mut bob, epoch);
        alice
            .reopen_session_with_bundle(&bob_id, x3dh, kyber, false)
            .unwrap_or_else(|e| panic!("epoch {epoch}: {e}"));
    }
    assert_eq!(
        alice.lifecycle.known_spk_epoch(&bob_id),
        Some(7),
        "0 lowers nothing"
    );

    let (x3dh, kyber) = bundle(&mut carol, 1);
    alice
        .init_session_with_bundle(&carol_id, x3dh, kyber, false)
        .expect("another device of the peer has its own counter");
}

/// The counter is state about the peer device: it survives a restart and a session reset,
/// and leaves with the contact.
///
/// Mutation: drop `spk_epochs` from the orchestrator-state export — the restarted device
/// admits epoch 4.
#[test]
fn the_known_spk_epoch_survives_a_restart_and_a_reset_and_leaves_with_the_contact() {
    let (mut alice, _) = named_device();
    let (mut bob, bob_id) = named_device();
    let (mut x3dh, kyber) = bundle_of(&mut bob, true);
    x3dh.spk_rotation_epoch = 5;
    alice
        .init_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();

    let state = alice.export_orchestrator_state_cfe().unwrap();
    let (mut restarted, _) = named_device();
    restarted.import_orchestrator_state_cfe(&state).unwrap();
    assert_eq!(restarted.lifecycle.known_spk_epoch(&bob_id), Some(5));

    assert!(alice.remove_session_by_contact(&bob_id));
    assert!(
        alice.spk_epoch_regression(&bob_id, 4).is_some(),
        "a reset keeps it"
    );

    alice.forget_contact_state(&bob_id);
    assert_eq!(alice.lifecycle.known_spk_epoch(&bob_id), None);
    assert!(alice.spk_epoch_regression(&bob_id, 4).is_none());
}

// ── The surface the platforms call (TODO 302, tier 2) ─────────────────────
//
// Thin over the key manager and the lifecycle, and called only through UniFFI, so nothing in
// the core went through them: a wrapper that returned nothing passed every test.

fn sends(actions: &[Action]) -> Vec<(&str, &str, &[u8], u8)> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::SendEncryptedMessage {
                to,
                payload,
                message_id,
                content_type,
            } => Some((
                to.as_str(),
                message_id.as_str(),
                payload.as_slice(),
                *content_type,
            )),
            _ => None,
        })
        .collect()
}

/// The send path of every client: the advanced state is saved, then the message goes, and it
/// reads on the other side. Mutation: `handle_outgoing_message` or `save_then_send` answers
/// with nothing, or the save goes after the send.
#[test]
fn an_outgoing_message_is_saved_then_sent_and_reads() {
    let (mut alice, mut bob) = (device("alice"), device("bob"));
    open(&mut alice, &mut bob, false);
    let actions = alice.handle_event(IncomingEvent::OutgoingMessage {
        contact_id: "bob".to_string(),
        message_id: "m1".to_string(),
        plaintext: crate::knst::frame_whole(b"hello", 1, &[0x5a; 16]).unwrap(),
        content_type: 0,
    });
    assert_eq!(actions.len(), 2, "{actions:?}");
    assert!(
        saves_the_record(&actions[..1], "bob"),
        "the save comes first"
    );
    let Action::SaveToSecureStore { data, .. } = &actions[0] else {
        unreachable!()
    };
    assert_eq!(
        data.expose(),
        alice.export_session_cfe("bob").unwrap().as_slice()
    );
    let sent = sends(&actions);
    assert_eq!(sent.len(), 1);
    let (to, id, payload, ct) = sent[0];
    assert_eq!((to, id, ct), ("bob", "m1", 0));
    assert_eq!(
        respond(&mut bob, &alice, "alice", payload).unwrap(),
        b"hello"
    );
}

/// A call signal goes the same way, named as one. Mutation: `handle_outgoing_call_signal`
/// answers with nothing.
#[test]
fn an_outgoing_call_signal_is_saved_then_sent_as_a_call_signal() {
    let (mut alice, mut bob) = (device("alice"), device("bob"));
    open(&mut alice, &mut bob, false);
    let actions = alice.handle_event(IncomingEvent::OutgoingCallSignal {
        contact_id: "bob".to_string(),
        message_id: "c1".to_string(),
        proto_bytes: crate::knst::frame_whole(&[1, 2, 3], 12, &[0x5a; 16]).unwrap(),
    });
    assert_eq!(actions.len(), 2, "{actions:?}");
    assert!(saves_the_record(&actions[..1], "bob"));
    let sent = sends(&actions);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].3, crate::knst::ContentType::CallSignal as u8);
    assert_eq!(
        respond(&mut bob, &alice, "alice", sent[0].2).unwrap(),
        vec![1, 2, 3]
    );
}

/// After a restart a message the cache does not know waits for the platform's store. Not
/// there: it is read, and the coordination state is saved, since the ack is in it. There: it
/// is a duplicate, and nothing is saved. Mutation: `handle_ack_db_result` answers with
/// nothing; `decision_mutates_coordination_state` answers always or never;
/// `orchestrator_state_action` builds no save.
#[test]
fn after_a_restart_the_platforms_ack_store_decides() {
    let (mut alice, mut bob) = (device("alice"), device("bob"));
    open(&mut alice, &mut bob, false);
    let first = alice.encrypt_text_for("bob", b"first").unwrap();
    respond(&mut bob, &alice, "alice", &first).unwrap();
    let blob = bob.export_orchestrator_state_cfe().unwrap();
    bob.import_orchestrator_state_cfe(&blob).unwrap();

    let saves_state = |actions: &[Action]| {
        actions.iter().any(|a| {
            matches!(
                a,
                Action::SaveToSecureStore {
                    slot: SecureStoreSlot::OrchestratorState,
                    ..
                }
            )
        })
    };
    for (id, text) in [("m2", &b"second"[..]), ("m3", &b"third"[..])] {
        let wire = alice.encrypt_text_for("bob", text).unwrap();
        let asked = deliver(&mut bob, "alice", id, wire);
        assert!(
            matches!(&asked[..], [Action::CheckAckInDb { message_id }] if message_id == id),
            "{asked:?}"
        );
    }
    let read = bob.handle_event(IncomingEvent::AckDbResult {
        message_id: "m2".to_string(),
        is_processed: false,
    });
    assert_eq!(
        decrypted(&read),
        vec![("m2".to_string(), b"second".to_vec())]
    );
    assert!(saves_state(&read), "{read:?}");
    assert!(
        matches!(&read[..], [Action::KeepOpened { message_id: kept, .. }, Action::PersistAck { message_id, .. }, ..]
            if kept == "m2" && message_id == "m2"),
        "the resumed read keeps the message and its ACK before the other effects: {read:?}"
    );
    assert!(matches!(
        bob.ack_is_processed("m2"),
        crate::orchestration::AckCheckResult::InCache
    ));
    // The platform's view of the counts is the lifecycle's. Mutation: `reorder_stats`
    // returns the default.
    assert!(bob.reorder_stats().decrypted > 0);

    let dup = bob.handle_event(IncomingEvent::AckDbResult {
        message_id: "m3".to_string(),
        is_processed: true,
    });
    assert!(
        dup.iter()
            .any(|a| matches!(a, Action::DuplicateDropped { message_id, recorded: true } if message_id == "m3"))
    );
    assert!(!saves_state(&dup), "{dup:?}");
    assert!(
        !dup.iter().any(|a| matches!(a, Action::PersistAck { .. })),
        "a durable duplicate must not be persisted again: {dup:?}"
    );
}

/// A message that opens nothing yet and one nobody here can read change nothing of the
/// coordination state, so neither asks for a save of it: a save costs a keychain write per
/// message. Mutation: `decision_mutates_coordination_state` answers always; the open in flight
/// goes back into the state.
#[test]
fn a_message_not_read_here_does_not_save_the_coordination_state() {
    let ((mut alice, alice_id), (mut bob, bob_id)) = named_pair();
    let server = trusting_server(&mut bob);
    let saves_state = |actions: &[Action]| {
        actions.iter().any(|a| {
            matches!(
                a,
                Action::SaveToSecureStore {
                    slot: SecureStoreSlot::OrchestratorState,
                    ..
                }
            )
        })
    };

    let (x3dh, kyber) = bundle_of(&mut bob, true);
    alice
        .init_session_with_bundle(&bob_id, x3dh, kyber, false)
        .unwrap();
    let opener = alice.encrypt_text_for(&bob_id, b"hello").unwrap();
    let before = bob.export_orchestrator_state_cfe().unwrap();
    let asked = deliver_sealed(
        &mut bob,
        &alice_id,
        certificate(&server, &alice),
        "m0",
        opener,
    );
    assert!(
        matches!(&asked[..], [Action::OpenReceiving { .. }]),
        "{asked:?}"
    );
    assert!(bob.export_orchestrator_state_cfe().unwrap() == before);

    let read = bob.open_receiving(&alice_id);
    assert!(read.opened_device.is_some());
    let reply = bob.encrypt_text_for(&alice_id, b"hi").unwrap();
    alice.decrypt_text_for(&bob_id, &reply).unwrap();
    bob.forget_contact_state(&alice_id);

    let lost = alice.encrypt_text_for(&bob_id, b"lost").unwrap();
    let before = bob.export_orchestrator_state_cfe().unwrap();
    let answer = receive(&mut bob, &alice, &alice_id, &server, "m1", lost);
    assert!(reports_unreadable(&answer), "{answer:?}");
    assert!(!saves_state(&answer), "{answer:?}");
    assert!(bob.export_orchestrator_state_cfe().unwrap() == before);
}

/// Retiring saves the record, which now holds the retired state; with no current state there
/// is nothing to save. Mutation: `retire_session` answers with nothing.
#[test]
fn retiring_a_session_saves_its_record() {
    let (mut alice, mut bob) = (device("alice"), device("bob"));
    open(&mut alice, &mut bob, false);
    let actions = alice.retire_session("bob");
    assert_eq!(actions.len(), 1);
    assert!(saves_the_record(&actions, "bob"));
    let Action::SaveToSecureStore { data, .. } = &actions[0] else {
        unreachable!()
    };
    assert_eq!(
        data.expose(),
        alice.export_session_cfe("bob").unwrap().as_slice()
    );
    assert!(alice.retire_session("nobody").is_empty());
}

/// The ack the platform persists, once. Mutation: `ack_mark_processed` answers with nothing.
#[test]
fn a_processed_message_is_persisted_once() {
    let mut o = device("alice");
    let first = o.ack_mark_processed("m1");
    assert!(matches!(&first[..], [Action::PersistAck { message_id, .. }] if message_id == "m1"));
    assert!(o.ack_mark_processed("m1").is_empty());
}

/// The one-time prekeys come back after a restart as they were: the same keys and the same
/// next id, so a first message that names one still opens. Mutation: `export_otpks_cfe`
/// returns a constant; `import_otpks_cfe` imports nothing.
#[test]
fn one_time_prekeys_survive_a_restart() {
    let mut alice = device("alice");
    alice.generate_otpks(3).unwrap();
    let keys = alice.export_private_keys_cfe().unwrap();
    let otpks = alice.export_otpks_cfe().unwrap();

    let decoded = crate::cfe::decode_as::<crate::cfe::CfePrivateKeysV1>(
        &keys,
        crate::cfe::CfeMessageType::PrivateKeys,
    )
    .unwrap();
    let mut restored = Orchestrator::new(
        ClassicClient::<ClassicSuiteProvider>::from_private_keys_cfe(decoded).unwrap(),
        "alice".to_string(),
    );
    let fresh = restored.otpk_count();
    restored.import_otpks_cfe(&otpks).unwrap();
    assert_eq!(restored.otpk_count(), alice.otpk_count());
    assert_ne!(restored.otpk_count(), fresh);
    // The export walks a map, so the records come in no fixed order: compare them by id.
    let bundle = |bytes: &[u8]| {
        let mut b = crate::cfe::decode_as::<crate::cfe::CfeOtpkBundleV1>(
            bytes,
            crate::cfe::CfeMessageType::OtpkBundle,
        )
        .unwrap();
        b.records.sort_by_key(|r| r.id);
        b
    };
    let (before, after) = (
        bundle(&otpks),
        bundle(&restored.export_otpks_cfe().unwrap()),
    );
    assert_eq!(before.records.len(), 3);
    assert_eq!(after.records, before.records);
    assert_eq!(after.next_id, before.next_id);
}

/// The counts the platform tops the server up by. Mutation: `otpk_count`,
/// `prune_otpks_below` or `prekeys_available` returns a constant.
#[test]
fn the_prekey_counts_follow_the_keys() {
    let mut o = device("alice");
    let base = o.otpk_count();
    let generated = o.generate_otpks(4).unwrap();
    assert_eq!(generated.len(), 4);
    let snapshot = |o: &Orchestrator| {
        let bytes = crate::crypto::SecretBytes::new(o.export_otpks_cfe().unwrap());
        crate::cfe::decode_as::<crate::cfe::CfeOtpkBundleV1>(
            bytes.expose(),
            crate::cfe::CfeMessageType::OtpkBundle,
        )
        .unwrap()
    };
    let before = snapshot(&o);
    assert_eq!(o.otpk_count(), base + 4);
    let cutoff = generated[2].0;
    assert_eq!(o.prune_otpks_below(cutoff), base + 2);
    assert_eq!(o.otpk_count(), 2);
    assert_eq!(o.prune_otpks_below(cutoff), 0);
    let after = snapshot(&o);
    let mut kept: Vec<_> = after
        .records
        .iter()
        .map(|r| (r.id, r.pub_key.as_ref()))
        .collect();
    kept.sort_by_key(|&(id, _)| id);
    assert_eq!(
        kept,
        vec![
            (cutoff, generated[2].1.as_slice()),
            (generated[3].0, generated[3].1.as_slice())
        ]
    );
    assert_eq!(
        after.next_id, before.next_id,
        "pruning must not rewind the ID cursor"
    );
    assert_eq!(o.generate_otpks(1).unwrap()[0].0, before.next_id);

    assert_eq!(o.prekeys_available(), 1, "the current SPK alone");
    o.rotate_spk().unwrap();
    assert_eq!(o.prekeys_available(), 2, "the old SPK is kept");
}

/// A rotation that did not upload is rolled back: the SPK served stays the old one and there
/// is nothing left to commit. Mutation: `rollback_kyber_spk_rotation` does nothing.
#[test]
fn a_rolled_back_kyber_rotation_leaves_the_old_spk() {
    let mut o = device("alice");
    let served = o.current_kyber_spk_upload().unwrap().unwrap().key_id;
    let pending = o.begin_kyber_spk_rotation().unwrap();
    assert_ne!(pending.key_id, served);
    assert_eq!(
        o.current_kyber_spk_upload().unwrap().unwrap().key_id,
        served,
        "begin must not publish the pending key"
    );
    let repeated = o.begin_kyber_spk_rotation().unwrap();
    assert_eq!(
        repeated.key_id, pending.key_id,
        "begin reuses a pending key"
    );
    assert_eq!(repeated.public_key, pending.public_key);
    o.rollback_kyber_spk_rotation();
    assert!(!o.commit_kyber_spk_rotation(), "nothing pending");
    assert_eq!(
        o.current_kyber_spk_upload().unwrap().unwrap().key_id,
        served
    );

    let next = o.begin_kyber_spk_rotation().unwrap();
    assert!(
        next.key_id > pending.key_id,
        "rollback does not reuse an ID"
    );
    assert!(o.commit_kyber_spk_rotation());
    assert!(
        !o.commit_kyber_spk_rotation(),
        "commit consumes the pending key"
    );
    let current = o.current_kyber_spk_upload().unwrap().unwrap();
    assert_eq!(current.key_id, next.key_id);
    assert_eq!(current.public_key, next.public_key);
    assert_eq!(current.created_at, next.created_at);
}

/// A history transfer names the Kyber prekey the device serves now. Mutation: the
/// orchestrator's `current_kyber_key_id` → `Ok(1)`.
#[test]
fn a_history_transfer_names_the_kyber_prekey_served_now() {
    use crate::history::session::DeviceKeys;
    let mut o = device("alice");
    let pending = o.begin_kyber_spk_rotation().unwrap();
    assert!(o.commit_kyber_spk_rotation());
    assert_ne!(pending.key_id, 1, "a rotated id, not the first");
    assert_eq!(DeviceKeys::current_kyber_key_id(&o), Ok(pending.key_id));
}

/// What `rotate_spk` returns is what the bundle now serves, signed over the X3DH message.
/// Mutation: `rotate_spk` returns a constant.
#[test]
fn a_rotated_spk_is_the_one_the_bundle_serves() {
    let mut o = device("alice");
    let old = o.get_registration_bundle_fields().unwrap();
    let (id, public, signature) = o.rotate_spk().unwrap();
    let bundle = o.get_registration_bundle_fields().unwrap();
    assert_ne!(public, old.signed_prekey_public);
    assert_eq!(public, bundle.signed_prekey_public);
    assert_eq!(signature, bundle.signature);
    assert_eq!(
        Some(id),
        o.lifecycle.client.key_manager().current_signed_prekey_id()
    );
    assert!(id > 1, "a new id, not the first");
}

/// The hybrid prekey signature verifies under this device's hybrid key, and an imported
/// hybrid key replaces it. Mutation: `sign_hybrid_prekey` returns a constant;
/// `import_hybrid_signature_private_key` imports nothing.
#[test]
fn the_hybrid_key_signs_prekeys_and_an_imported_one_replaces_it() {
    use crate::crypto::suites::hybrid::HybridSuiteProvider;
    let mut o = Orchestrator::new(
        ClassicClient::<ClassicSuiteProvider>::new().unwrap(),
        "alice".into(),
    );
    assert!(o.hybrid_signature_public_key().is_none());
    let prekey = [0x5a; 32];
    let sig = o.sign_hybrid_prekey(0x01, &prekey).unwrap();
    let public = o.hybrid_signature_public_key().unwrap();
    let message = Orchestrator::build_x3dh_sign_message(0x01, &prekey);
    assert!(HybridSuiteProvider::verify(&public, &message, &sig).is_ok());

    let replacement = crate::crypto::SecretBytes::new(another_hybrid_key());
    let expected = HybridSuiteProvider::from_signature_private_to_public(&replacement).unwrap();
    o.import_hybrid_signature_private_key(replacement.expose().to_vec())
        .unwrap();
    assert_ne!(expected, public);
    assert_eq!(o.hybrid_signature_public_key().as_ref(), Some(&expected));
    assert!(
        o.import_hybrid_signature_private_key(vec![0; 1]).is_err(),
        "malformed import must be refused"
    );
    assert_eq!(o.hybrid_signature_public_key().as_ref(), Some(&expected));
    let sig = o.sign_hybrid_prekey(0x01, &prekey).unwrap();
    assert!(
        HybridSuiteProvider::verify(&expected, &message, &sig).is_ok(),
        "signing must use the imported key"
    );
}

/// Ten minutes between sweeps after the first; the timer tests count from the constant.
/// Mutation: any change to the product.
#[test]
fn the_gc_sweep_runs_every_ten_minutes() {
    assert_eq!(GC_SWEEP_INTERVAL_MS, 600_000);
}

/// Both public paths produce the same canonical message. Mutation: return a constant.
#[test]
fn the_x3dh_sign_message_preserves_the_key_manager_api() {
    assert_eq!(
        Orchestrator::build_x3dh_sign_message(0x01, &[7; 32]),
        KeyManager::<ClassicSuiteProvider>::build_x3dh_sign_message(0x01, &[7; 32])
    );
}

/// The keys a device shows for linking, as the platform would pass them.
fn link_keys(o: &Orchestrator) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let bundle = o.get_registration_bundle_fields().unwrap();
    let hybrid = o.hybrid_signature_public_key().unwrap();
    let bind = Orchestrator::build_hybrid_identity_bind_message(&hybrid);
    let binding = o.sign_with_device_key(&bind).unwrap();
    (
        bundle.identity_public,
        bundle.verifying_key,
        hybrid,
        binding,
    )
}

/// Linking through the orchestrator: the old device vouches for the new one, and a third
/// device that trusts the old one finds the new one vouched for. The new device's answer to
/// the QR secret is the proof over its own keys. Mutation: `issue_device_certificate`,
/// `device_link_key_proof` or `judge_peer_devices` returns a constant.
#[test]
fn a_linked_device_is_vouched_for_by_the_device_that_linked_it() {
    use crate::crypto::device_certificate::{
        CertError, DeviceCertificate, DeviceKeys, DeviceVerdict, LinkEvidence, OfferedDevice,
        link_key_proof,
    };
    use crate::orchestration::clock::MockClock;

    let issued_at_ms = 1_700_000_123_456;
    let mut old = Orchestrator::new_with_clock(
        ClassicClient::<ClassicSuiteProvider>::new().unwrap(),
        "old".into(),
        Arc::new(MockClock::new(issued_at_ms)),
    );
    let (new, carol) = (device("new"), device("carol"));
    let (identity, verifying, hybrid, binding) = link_keys(&new);
    let subject = DeviceKeys {
        identity_public: &identity,
        verifying_key: &verifying,
        hybrid_public: &hybrid,
        hybrid_binding: &binding,
    };

    let secret = [3u8; 32];
    let proof = new.device_link_key_proof(&secret).unwrap();
    assert_eq!(proof, link_key_proof(&secret, &identity, &hybrid).unwrap());
    let evidence = LinkEvidence::QrSecret {
        secret: &secret,
        proof: &proof,
    };
    assert_eq!(
        old.device_link_key_proof(&secret),
        Err(CertError::KeysMalformed)
    );
    assert_eq!(
        old.issue_device_certificate(&subject, &evidence),
        Err(CertError::SigningFailed)
    );
    old.ensure_hybrid_signature_key().unwrap();

    let wrong_evidence = LinkEvidence::QrSecret {
        secret: &[4u8; 32],
        proof: &proof,
    };
    assert_eq!(
        old.issue_device_certificate(&subject, &wrong_evidence),
        Err(CertError::EvidenceMismatch)
    );
    let certificate = old.issue_device_certificate(&subject, &evidence).unwrap();
    assert_eq!(
        DeviceCertificate::decode(&certificate).unwrap().issued_at,
        issued_at_ms / 1_000,
        "the certificate uses the orchestrator's clock in seconds"
    );

    let (o_identity, o_verifying, o_hybrid, o_binding) = link_keys(&old);
    let old_id = crate::device_id::derive_device_id(&o_identity);
    let new_id = crate::device_id::derive_device_id(&identity);
    let offered = [
        OfferedDevice {
            device_id: &old_id,
            keys: DeviceKeys {
                identity_public: &o_identity,
                verifying_key: &o_verifying,
                hybrid_public: &o_hybrid,
                hybrid_binding: &o_binding,
            },
            certificate: None,
        },
        OfferedDevice {
            device_id: &new_id,
            keys: subject,
            certificate: Some(&certificate),
        },
    ];
    let verdicts = carol.judge_peer_devices(std::slice::from_ref(&old_id), &offered);
    assert_eq!(verdicts.len(), 2, "{verdicts:?}");
    assert_eq!(verdicts[1], DeviceVerdict::Vouched { by: old_id.clone() });
}

/// A delegation counts only when a root this build trusts signed it. Mutation:
/// `admit_server_delegations` returns a constant.
#[test]
fn only_delegations_a_trusted_root_signed_are_admitted() {
    use crate::crypto::server_trust::{Purpose, ServerKeyRing, issue_delegation};
    use crate::crypto::suites::hybrid::hybrid_signature_keypair_from_seeds;
    let (root_sk, root_pk) = hybrid_signature_keypair_from_seeds(&[1; 32], &[2; 32]);
    let (_, server_pk) = hybrid_signature_keypair_from_seeds(&[10; 32], &[11; 32]);
    let mut o = device("alice");
    o.server_trust.ring = ServerKeyRing::new(vec![root_pk]);
    let now = o.clock.now_secs() as i64;
    let good = issue_delegation(
        &root_sk,
        Purpose::SenderCert,
        now - 60,
        now + 86_400,
        &server_pk,
    )
    .unwrap()
    .encode();
    assert_eq!(o.admit_server_delegations(vec![vec![0; 8]]), 0);
    assert_eq!(o.admit_server_delegations(vec![good, vec![0; 8]]), 1);
}
