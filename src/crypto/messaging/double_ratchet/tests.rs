use super::PqRatchetWireField;
use super::{
    AD_VERSION_HEADER, AD_VERSION_LEGACY, DoubleRatchetSession, EncryptedRatchetMessage, SuiteID,
};
use crate::crypto::handshake::x3dh::X3DHProtocol;
use crate::crypto::keys::build_prologue;
use crate::crypto::provider::CryptoProvider;
use crate::crypto::suites::classic::ClassicSuiteProvider;
use crate::limits;
use crate::utils::time::NOW;

// ── Shared test helper ────────────────────────────────────────────────────
//
// Returns the classic key bundle for "Bob" and the matching private keys.
// Used by every AD-identity test to avoid repeating boilerplate setup.
#[allow(clippy::type_complexity)]
fn make_bob_bundle() -> (
    crate::crypto::handshake::x3dh::X3DHPublicKeyBundle,
    <ClassicSuiteProvider as CryptoProvider>::KemPrivateKey, // bob identity priv
    <ClassicSuiteProvider as CryptoProvider>::KemPrivateKey, // bob SPK priv
    <ClassicSuiteProvider as CryptoProvider>::KemPublicKey,  // bob identity pub
) {
    use crate::crypto::handshake::x3dh::X3DHPublicKeyBundle;

    let (bob_priv, bob_pub) = ClassicSuiteProvider::generate_kem_keys().unwrap();
    let (bob_spk_priv, bob_spk_pub) = ClassicSuiteProvider::generate_kem_keys().unwrap();
    let (bob_sk, bob_vk) = ClassicSuiteProvider::generate_signature_keys().unwrap();
    let bob_sig = {
        let mut msg = build_prologue(SuiteID::CLASSIC);
        msg.extend_from_slice(bob_spk_pub.as_ref());
        ClassicSuiteProvider::sign(&bob_sk, &msg).unwrap()
    };
    let bundle = X3DHPublicKeyBundle {
        identity_public: bob_pub.clone(),
        signed_prekey_public: bob_spk_pub,
        signature: bob_sig,
        verifying_key: bob_vk,
        suite_id: SuiteID::CLASSIC,
        one_time_prekey_public: None,
        one_time_prekey_id: None,
        spk_uploaded_at: 0,
        spk_rotation_epoch: 0,
        kyber_spk_uploaded_at: 0,
        kyber_spk_rotation_epoch: 0,
    };
    (bundle, bob_priv, bob_spk_priv, bob_pub)
}

#[test]
fn test_alice_bob_full_exchange() {
    use crate::crypto::handshake::x3dh::X3DHPublicKeyBundle;

    // Setup: Alice and Bob both have identity keys
    let (alice_identity_priv, alice_identity_pub) =
        ClassicSuiteProvider::generate_kem_keys().unwrap();
    let (bob_identity_priv, bob_identity_pub) = ClassicSuiteProvider::generate_kem_keys().unwrap();

    // Bob generates his registration keys
    let (bob_signed_prekey_priv, bob_signed_prekey_pub) =
        ClassicSuiteProvider::generate_kem_keys().unwrap();
    let (bob_signing_key, bob_verifying_key) =
        ClassicSuiteProvider::generate_signature_keys().unwrap();
    let bob_signature = {
        let prologue = build_prologue(SuiteID::CLASSIC);
        let mut msg = prologue;
        msg.extend_from_slice(bob_signed_prekey_pub.as_ref());
        ClassicSuiteProvider::sign(&bob_signing_key, &msg).unwrap()
    };

    // Bob's public bundle (what Alice gets from server)
    let bob_bundle = X3DHPublicKeyBundle {
        identity_public: bob_identity_pub.clone(),
        signed_prekey_public: bob_signed_prekey_pub.clone(),
        signature: bob_signature,
        verifying_key: bob_verifying_key,
        suite_id: SuiteID::CLASSIC,
        one_time_prekey_public: None,
        one_time_prekey_id: None,
        spk_uploaded_at: 0,
        spk_rotation_epoch: 0,
        kyber_spk_uploaded_at: 0,
        kyber_spk_rotation_epoch: 0,
    };

    // Alice performs X3DH as initiator
    let (root_key_alice, initiator_state) =
        X3DHProtocol::<ClassicSuiteProvider>::perform_as_initiator(
            &alice_identity_priv,
            &bob_bundle,
            None,
        )
        .unwrap();

    // Alice creates session
    let mut alice_session = DoubleRatchetSession::<ClassicSuiteProvider>::new_initiator_session(
        &root_key_alice,
        initiator_state,
        &bob_identity_pub,
        "bob".to_string(),
        "alice".to_string(),
        SuiteID::CLASSIC,
        NOW,
    )
    .unwrap();

    // Alice sends first message
    let plaintext1 = b"Hello Bob!";
    let encrypted1 = alice_session.encrypt(plaintext1, NOW).unwrap();

    // Bob extracts Alice's ephemeral public from first message
    // and performs X3DH as responder
    let alice_ephemeral_pub =
        ClassicSuiteProvider::kem_public_key_from_bytes(encrypted1.dh_public_key.to_vec());

    let root_key_bob = X3DHProtocol::<ClassicSuiteProvider>::perform_as_responder(
        &bob_identity_priv,
        &bob_signed_prekey_priv,
        &alice_identity_pub,
        &alice_ephemeral_pub,
        None,
        None,
    )
    .unwrap();

    // Bob creates session from first message
    // ⚠️ ВАЖНО: new_responder_session теперь возвращает (session, plaintext)
    let (mut bob_session, decrypted1) =
        DoubleRatchetSession::<ClassicSuiteProvider>::new_responder_session(
            &root_key_bob,
            &bob_identity_priv,
            &encrypted1,
            "alice".to_string(),
            "bob".to_string(),
            NOW,
        )
        .unwrap();

    // Verify first message was decrypted correctly
    assert_eq!(decrypted1, plaintext1);

    // Bob replies
    let plaintext2 = b"Hi Alice!";
    let encrypted2 = bob_session.encrypt(plaintext2, NOW).unwrap();

    // Alice decrypts Bob's reply
    let decrypted2 = alice_session.decrypt(&encrypted2, NOW).unwrap();
    assert_eq!(decrypted2, plaintext2);
}

#[test]
fn test_out_of_order_messages() {
    use crate::crypto::handshake::x3dh::X3DHPublicKeyBundle;

    // Setup session (simplified)
    let (alice_identity_priv, alice_identity_pub) =
        ClassicSuiteProvider::generate_kem_keys().unwrap();
    let (bob_identity_priv, bob_identity_pub) = ClassicSuiteProvider::generate_kem_keys().unwrap();

    // Bob generates his registration keys
    let (bob_signed_prekey_priv, bob_signed_prekey_pub) =
        ClassicSuiteProvider::generate_kem_keys().unwrap();
    let (bob_signing_key, bob_verifying_key) =
        ClassicSuiteProvider::generate_signature_keys().unwrap();
    let bob_signature = {
        let prologue = build_prologue(SuiteID::CLASSIC);
        let mut msg = prologue;
        msg.extend_from_slice(bob_signed_prekey_pub.as_ref());
        ClassicSuiteProvider::sign(&bob_signing_key, &msg).unwrap()
    };

    let bob_bundle = X3DHPublicKeyBundle {
        identity_public: bob_identity_pub.clone(),
        signed_prekey_public: bob_signed_prekey_pub.clone(),
        signature: bob_signature,
        verifying_key: bob_verifying_key,
        suite_id: SuiteID::CLASSIC,
        one_time_prekey_public: None,
        one_time_prekey_id: None,
        spk_uploaded_at: 0,
        spk_rotation_epoch: 0,
        kyber_spk_uploaded_at: 0,
        kyber_spk_rotation_epoch: 0,
    };

    let (root_key, initiator_state) = X3DHProtocol::<ClassicSuiteProvider>::perform_as_initiator(
        &alice_identity_priv,
        &bob_bundle,
        None,
    )
    .unwrap();

    let mut alice = DoubleRatchetSession::<ClassicSuiteProvider>::new_initiator_session(
        &root_key,
        initiator_state,
        &bob_identity_pub,
        "bob".to_string(),
        "alice".to_string(),
        SuiteID::CLASSIC,
        NOW,
    )
    .unwrap();

    // Alice sends 3 messages
    let msg1 = alice.encrypt(b"Message 1", NOW).unwrap();
    let msg2 = alice.encrypt(b"Message 2", NOW).unwrap();
    let msg3 = alice.encrypt(b"Message 3", NOW).unwrap();

    // Bob receives messages out of order: 1, 3, 2
    let alice_ephemeral_pub =
        ClassicSuiteProvider::kem_public_key_from_bytes(msg1.dh_public_key.to_vec());

    let root_key_bob = X3DHProtocol::<ClassicSuiteProvider>::perform_as_responder(
        &bob_identity_priv,
        &bob_signed_prekey_priv,
        &alice_identity_pub,
        &alice_ephemeral_pub,
        None,
        None,
    )
    .unwrap();

    // ⚠️ ВАЖНО: new_responder_session теперь возвращает (session, plaintext первого сообщения)
    let (mut bob, dec1) = DoubleRatchetSession::<ClassicSuiteProvider>::new_responder_session(
        &root_key_bob,
        &bob_identity_priv,
        &msg1,
        "alice".to_string(),
        "bob".to_string(),
        NOW,
    )
    .unwrap();

    // Verify first message was decrypted
    assert_eq!(dec1, b"Message 1");

    // Receive msg3 before msg2 - should work with skipped keys
    let dec3 = bob.decrypt(&msg3, NOW).unwrap();
    assert_eq!(dec3, b"Message 3");

    // Now receive msg2 - should use skipped key
    let dec2 = bob.decrypt(&msg2, NOW).unwrap();
    assert_eq!(dec2, b"Message 2");
}

/// Verify that decrypt() rolls back session state on AEAD failure,
/// allowing subsequent valid messages to still be decrypted.
#[test]
fn test_decrypt_rollback_on_failure() {
    use crate::crypto::handshake::x3dh::X3DHPublicKeyBundle;

    let (alice_priv, alice_pub) = ClassicSuiteProvider::generate_kem_keys().unwrap();
    let (bob_priv, bob_pub) = ClassicSuiteProvider::generate_kem_keys().unwrap();

    let (bob_spk_priv, bob_spk_pub) = ClassicSuiteProvider::generate_kem_keys().unwrap();
    let (bob_signing, bob_verifying) = ClassicSuiteProvider::generate_signature_keys().unwrap();
    let bob_sig = {
        let prologue = build_prologue(SuiteID::CLASSIC);
        let mut msg = prologue;
        msg.extend_from_slice(bob_spk_pub.as_ref());
        ClassicSuiteProvider::sign(&bob_signing, &msg).unwrap()
    };

    let bob_bundle = X3DHPublicKeyBundle {
        identity_public: bob_pub.clone(),
        signed_prekey_public: bob_spk_pub.clone(),
        signature: bob_sig,
        verifying_key: bob_verifying,
        suite_id: SuiteID::CLASSIC,
        one_time_prekey_public: None,
        one_time_prekey_id: None,
        spk_uploaded_at: 0,
        spk_rotation_epoch: 0,
        kyber_spk_uploaded_at: 0,
        kyber_spk_rotation_epoch: 0,
    };

    let (rk_alice, init_state) =
        X3DHProtocol::<ClassicSuiteProvider>::perform_as_initiator(&alice_priv, &bob_bundle, None)
            .unwrap();

    let mut alice = DoubleRatchetSession::<ClassicSuiteProvider>::new_initiator_session(
        &rk_alice,
        init_state,
        &bob_pub,
        "bob".to_string(),
        "alice".to_string(),
        SuiteID::CLASSIC,
        NOW,
    )
    .unwrap();

    let msg0 = alice.encrypt(b"Init", NOW).unwrap();

    let alice_eph = ClassicSuiteProvider::kem_public_key_from_bytes(msg0.dh_public_key.to_vec());
    let rk_bob = X3DHProtocol::<ClassicSuiteProvider>::perform_as_responder(
        &bob_priv,
        &bob_spk_priv,
        &alice_pub,
        &alice_eph,
        None,
        None,
    )
    .unwrap();

    let (mut bob, _) = DoubleRatchetSession::<ClassicSuiteProvider>::new_responder_session(
        &rk_bob,
        &bob_priv,
        &msg0,
        "alice".to_string(),
        "bob".to_string(),
        NOW,
    )
    .unwrap();

    // Bob sends a valid reply
    let reply = bob.encrypt(b"Real reply", NOW).unwrap();

    // Craft a corrupted message with Bob's DH key but garbage ciphertext.
    // This triggers a DH ratchet in Alice (new remote DH key) + AEAD failure.
    let mut corrupt = reply.clone();
    corrupt.ciphertext = vec![0xDE; corrupt.ciphertext.len()];

    // Alice tries to decrypt the corrupted message — should fail
    assert!(alice.decrypt(&corrupt, NOW).is_err());

    // Alice decrypts the REAL reply — should succeed because state was rolled back
    let dec = alice.decrypt(&reply, NOW).unwrap();
    assert_eq!(dec, b"Real reply");
}

#[test]
fn test_max_message_jump_dos_guard() {
    // Verify that a message with a forward jump exceeding max_message_jump is
    // rejected immediately — before any HKDF work is done — preventing CPU DoS.
    use crate::crypto::handshake::x3dh::{X3DHProtocol, X3DHPublicKeyBundle};
    use crate::crypto::keys::build_prologue;

    let (alice_priv, alice_pub) = ClassicSuiteProvider::generate_kem_keys().unwrap();
    let (bob_priv, bob_pub) = ClassicSuiteProvider::generate_kem_keys().unwrap();
    let (bob_spk_priv, bob_spk_pub) = ClassicSuiteProvider::generate_kem_keys().unwrap();
    let (bob_sk, bob_vk) = ClassicSuiteProvider::generate_signature_keys().unwrap();
    let sig = {
        let mut msg = build_prologue(SuiteID::CLASSIC);
        msg.extend_from_slice(bob_spk_pub.as_ref());
        ClassicSuiteProvider::sign(&bob_sk, &msg).unwrap()
    };
    let bundle = X3DHPublicKeyBundle {
        identity_public: bob_pub.clone(),
        signed_prekey_public: bob_spk_pub,
        signature: sig,
        verifying_key: bob_vk,
        suite_id: SuiteID::CLASSIC,
        one_time_prekey_public: None,
        one_time_prekey_id: None,
        spk_uploaded_at: 0,
        spk_rotation_epoch: 0,
        kyber_spk_uploaded_at: 0,
        kyber_spk_rotation_epoch: 0,
    };

    let (rk, init_state) =
        X3DHProtocol::<ClassicSuiteProvider>::perform_as_initiator(&alice_priv, &bundle, None)
            .unwrap();
    let mut alice = DoubleRatchetSession::<ClassicSuiteProvider>::new_initiator_session(
        &rk,
        init_state,
        &bob_pub,
        "bob".to_string(),
        "alice".to_string(),
        SuiteID::CLASSIC,
        NOW,
    )
    .unwrap();

    let msg0 = alice.encrypt(b"Hi", NOW).unwrap();
    let alice_eph = ClassicSuiteProvider::kem_public_key_from_bytes(msg0.dh_public_key.to_vec());
    let rk_bob = X3DHProtocol::<ClassicSuiteProvider>::perform_as_responder(
        &bob_priv,
        &bob_spk_priv,
        &alice_pub,
        &alice_eph,
        None,
        None,
    )
    .unwrap();
    let (mut bob, _) = DoubleRatchetSession::<ClassicSuiteProvider>::new_responder_session(
        &rk_bob,
        &bob_priv,
        &msg0,
        "alice".to_string(),
        "bob".to_string(),
        NOW,
    )
    .unwrap();

    // Alice sends one message normally so Bob has a receiving chain set up.
    let legit = alice.encrypt(b"legitimate", NOW).unwrap();

    // Craft a message with msg_num strictly beyond receiving_chain_length + max_jump.
    let max_jump = limits::MAX_MESSAGE_JUMP;
    let mut malicious = legit.clone();
    // Use max_jump * 2 to ensure we're well beyond the guard threshold
    // regardless of Bob's current receiving_chain_length.
    malicious.message_number = max_jump * 2;

    let err = bob.decrypt(&malicious, NOW);
    assert!(err.is_err(), "Expected DoS guard to reject large jump");
    let msg = err.unwrap_err();
    assert!(msg.contains("jump"), "Error should mention jump: {}", msg);

    // Bob's state must still be intact — legitimate message decrypts fine.
    let dec = bob.decrypt(&legit, NOW).unwrap();
    assert_eq!(dec, b"legitimate");
}

#[test]
fn test_cleanup_on_deserialize() {
    // After deserializing a session, stale skipped-message keys must be evicted
    // before the first real decrypt call, not only after 100 messages.
    use crate::crypto::handshake::x3dh::{X3DHProtocol, X3DHPublicKeyBundle};
    use crate::crypto::keys::build_prologue;

    let (alice_priv, alice_pub) = ClassicSuiteProvider::generate_kem_keys().unwrap();
    let (bob_priv, bob_pub) = ClassicSuiteProvider::generate_kem_keys().unwrap();
    let (bob_spk_priv, bob_spk_pub) = ClassicSuiteProvider::generate_kem_keys().unwrap();
    let (bob_sk, bob_vk) = ClassicSuiteProvider::generate_signature_keys().unwrap();
    let sig = {
        let mut msg = build_prologue(SuiteID::CLASSIC);
        msg.extend_from_slice(bob_spk_pub.as_ref());
        ClassicSuiteProvider::sign(&bob_sk, &msg).unwrap()
    };
    let bundle = X3DHPublicKeyBundle {
        identity_public: bob_pub.clone(),
        signed_prekey_public: bob_spk_pub,
        signature: sig,
        verifying_key: bob_vk,
        suite_id: SuiteID::CLASSIC,
        one_time_prekey_public: None,
        one_time_prekey_id: None,
        spk_uploaded_at: 0,
        spk_rotation_epoch: 0,
        kyber_spk_uploaded_at: 0,
        kyber_spk_rotation_epoch: 0,
    };

    let (rk, init_state) =
        X3DHProtocol::<ClassicSuiteProvider>::perform_as_initiator(&alice_priv, &bundle, None)
            .unwrap();
    let mut alice = DoubleRatchetSession::<ClassicSuiteProvider>::new_initiator_session(
        &rk,
        init_state,
        &bob_pub,
        "bob".to_string(),
        "alice".to_string(),
        SuiteID::CLASSIC,
        NOW,
    )
    .unwrap();

    let msg0 = alice.encrypt(b"Hi", NOW).unwrap();
    let alice_eph = ClassicSuiteProvider::kem_public_key_from_bytes(msg0.dh_public_key.to_vec());
    let rk_bob = X3DHProtocol::<ClassicSuiteProvider>::perform_as_responder(
        &bob_priv,
        &bob_spk_priv,
        &alice_pub,
        &alice_eph,
        None,
        None,
    )
    .unwrap();
    let (mut bob, _) = DoubleRatchetSession::<ClassicSuiteProvider>::new_responder_session(
        &rk_bob,
        &bob_priv,
        &msg0,
        "alice".to_string(),
        "bob".to_string(),
        NOW,
    )
    .unwrap();

    // Alice sends 3 messages; Bob only receives the 3rd → 2 skipped keys stored.
    let _m1 = alice.encrypt(b"skipped 1", NOW).unwrap();
    let _m2 = alice.encrypt(b"skipped 2", NOW).unwrap();
    let m3 = alice.encrypt(b"received 3", NOW).unwrap();
    bob.decrypt(&m3, NOW).unwrap();

    let skipped_before = bob.skipped_keys.len();
    assert_eq!(
        skipped_before, 2,
        "Expected 2 skipped keys before serialize"
    );

    // Serialize Bob's session and give skipped keys an ancient timestamp.
    let mut snap = bob.to_record().unwrap();
    for entry in &mut snap.skipped {
        entry.timestamp = 0; // epoch → older than any max_age
    }

    // Deserialize — cleanup should run automatically on restore.
    let bob2 = DoubleRatchetSession::<ClassicSuiteProvider>::from_record(snap, NOW).unwrap();
    assert_eq!(
        bob2.skipped_keys.len(),
        0,
        "Stale skipped keys must be evicted on from_record"
    );
}

// ══════════════════════════════════════════════════════════════════════════
// AD-Identity tests
//
// These tests cover the exact bug where CryptoManager.cryptoLocalUserId
// returned a 32-char device-hash instead of the 36-char server UUID.
// Double Ratchet AD is:
//   ENCRYPT: AD_VERSION || local_user_id || contact_id || session_id || dh_pub || msg_num
//   DECRYPT: AD_VERSION || contact_id   || local_user_id || …  (roles swapped — intentional)
// Both fields MUST use the same identity space (server UUIDs) on both sides.
// ══════════════════════════════════════════════════════════════════════════

/// Regression test: full two-party exchange using production-format server UUIDs
/// (36-char with dashes).  This is the fixed behavior and must succeed.
#[test]
fn test_ad_symmetric_with_realistic_uuid_ids() {
    let (alice_priv, alice_pub) = ClassicSuiteProvider::generate_kem_keys().unwrap();
    let (bundle, bob_priv, bob_spk_priv, bob_pub) = make_bob_bundle();

    // Production-format server UUIDs — same length and format on both sides.
    let alice_uuid = "14f28d31-2dab-44aa-a123-456789abcdef";
    let bob_uuid = "81f02199-8374-48f8-8a5f-549434ccc53f";

    let (rk_alice, init_state) =
        X3DHProtocol::<ClassicSuiteProvider>::perform_as_initiator(&alice_priv, &bundle, None)
            .unwrap();

    let mut alice = DoubleRatchetSession::<ClassicSuiteProvider>::new_initiator_session(
        &rk_alice,
        init_state,
        &bob_pub,
        bob_uuid.to_string(),   // contact_id
        alice_uuid.to_string(), // local_user_id
        SuiteID::CLASSIC,
        NOW,
    )
    .unwrap();

    let msg0 = alice.encrypt(b"Hello Bob - UUID IDs!", NOW).unwrap();

    let alice_eph = ClassicSuiteProvider::kem_public_key_from_bytes(msg0.dh_public_key.to_vec());
    let rk_bob = X3DHProtocol::<ClassicSuiteProvider>::perform_as_responder(
        &bob_priv,
        &bob_spk_priv,
        &alice_pub,
        &alice_eph,
        None,
        None,
    )
    .unwrap();

    let (mut bob, plaintext0) =
        DoubleRatchetSession::<ClassicSuiteProvider>::new_responder_session(
            &rk_bob,
            &bob_priv,
            &msg0,
            alice_uuid.to_string(), // contact_id = Alice's UUID (matches alice.local_user_id)
            bob_uuid.to_string(),   // local_user_id
            NOW,
        )
        .unwrap();

    assert_eq!(
        plaintext0, b"Hello Bob - UUID IDs!",
        "First message must decrypt"
    );

    // Continue the conversation to verify the ratchet stays in sync.
    let msg1 = bob.encrypt(b"Hi Alice!", NOW).unwrap();
    assert_eq!(alice.decrypt(&msg1, NOW).unwrap(), b"Hi Alice!");

    let msg2 = alice.encrypt(b"Message 2", NOW).unwrap();
    assert_eq!(bob.decrypt(&msg2, NOW).unwrap(), b"Message 2");

    let msg3 = bob.encrypt(b"Message 3", NOW).unwrap();
    assert_eq!(alice.decrypt(&msg3, NOW).unwrap(), b"Message 3");
}

/// AD is a strong binding: ANY mismatch between initiator's `local_user_id` and
/// responder's `contact_id` — regardless of format — causes AEAD failure.
/// This test uses strings that don't trigger the debug_assert guards (not 32-char hex)
/// but are still inconsistent: Alice uses "alice_local" while Bob knows her as "alice_uuid".
#[test]
fn test_ad_mismatch_inconsistent_ids_fails() {
    let (alice_priv, alice_pub) = ClassicSuiteProvider::generate_kem_keys().unwrap();
    let (bundle, bob_priv, bob_spk_priv, bob_pub) = make_bob_bundle();

    // Alice's self-view vs Bob's view of Alice — both non-UUID, non-32-hex,
    // so the debug_assert doesn't fire, but the values don't match.
    let alice_local_id = "alice_local_node_id"; // Alice's view of herself
    let alice_id_as_seen_by_bob = "alice_server_node"; // Bob's contact entry for Alice
    let bob_id = "bob_node_id";

    assert_ne!(
        alice_local_id, alice_id_as_seen_by_bob,
        "Precondition: IDs differ"
    );

    let (rk_alice, init_state) =
        X3DHProtocol::<ClassicSuiteProvider>::perform_as_initiator(&alice_priv, &bundle, None)
            .unwrap();
    let mut alice = DoubleRatchetSession::<ClassicSuiteProvider>::new_initiator_session(
        &rk_alice,
        init_state,
        &bob_pub,
        bob_id.to_string(),
        alice_local_id.to_string(), // local_user_id: Alice's self-view
        SuiteID::CLASSIC,
        NOW,
    )
    .unwrap();

    let msg0 = alice.encrypt(b"mismatch test", NOW).unwrap();

    let alice_eph = ClassicSuiteProvider::kem_public_key_from_bytes(msg0.dh_public_key.to_vec());
    let rk_bob = X3DHProtocol::<ClassicSuiteProvider>::perform_as_responder(
        &bob_priv,
        &bob_spk_priv,
        &alice_pub,
        &alice_eph,
        None,
        None,
    )
    .unwrap();

    // Bob uses a different string for Alice — AEAD must fail.
    let result = DoubleRatchetSession::<ClassicSuiteProvider>::new_responder_session(
        &rk_bob,
        &bob_priv,
        &msg0,
        alice_id_as_seen_by_bob.to_string(), // ≠ alice_local_id
        bob_id.to_string(),
        NOW,
    );

    assert!(
        result.is_err(),
        "Any local_user_id / contact_id mismatch must cause AEAD failure"
    );
}

/// The two identifier spaces must be distinguishable at the AD layer: one side naming a device
/// and the other naming an account is a mismatch AEAD has to reject, never absorb.
///
/// The neighbouring tests state the general rule (any mismatch fails, any *consistent* format
/// works). This one pins it on the shapes the two spaces actually have — 32 hex chars against a
/// 36-char dashed UUID — because that is the specific confusion this codebase has shipped twice.
///
/// **Which side is wrong here changed on 2026-08-26.** Alice used to be "buggy" for holding a
/// device hash: back then both sides were meant to be account UUIDs. After the flip to device
/// addressing, the device id is the correct value and the account UUID is the intruder. The test
/// is written the current way round.
///
/// It also **did not run for the whole of that period.** It was gated `#[cfg(not(debug_assertions))]`
/// to dodge a `debug_assert!` in `new_initiator_session`, and `cargo test` builds in debug — so it
/// was never compiled. Both the guard and the companion test its doc named
/// (`test_debug_assert_catches_device_hash_as_local_user_id`) have since been removed, and the
/// gate outlived them. A test that cannot run occupies the place where someone would otherwise
/// have looked.
#[test]
fn test_ad_mismatch_across_identifier_spaces_fails() {
    let (alice_priv, alice_pub) = ClassicSuiteProvider::generate_kem_keys().unwrap();
    let (bundle, bob_priv, bob_spk_priv, bob_pub) = make_bob_bundle();

    // Alice names herself correctly: a 32-char crypto device id.
    let alice_device_id = "6f5e37ac88bd2cc53348f01f78cdf5db"; // 32 chars, no dashes
    // Bob still knows her by the account UUID — the stale half of a half-migrated peer.
    let alice_account_uuid = "14f28d31-2dab-44aa-a123-456789abcdef"; // 36 chars
    let bob_device_id = "81f02199837448f88a5f549434ccc53f"; // 32 chars, no dashes

    assert_ne!(
        alice_device_id.len(),
        alice_account_uuid.len(),
        "Precondition: the two spaces must have different lengths for this to be the shape test"
    );

    let (rk_alice, init_state) =
        X3DHProtocol::<ClassicSuiteProvider>::perform_as_initiator(&alice_priv, &bundle, None)
            .unwrap();

    let mut alice = DoubleRatchetSession::<ClassicSuiteProvider>::new_initiator_session(
        &rk_alice,
        init_state,
        &bob_pub,
        bob_device_id.to_string(),   // contact_id — device space, correct
        alice_device_id.to_string(), // local_user_id — device space, correct
        SuiteID::CLASSIC,
        NOW,
    )
    .unwrap();

    let msg0 = alice
        .encrypt(b"This AEAD tag will not verify on Bob's side", NOW)
        .unwrap();

    let alice_eph = ClassicSuiteProvider::kem_public_key_from_bytes(msg0.dh_public_key.to_vec());
    let rk_bob = X3DHProtocol::<ClassicSuiteProvider>::perform_as_responder(
        &bob_priv,
        &bob_spk_priv,
        &alice_pub,
        &alice_eph,
        None,
        None,
    )
    .unwrap();

    // Bob still knows Alice by her account UUID. AD mismatch: Alice bound "6f5e37ac…" (32B),
    // Bob reconstructs with "14f28d31-…" (36B).
    let result = DoubleRatchetSession::<ClassicSuiteProvider>::new_responder_session(
        &rk_bob,
        &bob_priv,
        &msg0,
        alice_account_uuid.to_string(), // contact_id — account space, the intruder
        bob_device_id.to_string(),
        NOW,
    );

    assert!(
        result.is_err(),
        "AEAD must fail when the initiator binds a device id and the responder \
         reconstructs with an account UUID — the two are naming different pairs"
    );
    let err_msg = result.err().unwrap();
    assert!(
        err_msg.contains("Decryption failed"),
        "Error should come from AEAD decryption, got: {}",
        err_msg
    );
}

/// Verify that the AD check is a FORMAT CONSISTENCY requirement, not a UUID requirement.
/// When both parties use the SAME format (even short strings), the session works.
/// This confirms the fix is about matching formats, not enforcing UUID specifically.
#[test]
fn test_ad_symmetric_any_consistent_format_works() {
    let (alice_priv, alice_pub) = ClassicSuiteProvider::generate_kem_keys().unwrap();
    let (bundle, bob_priv, bob_spk_priv, bob_pub) = make_bob_bundle();

    // Both sides use a consistent (non-UUID) format.
    // This should work because the formats match — the invariant is CONSISTENCY.
    let alice_id = "alice_node";
    let bob_id = "bob_node";

    let (rk_alice, init_state) =
        X3DHProtocol::<ClassicSuiteProvider>::perform_as_initiator(&alice_priv, &bundle, None)
            .unwrap();
    let mut alice = DoubleRatchetSession::<ClassicSuiteProvider>::new_initiator_session(
        &rk_alice,
        init_state,
        &bob_pub,
        bob_id.to_string(),
        alice_id.to_string(),
        SuiteID::CLASSIC,
        NOW,
    )
    .unwrap();

    let msg0 = alice.encrypt(b"consistent short IDs", NOW).unwrap();

    let alice_eph = ClassicSuiteProvider::kem_public_key_from_bytes(msg0.dh_public_key.to_vec());
    let rk_bob = X3DHProtocol::<ClassicSuiteProvider>::perform_as_responder(
        &bob_priv,
        &bob_spk_priv,
        &alice_pub,
        &alice_eph,
        None,
        None,
    )
    .unwrap();

    let (_, plaintext) = DoubleRatchetSession::<ClassicSuiteProvider>::new_responder_session(
        &rk_bob,
        &bob_priv,
        &msg0,
        alice_id.to_string(),
        bob_id.to_string(),
        NOW,
    )
    .unwrap();

    assert_eq!(plaintext, b"consistent short IDs");
}

/// Edge case: same user ID on both sides (e.g., self-message or test misconfiguration).
/// AD = AD_VERSION || id || id on both encrypt and decrypt → bytes are identical → succeeds.
/// Documents this (potentially surprising) behavior explicitly.
#[test]
fn test_ad_same_id_both_sides_accidentally_works() {
    let (alice_priv, alice_pub) = ClassicSuiteProvider::generate_kem_keys().unwrap();
    let (bundle, bob_priv, bob_spk_priv, bob_pub) = make_bob_bundle();

    let shared_id = "shared-user-id-for-both";

    let (rk_alice, init_state) =
        X3DHProtocol::<ClassicSuiteProvider>::perform_as_initiator(&alice_priv, &bundle, None)
            .unwrap();
    let mut alice = DoubleRatchetSession::<ClassicSuiteProvider>::new_initiator_session(
        &rk_alice,
        init_state,
        &bob_pub,
        shared_id.to_string(), // contact_id
        shared_id.to_string(), // local_user_id (same — not production-valid but tests AD symmetry)
        SuiteID::CLASSIC,
        NOW,
    )
    .unwrap();

    let msg0 = alice.encrypt(b"same ID both sides", NOW).unwrap();

    let alice_eph = ClassicSuiteProvider::kem_public_key_from_bytes(msg0.dh_public_key.to_vec());
    let rk_bob = X3DHProtocol::<ClassicSuiteProvider>::perform_as_responder(
        &bob_priv,
        &bob_spk_priv,
        &alice_pub,
        &alice_eph,
        None,
        None,
    )
    .unwrap();

    // When both IDs are identical, AD is symmetric: encrypt and decrypt produce same bytes.
    let result = DoubleRatchetSession::<ClassicSuiteProvider>::new_responder_session(
        &rk_bob,
        &bob_priv,
        &msg0,
        shared_id.to_string(),
        shared_id.to_string(),
        NOW,
    );
    assert!(
        result.is_ok(),
        "Same ID on both sides → AD is still symmetric → must succeed"
    );
}

/// Edge case: empty local_user_id on one side (misconfigured Swift layer, e.g. when
/// _cachedUserId is nil and cryptoLocalUserId returns "").
#[test]
fn test_ad_mismatch_empty_local_user_id_fails() {
    let (alice_priv, alice_pub) = ClassicSuiteProvider::generate_kem_keys().unwrap();
    let (bundle, bob_priv, bob_spk_priv, bob_pub) = make_bob_bundle();

    let bob_uuid = "81f02199-8374-48f8-8a5f-549434ccc53f";

    let (rk_alice, init_state) =
        X3DHProtocol::<ClassicSuiteProvider>::perform_as_initiator(&alice_priv, &bundle, None)
            .unwrap();
    let mut alice = DoubleRatchetSession::<ClassicSuiteProvider>::new_initiator_session(
        &rk_alice,
        init_state,
        &bob_pub,
        bob_uuid.to_string(),
        "".to_string(), // empty — cryptoLocalUserId returned "" (nil cachedUserId)
        SuiteID::CLASSIC,
        NOW,
    )
    .unwrap();

    let msg0 = alice.encrypt(b"empty id test", NOW).unwrap();

    let alice_eph = ClassicSuiteProvider::kem_public_key_from_bytes(msg0.dh_public_key.to_vec());
    let rk_bob = X3DHProtocol::<ClassicSuiteProvider>::perform_as_responder(
        &bob_priv,
        &bob_spk_priv,
        &alice_pub,
        &alice_eph,
        None,
        None,
    )
    .unwrap();

    let alice_uuid = "14f28d31-2dab-44aa-a123-456789abcdef";
    let result = DoubleRatchetSession::<ClassicSuiteProvider>::new_responder_session(
        &rk_bob,
        &bob_priv,
        &msg0,
        alice_uuid.to_string(), // contact_id = Alice's UUID (non-empty)
        bob_uuid.to_string(),
        NOW,
    );

    assert!(
        result.is_err(),
        "Empty local_user_id must cause AEAD failure — \
         guards against nil _cachedUserId in Swift layer"
    );
}

/// Edge case: wrong user — correct format but different UUID value.
/// Bob receives a message from Alice but processes it as if it came from Carol.
/// AD still mismatches → AEAD fails (guards against contact_id confusion bugs).
#[test]
fn test_ad_mismatch_wrong_contact_id_same_format_fails() {
    let (alice_priv, alice_pub) = ClassicSuiteProvider::generate_kem_keys().unwrap();
    let (bundle, bob_priv, bob_spk_priv, bob_pub) = make_bob_bundle();

    let alice_uuid = "14f28d31-2dab-44aa-a123-456789abcdef";
    let carol_uuid = "99999999-0000-0000-0000-111111111111"; // different user, same format
    let bob_uuid = "81f02199-8374-48f8-8a5f-549434ccc53f";

    let (rk_alice, init_state) =
        X3DHProtocol::<ClassicSuiteProvider>::perform_as_initiator(&alice_priv, &bundle, None)
            .unwrap();
    let mut alice = DoubleRatchetSession::<ClassicSuiteProvider>::new_initiator_session(
        &rk_alice,
        init_state,
        &bob_pub,
        bob_uuid.to_string(),
        alice_uuid.to_string(),
        SuiteID::CLASSIC,
        NOW,
    )
    .unwrap();

    let msg0 = alice.encrypt(b"only for bob, not carol", NOW).unwrap();

    let alice_eph = ClassicSuiteProvider::kem_public_key_from_bytes(msg0.dh_public_key.to_vec());
    let rk_bob = X3DHProtocol::<ClassicSuiteProvider>::perform_as_responder(
        &bob_priv,
        &bob_spk_priv,
        &alice_pub,
        &alice_eph,
        None,
        None,
    )
    .unwrap();

    // Bob mistakenly thinks the message came from Carol (wrong contact_id attribution).
    let result = DoubleRatchetSession::<ClassicSuiteProvider>::new_responder_session(
        &rk_bob,
        &bob_priv,
        &msg0,
        carol_uuid.to_string(), // WRONG — should be alice_uuid
        bob_uuid.to_string(),
        NOW,
    );

    assert!(
        result.is_err(),
        "AD must bind sender identity: wrong contact_id (Carol vs Alice) must fail"
    );
}

// ══════════════════════════════════════════════════════════════════════════
// Desync Protection Tests
//
// Covers scenarios that can cause session desynchronization beyond the AD-
// identity bug: concurrent initialization, session replacement (END_SESSION),
// state persistence across restarts, adversarial message patterns.
// ══════════════════════════════════════════════════════════════════════════

/// Shared helper: builds a ready Alice–Bob session pair where both sides are
/// past message 0. `new_responder_session` decrypts msg0 internally, so on
/// return both sessions are ready for normal bidirectional exchange.
#[allow(clippy::type_complexity)]
fn make_session_pair(
    alice_uuid: &str,
    bob_uuid: &str,
) -> (
    DoubleRatchetSession<ClassicSuiteProvider>,
    DoubleRatchetSession<ClassicSuiteProvider>,
) {
    let (alice_priv, alice_pub) = ClassicSuiteProvider::generate_kem_keys().unwrap();
    let (bundle, bob_priv, bob_spk_priv, bob_pub) = make_bob_bundle();

    let (rk_alice, init_state) =
        X3DHProtocol::<ClassicSuiteProvider>::perform_as_initiator(&alice_priv, &bundle, None)
            .unwrap();
    let mut alice = DoubleRatchetSession::<ClassicSuiteProvider>::new_initiator_session(
        &rk_alice,
        init_state,
        &bob_pub,
        bob_uuid.to_string(),   // contact_id
        alice_uuid.to_string(), // local_user_id
        SuiteID::CLASSIC,
        NOW,
    )
    .unwrap();
    let msg0 = alice.encrypt(b"session-init-ping", NOW).unwrap();

    let alice_eph = ClassicSuiteProvider::kem_public_key_from_bytes(msg0.dh_public_key.to_vec());
    let rk_bob = X3DHProtocol::<ClassicSuiteProvider>::perform_as_responder(
        &bob_priv,
        &bob_spk_priv,
        &alice_pub,
        &alice_eph,
        None,
        None,
    )
    .unwrap();
    let (bob, _) = DoubleRatchetSession::<ClassicSuiteProvider>::new_responder_session(
        &rk_bob,
        &bob_priv,
        &msg0,
        alice_uuid.to_string(), // contact_id = Alice's UUID (the initiator)
        bob_uuid.to_string(),   // local_user_id = Bob's UUID (the responder)
        NOW,
    )
    .unwrap();

    (alice, bob)
}

/// Fingerprint observability (`state_fingerprint`):
/// 1. A persist round-trip (`to_record` → `from_record`) preserves the fingerprint —
///    proving it commits only to state that survives serialization, and that a healthy
///    save/restore does not itself cause divergence.
/// 2. The fingerprint tracks ratchet position: two peers at different positions differ, and
///    advancing one side's sending chain changes it (a real desync would show up the same way).
#[test]
fn test_state_fingerprint_stable_across_roundtrip_and_detects_divergence() {
    let alice_uuid = "aaaaaaaa-0000-4000-8000-000000000001";
    let bob_uuid = "bbbbbbbb-0000-4000-8000-000000000002";
    let (mut alice, mut bob) = make_session_pair(alice_uuid, bob_uuid);

    // Exchange both ways to advance the chains (and cross a DH ratchet).
    let m1 = alice.encrypt(b"hello 1", NOW).unwrap();
    bob.decrypt(&m1, NOW).unwrap();
    let m2 = bob.encrypt(b"reply 1", NOW).unwrap();
    alice.decrypt(&m2, NOW).unwrap();
    let m3 = alice.encrypt(b"hello 2", NOW).unwrap();
    bob.decrypt(&m3, NOW).unwrap();

    let fp_alice = alice.state_fingerprint();

    // (1) Persist round-trip must preserve the fingerprint.
    let restored =
        DoubleRatchetSession::<ClassicSuiteProvider>::from_record(alice.to_record().unwrap(), NOW)
            .unwrap();
    assert_eq!(
        fp_alice,
        restored.state_fingerprint(),
        "fingerprint must survive a save/restore round-trip"
    );

    // (2) Distinct peers ⇒ distinct fingerprints; advancing the chain ⇒ fingerprint changes.
    assert_ne!(
        fp_alice,
        bob.state_fingerprint(),
        "two peers at different ratchet positions must have different fingerprints"
    );
    alice.encrypt(b"hello 3", NOW).unwrap();
    assert_ne!(
        fp_alice,
        alice.state_fingerprint(),
        "advancing the sending chain must change the fingerprint"
    );
}

// ── Crash-recovery soak (п.2) ──────────────────────────────────────────────
//
// A "crash" is simulated by serialising the live session and rebuilding it from those bytes
// (`to_record` -> `from_record`) — the exact round-trip the app performs when it
// persists to / restores from the Keychain. `state_fingerprint()` is the oracle: a *healthy*
// reload must not change it. The soak then asserts that reloading at boundaries never breaks
// subsequent decryption — the deterministic, off-device reproduction of the recurring
// "works, then desyncs, never heals" symptom.

/// Serialise → deserialise a session (a simulated crash + restore) and assert the fingerprint
/// is unchanged (a lossy/altered persist would move it). Returns the reloaded session.
fn crash_reload(
    s: &DoubleRatchetSession<ClassicSuiteProvider>,
) -> DoubleRatchetSession<ClassicSuiteProvider> {
    let fp = s.state_fingerprint();
    let restored =
        DoubleRatchetSession::<ClassicSuiteProvider>::from_record(s.to_record().unwrap(), NOW)
            .expect("crash-reload: from_record failed");
    assert_eq!(
        fp,
        restored.state_fingerprint(),
        "crash-reload changed the session fingerprint — persistence lost or altered ratchet state"
    );
    restored
}

/// Reload BOTH peers at every send and receive boundary across a long alternating exchange
/// (each turn forces a DH ratchet). If any serialize/restore drops or corrupts ratchet state,
/// a later decrypt fails here instead of silently desyncing on a device weeks later.
#[test]
fn soak_crash_reload_every_boundary_alternating() {
    let a_uuid = "aaaaaaaa-0000-4000-8000-000000000001";
    let b_uuid = "bbbbbbbb-0000-4000-8000-000000000002";
    let (mut alice, mut bob) = make_session_pair(a_uuid, b_uuid);

    for i in 0..200u32 {
        let msg = format!("msg-{i}").into_bytes();
        if i % 2 == 0 {
            let ct = alice.encrypt(&msg, NOW).expect("A encrypt");
            alice = crash_reload(&alice); // crash the sender right after send
            let pt = bob
                .decrypt(&ct, NOW)
                .unwrap_or_else(|e| panic!("A->B decrypt failed at {i}: {e}"));
            bob = crash_reload(&bob); // crash the receiver right after receive
            assert_eq!(pt, msg, "A->B plaintext mismatch at step {i}");
        } else {
            let ct = bob.encrypt(&msg, NOW).expect("B encrypt");
            bob = crash_reload(&bob);
            let pt = alice
                .decrypt(&ct, NOW)
                .unwrap_or_else(|e| panic!("B->A decrypt failed at {i}: {e}"));
            alice = crash_reload(&alice);
            assert_eq!(pt, msg, "B->A plaintext mismatch at step {i}");
        }
    }
}

/// Out-of-order delivery with a reload between every receive. Alice sends a burst; Bob receives
/// it in reverse (worst case: the newest message first forces the whole chain of skipped keys to
/// be stored, then each older message is served from that store). The crash_reload between each
/// receive asserts the skipped-message keys survive a persist round-trip — the prime desync
/// suspect, since fingerprint-equality only guarantees the skip *count*, while the actual key
/// material must round-trip for the older messages to decrypt.
#[test]
fn soak_crash_reload_out_of_order_burst() {
    let a_uuid = "aaaaaaaa-0000-4000-8000-000000000003";
    let b_uuid = "bbbbbbbb-0000-4000-8000-000000000004";
    let (mut alice, mut bob) = make_session_pair(a_uuid, b_uuid);

    const BURST: usize = 12;
    let sent: Vec<(Vec<u8>, EncryptedRatchetMessage)> = (0..BURST)
        .map(|i| {
            let m = format!("burst-{i}").into_bytes();
            let ct = alice.encrypt(&m, NOW).expect("A encrypt burst");
            (m, ct)
        })
        .collect();
    alice = crash_reload(&alice);

    // Deliver newest-first; reload Bob between each receive.
    for (idx, (m, ct)) in sent.iter().enumerate().rev() {
        let pt = bob
            .decrypt(ct, NOW)
            .unwrap_or_else(|e| panic!("out-of-order decrypt failed for burst msg {idx}: {e}"));
        assert_eq!(
            &pt, m,
            "out-of-order plaintext mismatch for burst msg {idx}"
        );
        bob = crash_reload(&bob);
    }
    let _ = alice; // keep alice alive to end of scope
}

// ── Fault-injection soak: DROPPED save (in-memory advances, disk lags) ──────
//
// The soaks above round-trip a *successful* persist. The real client bug class
// ([[2026-07-27-silent-persist-failures-observability]]) is a save that silently *fails*: the
// in-memory ratchet advances, but the durable snapshot is stale, and on the next crash the session
// reloads from that stale snapshot — losing the last operation(s). These two tests characterise the
// recovery boundary: which dropped-save shapes self-heal (via server redelivery) and which wedge into
// the permanent "never heals" desync.
//
// Model: `*_saved` holds the last *durable* record; a "dropped save" simply does NOT
// update it before the crash; a "crash" = `from_record(saved)`.

/// Dropped save on the RECEIVER, with no send in between → RECOVERS via redelivery.
/// Bob decrypts a message but its save is dropped; Bob crashes and reloads the stale snapshot (as if
/// the message was never processed). Because Bob never durably ACKed it, the server redelivers it,
/// and the stale Bob re-consumes it from the same chain position. The session stays healthy.
#[test]
fn fault_stale_receiver_reload_recovers_on_redelivery() {
    let a = "aaaaaaaa-0000-4000-8000-000000000005";
    let b = "bbbbbbbb-0000-4000-8000-000000000006";
    let (mut alice, mut bob) = make_session_pair(a, b);

    let mut bob_saved = bob.to_record().unwrap();
    for i in 0..3u32 {
        let ct = alice.encrypt(format!("warm-{i}").as_bytes(), NOW).unwrap();
        bob.decrypt(&ct, NOW).unwrap();
        bob_saved = bob.to_record().unwrap(); // save succeeds
    }

    // Fateful message: Bob decrypts it, but the save is DROPPED (bob_saved not updated).
    let x = b"the-dropped-one".to_vec();
    let ctx = alice.encrypt(&x, NOW).unwrap();
    assert_eq!(bob.decrypt(&ctx, NOW).unwrap(), x);

    // Crash → reload the stale snapshot (message X never recorded).
    let mut bob =
        DoubleRatchetSession::<ClassicSuiteProvider>::from_record(bob_saved, NOW).unwrap();

    // Server redelivers X (never durably ACKed). Stale Bob must re-consume it.
    let pt = bob
        .decrypt(&ctx, NOW)
        .expect("stale receiver must recover by re-decrypting the redelivered message");
    assert_eq!(pt, x);

    // Session continues healthy: Alice's next message (chain X+1) decrypts on the recovered Bob.
    let ct_next = alice.encrypt(b"after", NOW).unwrap();
    assert_eq!(bob.decrypt(&ct_next, NOW).unwrap(), b"after");
}

/// Dropped save on the SENDER → WEDGES (documents the unrecoverable desync).
/// Alice encrypts a message (sending chain advances) and Bob receives it, but Alice's save is
/// dropped; Alice crashes and reloads the stale snapshot (as if she never sent it). Her next send
/// REUSES the already-consumed message number, which Bob — now one position ahead — cannot decrypt.
/// This is the "never heals" case (mid-session, so session healing at msgNum==0 does not apply).
#[test]
fn fault_stale_sender_reload_wedges_desync() {
    let a = "aaaaaaaa-0000-4000-8000-000000000007";
    let b = "bbbbbbbb-0000-4000-8000-000000000008";
    let (mut alice, mut bob) = make_session_pair(a, b);

    let mut alice_saved = alice.to_record().unwrap();
    for i in 0..3u32 {
        let ct = alice.encrypt(format!("warm-{i}").as_bytes(), NOW).unwrap();
        bob.decrypt(&ct, NOW).unwrap();
        alice_saved = alice.to_record().unwrap(); // save succeeds
    }

    // Alice sends X (chain advances), Bob receives the real X. Alice's save is DROPPED.
    let ctx = alice.encrypt(b"real-X", NOW).unwrap();
    assert_eq!(bob.decrypt(&ctx, NOW).unwrap(), b"real-X");

    // Crash → Alice reloads the stale snapshot (as if X was never sent).
    let mut alice =
        DoubleRatchetSession::<ClassicSuiteProvider>::from_record(alice_saved, NOW).unwrap();

    // Alice sends fresh content Y — but on the stale chain it reuses X's message number.
    let cty = alice.encrypt(b"new-Y", NOW).unwrap();

    // Bob already consumed that number in-order and is one position ahead. The reused-number
    // message does not decrypt → documented, currently-unrecoverable desync.
    assert!(
        bob.decrypt(&cty, NOW).is_err(),
        "EXPECTED CURRENT BEHAVIOUR: a stale-sender reload reuses a consumed message number, so the \
         peer cannot decrypt (mid-session desync that healing does not cover). If this ever starts \
         passing, the recovery story changed — update this characterisation test."
    );
}

/// Concurrent init / tie-break: both parties call new_initiator_session
/// simultaneously. The LOSE side (Bob) receives Alice's msg0, discards its
/// own initiator session, and switches to new_responder_session.
///
/// This mirrors the Swift SessionService tie-break path:
///   WIN → stays INITIATOR, sends ping
///   LOSE → wipes session, calls init_receiving_session(alice_msg0)
///
/// Verifies: the resulting sessions produce correct bidirectional exchange.
#[test]
fn test_concurrent_init_loser_switches_to_responder() {
    let alice_uuid = "aaaaaaaa-0000-4000-8000-000000000001";
    let bob_uuid = "bbbbbbbb-0000-4000-8000-000000000002";

    let (alice_priv, alice_pub) = ClassicSuiteProvider::generate_kem_keys().unwrap();
    let (bundle, bob_priv, bob_spk_priv, bob_pub) = make_bob_bundle();

    // ── Alice: INITIATOR (WIN) ────────────────────────────────────────────
    let (rk_alice, init_state) =
        X3DHProtocol::<ClassicSuiteProvider>::perform_as_initiator(&alice_priv, &bundle, None)
            .unwrap();
    let mut alice = DoubleRatchetSession::<ClassicSuiteProvider>::new_initiator_session(
        &rk_alice,
        init_state,
        &bob_pub,
        bob_uuid.to_string(),
        alice_uuid.to_string(),
        SuiteID::CLASSIC,
        NOW,
    )
    .unwrap();
    let msg0_from_alice = alice.encrypt(b"concurrent-init-ping", NOW).unwrap();

    // ── Bob: LOSE side — receives Alice's msg0 and switches to RESPONDER ──
    // Bob's own initiator session (created simultaneously) is discarded here.
    let alice_eph =
        ClassicSuiteProvider::kem_public_key_from_bytes(msg0_from_alice.dh_public_key.to_vec());
    let rk_bob = X3DHProtocol::<ClassicSuiteProvider>::perform_as_responder(
        &bob_priv,
        &bob_spk_priv,
        &alice_pub,
        &alice_eph,
        None,
        None,
    )
    .unwrap();
    let (mut bob, init_plain) =
        DoubleRatchetSession::<ClassicSuiteProvider>::new_responder_session(
            &rk_bob,
            &bob_priv,
            &msg0_from_alice,
            alice_uuid.to_string(), // contact_id = Alice's UUID (the initiator)
            bob_uuid.to_string(),   // local_user_id = Bob's UUID (the responder)
            NOW,
        )
        .unwrap();
    assert_eq!(
        init_plain, b"concurrent-init-ping",
        "RESPONDER must decrypt INITIATOR's opening message"
    );

    // ── Bidirectional exchange after tie-break resolution ─────────────────
    let bob_reply = bob.encrypt(b"tie-break ok, bob here", NOW).unwrap();
    let alice_msg2 = alice.encrypt(b"alice second message", NOW).unwrap();
    let bob_msg3 = bob.encrypt(b"bob second message", NOW).unwrap();

    assert_eq!(
        alice.decrypt(&bob_reply, NOW).unwrap(),
        b"tie-break ok, bob here"
    );
    assert_eq!(
        bob.decrypt(&alice_msg2, NOW).unwrap(),
        b"alice second message"
    );
    assert_eq!(
        alice.decrypt(&bob_msg3, NOW).unwrap(),
        b"bob second message"
    );
}

/// Session replacement (END_SESSION equivalent): after exchanging messages in
/// session-1, both parties re-initialise with fresh X3DH (session-2).
///
/// Verifies:
/// - session-2 messages decrypt correctly in session-2
/// - session-1 messages do NOT decrypt in session-2 (different root key → different AD)
/// - session-2 messages do NOT decrypt in session-1
#[test]
fn test_session_replacement_creates_independent_state() {
    let alice_uuid = "aaaaaaaa-0000-4000-8000-000000000001";
    let bob_uuid = "bbbbbbbb-0000-4000-8000-000000000002";

    // ── Session 1 ─────────────────────────────────────────────────────────
    let (mut alice1, mut bob1) = make_session_pair(alice_uuid, bob_uuid);
    let old_msg = alice1.encrypt(b"old session message", NOW).unwrap();
    assert_eq!(bob1.decrypt(&old_msg, NOW).unwrap(), b"old session message");

    // ── Session 2 (END_SESSION → fresh X3DH re-init) ──────────────────────
    let (mut alice2, mut bob2) = make_session_pair(alice_uuid, bob_uuid);

    let new_msg = alice2.encrypt(b"new session message", NOW).unwrap();
    assert_eq!(
        bob2.decrypt(&new_msg, NOW).unwrap(),
        b"new session message",
        "session-2 message must decrypt in session-2"
    );

    // Cross-session must fail
    let old_msg2 = alice1.encrypt(b"old session msg2", NOW).unwrap();
    assert!(
        bob2.decrypt(&old_msg2, NOW).is_err(),
        "session-1 message must NOT decrypt in session-2"
    );

    let new_msg2 = alice2.encrypt(b"new session msg2", NOW).unwrap();
    assert!(
        bob1.decrypt(&new_msg2, NOW).is_err(),
        "session-2 message must NOT decrypt in session-1"
    );
}

/// Serialize mid-conversation, restore, continue: simulates an app restart
/// between messages. Verifies no desync after round-trip through storage.
#[test]
fn test_serialize_midconversation_no_desync() {
    let alice_uuid = "aaaaaaaa-0000-4000-8000-000000000001";
    let bob_uuid = "bbbbbbbb-0000-4000-8000-000000000002";

    let (mut alice, mut bob) = make_session_pair(alice_uuid, bob_uuid);

    // Phase 1: exchange before "crash"
    let a1 = alice.encrypt(b"pre-crash 1", NOW).unwrap();
    let a2 = alice.encrypt(b"pre-crash 2", NOW).unwrap();
    let b1 = bob.encrypt(b"pre-crash reply 1", NOW).unwrap();

    bob.decrypt(&a1, NOW).unwrap();
    bob.decrypt(&a2, NOW).unwrap();
    alice.decrypt(&b1, NOW).unwrap();

    // Simulate app restart: serialize → deserialize
    let (mut alice, mut bob) = (
        DoubleRatchetSession::<ClassicSuiteProvider>::from_record(alice.to_record().unwrap(), NOW)
            .unwrap(),
        DoubleRatchetSession::<ClassicSuiteProvider>::from_record(bob.to_record().unwrap(), NOW)
            .unwrap(),
    );

    // Phase 2: exchange after restore
    let a3 = alice.encrypt(b"post-crash 3", NOW).unwrap();
    let b2 = bob.encrypt(b"post-crash reply 2", NOW).unwrap();
    let a4 = alice.encrypt(b"post-crash 4", NOW).unwrap();

    assert_eq!(bob.decrypt(&a3, NOW).unwrap(), b"post-crash 3");
    assert_eq!(alice.decrypt(&b2, NOW).unwrap(), b"post-crash reply 2");
    assert_eq!(bob.decrypt(&a4, NOW).unwrap(), b"post-crash 4");
}

/// Long one-sided flood: Alice sends 100 messages without Bob responding.
/// Bob decrypts all 100 in order. Catches off-by-one bugs in chain key
/// advancement and verifies skipped_keys do not accumulate during in-order delivery.
#[test]
fn test_long_one_sided_flood_then_reply() {
    let alice_uuid = "aaaaaaaa-0000-4000-8000-000000000001";
    let bob_uuid = "bbbbbbbb-0000-4000-8000-000000000002";

    let (mut alice, mut bob) = make_session_pair(alice_uuid, bob_uuid);
    const COUNT: usize = 100;

    let mut messages = Vec::with_capacity(COUNT);
    for i in 0..COUNT {
        messages.push((
            i,
            alice.encrypt(format!("flood-{i}").as_bytes(), NOW).unwrap(),
        ));
    }

    for (i, msg) in &messages {
        assert_eq!(
            bob.decrypt(msg, NOW).unwrap(),
            format!("flood-{i}").as_bytes(),
            "flood message {i} must decrypt correctly"
        );
    }

    // No skipped keys: everything arrived in order
    let snap = bob.to_record().unwrap();
    assert!(
        snap.skipped.is_empty(),
        "In-order delivery must not accumulate any skipped keys"
    );

    // Session remains usable
    let ack = bob.encrypt(b"all 100 received", NOW).unwrap();
    assert_eq!(alice.decrypt(&ack, NOW).unwrap(), b"all 100 received");
}

/// Replay attack: feed the same encrypted message to decrypt twice.
/// The second call must fail — the ratchet chain advanced past message 0 and
/// the consumed key was never stored in skipped_keys.
/// The session must remain fully functional after the failed replay.
#[test]
fn test_replay_attack_fails_gracefully() {
    let alice_uuid = "aaaaaaaa-0000-4000-8000-000000000001";
    let bob_uuid = "bbbbbbbb-0000-4000-8000-000000000002";

    let (mut alice, mut bob) = make_session_pair(alice_uuid, bob_uuid);

    let msg = alice.encrypt(b"original message", NOW).unwrap();

    // First decrypt: succeeds
    assert_eq!(bob.decrypt(&msg, NOW).unwrap(), b"original message");

    // Replay: must fail (chain advanced; consumed key not in skipped_keys)
    assert!(
        bob.decrypt(&msg, NOW).is_err(),
        "Replaying a consumed message must fail"
    );

    // Session is still usable after the replay attempt
    let msg2 = alice.encrypt(b"after replay attempt", NOW).unwrap();
    assert_eq!(
        bob.decrypt(&msg2, NOW).unwrap(),
        b"after replay attempt",
        "Session must remain functional after a replay failure"
    );
}

/// 10-round alternating exchange (100 messages, ~20 DH ratchet steps).
/// Verifies that the ratchet stays synchronised over many turns and that
/// skipped_keys are empty after a clean alternating exchange.
#[test]
fn test_alternating_10_round_exchange_no_desync() {
    let alice_uuid = "aaaaaaaa-0000-4000-8000-000000000001";
    let bob_uuid = "bbbbbbbb-0000-4000-8000-000000000002";

    let (mut alice, mut bob) = make_session_pair(alice_uuid, bob_uuid);

    for round in 0..10_u32 {
        // Alice → Bob (5 messages)
        let alice_batch: Vec<_> = (0..5_u32)
            .map(|i| {
                let plain = format!("r{round}-a{i}");
                let enc = alice.encrypt(plain.as_bytes(), NOW).unwrap();
                (plain, enc)
            })
            .collect();
        for (plain, enc) in &alice_batch {
            assert_eq!(
                bob.decrypt(enc, NOW).unwrap(),
                plain.as_bytes(),
                "round {round}: bob decrypt failed"
            );
        }

        // Bob → Alice (5 messages)
        let bob_batch: Vec<_> = (0..5_u32)
            .map(|i| {
                let plain = format!("r{round}-b{i}");
                let enc = bob.encrypt(plain.as_bytes(), NOW).unwrap();
                (plain, enc)
            })
            .collect();
        for (plain, enc) in &bob_batch {
            assert_eq!(
                alice.decrypt(enc, NOW).unwrap(),
                plain.as_bytes(),
                "round {round}: alice decrypt failed"
            );
        }
    }

    // No stale skipped keys after clean alternating exchange
    let a_snap = alice.to_record().unwrap();
    let b_snap = bob.to_record().unwrap();
    assert!(a_snap.skipped.is_empty(), "Alice must have 0 skipped keys");
    assert!(b_snap.skipped.is_empty(), "Bob must have 0 skipped keys");
}

/// Cross-session binding: a message encrypted under session-A must not decrypt
/// under session-B even when both sessions have identical participant UUIDs.
/// The `session_id` field in the AD (derived from the X3DH root key) is unique
/// per session instance and binds each ciphertext to exactly one session.
#[test]
fn test_cross_session_message_rejected_by_ad() {
    let alice_uuid = "aaaaaaaa-0000-4000-8000-000000000001";
    let bob_uuid = "bbbbbbbb-0000-4000-8000-000000000002";

    // Two independent session instances with the SAME participant UUIDs
    let (mut alice1, _bob1) = make_session_pair(alice_uuid, bob_uuid);
    let (_alice2, mut bob2) = make_session_pair(alice_uuid, bob_uuid);

    let msg_from_session1 = alice1.encrypt(b"belongs to session 1", NOW).unwrap();

    assert!(
        bob2.decrypt(&msg_from_session1, NOW).is_err(),
        "session-1 ciphertext must be rejected by session-2 (session_id in AD differs)"
    );
}

// ── A full skipped-key store drops its oldest key, never the message (TODO 302) ──────────────
//
// libsignal `double_ratchet.rs` `store_skipped_key`: the new key goes in, the oldest of the chain
// past `MAX_MESSAGE_KEYS` goes out. Until 2026-11-12 ours refused the arriving message ("Too many
// skipped messages") and every later message with a gap on that state, for a week.

/// `limit` keys stored: Bob reads Alice's message `limit`, having skipped `0 .. limit`.
fn fill_skipped_store(
    alice: &mut DoubleRatchetSession<ClassicSuiteProvider>,
    bob: &mut DoubleRatchetSession<ClassicSuiteProvider>,
) -> Vec<EncryptedRatchetMessage> {
    let limit = limits::MAX_SKIPPED_MESSAGES as usize;
    let sent: Vec<_> = (0..=limit)
        .map(|i| alice.encrypt(format!("msg-{i}").as_bytes(), NOW).unwrap())
        .collect();
    assert_eq!(
        bob.decrypt(&sent[limit], NOW).unwrap(),
        format!("msg-{limit}").as_bytes()
    );
    assert_eq!(bob.skipped_keys.len(), limit);
    sent
}

/// A gap wider than the store is read; the newest `limit` keys of it are kept.
///
/// Mutation: store every key of the gap (drop the `keep_from` condition) — the store ends above
/// the limit and this reddens; restore the refusal and the first decrypt reddens.
#[test]
fn test_gap_wider_than_the_skipped_store_is_read_and_keeps_its_newest_keys() {
    let (mut alice, mut bob) = make_session_pair(
        "aaaaaaaa-0000-4000-8000-000000000011",
        "bbbbbbbb-0000-4000-8000-000000000012",
    );
    let limit = limits::MAX_SKIPPED_MESSAGES as usize;
    let sent: Vec<_> = (0..=limit + 1)
        .map(|i| alice.encrypt(format!("msg-{i}").as_bytes(), NOW).unwrap())
        .collect();

    assert_eq!(
        bob.decrypt(&sent[limit + 1], NOW).unwrap(),
        format!("msg-{}", limit + 1).as_bytes()
    );
    assert_eq!(bob.skipped_keys.len(), limit);
    assert_eq!(
        bob.decrypt(&sent[limit], NOW).unwrap(),
        format!("msg-{limit}").as_bytes()
    );
    assert_eq!(bob.decrypt(&sent[1], NOW).unwrap(), b"msg-1");
    assert!(
        bob.decrypt(&sent[0], NOW).is_err(),
        "the oldest position of the gap is the one not kept"
    );
}

/// With the store full, a new gap of one costs the oldest stored key, and the arriving message
/// and the one it skipped are both read.
///
/// Mutation: make `SkippedKeys::make_room` a no-op — the store grows past the limit and this
/// reddens; evict the newest instead of the oldest — `sent[1]` is gone and this reddens.
#[test]
fn test_full_skipped_store_drops_its_oldest_key_for_a_new_gap() {
    let (mut alice, mut bob) = make_session_pair(
        "aaaaaaaa-0000-4000-8000-000000000013",
        "bbbbbbbb-0000-4000-8000-000000000014",
    );
    let limit = limits::MAX_SKIPPED_MESSAGES as usize;
    let sent = fill_skipped_store(&mut alice, &mut bob);
    let skipped = alice.encrypt(b"skipped", NOW).unwrap();
    let arriving = alice.encrypt(b"arriving", NOW).unwrap();

    assert_eq!(bob.decrypt(&arriving, NOW).unwrap(), b"arriving");
    assert_eq!(bob.skipped_keys.len(), limit);
    assert_eq!(bob.decrypt(&skipped, NOW).unwrap(), b"skipped");
    assert_eq!(bob.decrypt(&sent[1], NOW).unwrap(), b"msg-1");
    assert!(
        bob.decrypt(&sent[0], NOW).is_err(),
        "the oldest key made the room"
    );
}

/// The room is made before the AEAD check, so a message that does not decrypt must evict
/// nothing: a forged header with a gap cannot empty the store.
///
/// Mutation: decrypt on the session instead of a copy — `sent[0]` is gone and this reddens.
#[test]
fn test_message_that_does_not_decrypt_evicts_no_skipped_key() {
    let (mut alice, mut bob) = make_session_pair(
        "aaaaaaaa-0000-4000-8000-000000000015",
        "bbbbbbbb-0000-4000-8000-000000000016",
    );
    let limit = limits::MAX_SKIPPED_MESSAGES as usize;
    let sent = fill_skipped_store(&mut alice, &mut bob);
    let _skipped = alice.encrypt(b"skipped", NOW).unwrap();
    let mut forged = alice.encrypt(b"forged", NOW).unwrap();
    let last = forged.ciphertext.len() - 1;
    forged.ciphertext[last] ^= 0x01;

    assert!(bob.decrypt(&forged, NOW).is_err());
    assert_eq!(bob.skipped_keys.len(), limit);
    assert_eq!(bob.decrypt(&sent[0], NOW).unwrap(), b"msg-0");
}

/// The PQ half keeps the same bound and drops its oldest the same way; a store over the bound
/// would make the persisted PQ state invalid and the whole of it dropped on load.
///
/// Mutation: make no room in the PQ half (`pq_skipped_keys.make_room`) — the PQ store ends at `limit + 1` and this
/// reddens.
#[test]
fn test_full_pq_skipped_store_drops_its_oldest_key_and_stays_loadable() {
    let (mut alice, mut bob) = make_pq_session_pair(
        "aaaaaaaa-0000-4000-8000-000000000017",
        "bbbbbbbb-0000-4000-8000-000000000018",
    );
    pq_drive_to_epoch(&mut alice, &mut bob, 1);
    let limit = limits::MAX_SKIPPED_MESSAGES as usize;
    let epoch = alice.current_pq_epoch;
    let sent: Vec<_> = (0..=limit + 1)
        .map(|i| alice.encrypt(format!("msg-{i}").as_bytes(), NOW).unwrap())
        .collect();
    assert!(sent.iter().all(|m| m.pq_message_epoch == epoch));
    assert_eq!(
        bob.decrypt(&sent[limit + 1], NOW).unwrap(),
        format!("msg-{}", limit + 1).as_bytes()
    );
    assert_eq!(bob.pq_skipped_keys.len(), limit);

    let skipped = alice.encrypt(b"skipped", NOW).unwrap();
    let arriving = alice.encrypt(b"arriving", NOW).unwrap();
    assert_eq!(bob.decrypt(&arriving, NOW).unwrap(), b"arriving");
    assert_eq!(bob.pq_skipped_keys.len(), limit);

    let reloaded =
        DoubleRatchetSession::<ClassicSuiteProvider>::from_record(bob.to_record().unwrap(), NOW)
            .unwrap();
    assert_eq!(reloaded.current_pq_epoch, bob.current_pq_epoch);
    assert_eq!(reloaded.pq_skipped_keys.len(), limit);
    assert_eq!(bob.decrypt(&skipped, NOW).unwrap(), b"skipped");
}

/// Alice's chain-1 messages `1 ..= n` never reached Bob, Bob replies, Alice turns her DH key:
/// the first message of her new chain makes Bob store what is left of chain 1 (the PN gap).
fn turn_alice_after_unread(
    alice: &mut DoubleRatchetSession<ClassicSuiteProvider>,
    bob: &mut DoubleRatchetSession<ClassicSuiteProvider>,
    unread: usize,
) -> (Vec<EncryptedRatchetMessage>, EncryptedRatchetMessage) {
    let lost: Vec<_> = (0..unread)
        .map(|i| alice.encrypt(format!("lost-{i}").as_bytes(), NOW).unwrap())
        .collect();
    let reply = bob.encrypt(b"reply", NOW).unwrap();
    assert_eq!(alice.decrypt(&reply, NOW).unwrap(), b"reply");
    let turned = alice.encrypt(b"turned", NOW).unwrap();
    assert_ne!(
        turned.dh_public_key, lost[0].dh_public_key,
        "Alice turned her DH key"
    );
    (lost, turned)
}

/// A PN gap wider than the store is read across the DH step; the newest `limit` keys of the old
/// chain are kept.
///
/// Mutation: refuse in the PN loop when the store is full (the code before 2026-11-12) — the
/// turned message is refused and this reddens.
#[test]
fn test_previous_chain_gap_wider_than_the_store_is_read_across_the_dh_step() {
    let (mut alice, mut bob) = make_session_pair(
        "aaaaaaaa-0000-4000-8000-000000000019",
        "bbbbbbbb-0000-4000-8000-00000000001a",
    );
    let limit = limits::MAX_SKIPPED_MESSAGES as usize;
    let first = alice.encrypt(b"first", NOW).unwrap();
    assert_eq!(bob.decrypt(&first, NOW).unwrap(), b"first");
    let (lost, turned) = turn_alice_after_unread(&mut alice, &mut bob, limit + 1);

    assert_eq!(bob.decrypt(&turned, NOW).unwrap(), b"turned");
    assert_eq!(bob.skipped_keys.len(), limit);
    assert_eq!(
        bob.decrypt(&lost[limit], NOW).unwrap(),
        format!("lost-{limit}").as_bytes()
    );
    assert_eq!(bob.decrypt(&lost[1], NOW).unwrap(), b"lost-1");
    assert!(
        bob.decrypt(&lost[0], NOW).is_err(),
        "the oldest of the PN gap is not kept"
    );
}

/// With the store full, a PN gap of one costs the oldest stored key.
///
/// Mutation: make `SkippedKeys::make_room` a no-op — the store ends at `limit + 1` and this
/// reddens.
#[test]
fn test_full_skipped_store_drops_its_oldest_key_for_a_previous_chain_gap() {
    let (mut alice, mut bob) = make_session_pair(
        "aaaaaaaa-0000-4000-8000-00000000001b",
        "bbbbbbbb-0000-4000-8000-00000000001c",
    );
    let limit = limits::MAX_SKIPPED_MESSAGES as usize;
    let sent = fill_skipped_store(&mut alice, &mut bob);
    let (lost, turned) = turn_alice_after_unread(&mut alice, &mut bob, 1);

    assert_eq!(bob.decrypt(&turned, NOW).unwrap(), b"turned");
    assert_eq!(bob.skipped_keys.len(), limit);
    assert_eq!(bob.decrypt(&lost[0], NOW).unwrap(), b"lost-0");
    assert_eq!(bob.decrypt(&sent[1], NOW).unwrap(), b"msg-1");
    assert!(
        bob.decrypt(&sent[0], NOW).is_err(),
        "the oldest key made the room"
    );
}

// ══════════════════════════════════════════════════════════════════════════
// AD version: one, no fallback (SEC-006)
//
// From 2026-05-18 to 0.24.2 a failed decrypt was retried with AD v2 for writers that
// predated the bump. Every session this build opens is PQXDH v2 (2026-09-25), so no
// writer of v2 AD can reach it; the retry was removed rather than left to double the
// work of every failure.
// ══════════════════════════════════════════════════════════════════════════

/// A message sealed under AD v2 is refused, not retried under the old version.
#[test]
fn test_ad_v2_message_is_refused() {
    use crate::traffic_protection::padding::pad_message_default;

    let alice_uuid = "aaaaaaaa-0000-4000-8000-000000000031";
    let bob_uuid = "bbbbbbbb-0000-4000-8000-000000000032";
    let (_alice, mut bob) = make_session_pair(alice_uuid, bob_uuid);

    // Bob is the receiver. His decrypt-side AD is:
    //   ad_version || contact_id (alice) || local_user_id (bob) || session_id || dh_pub || msg_num
    let session_id_bytes = hex::decode(bob.session_id()).unwrap();

    // Synthetic message key and wire fields (not derived from the real ratchet chain).
    let message_key = ClassicSuiteProvider::aead_key_from_bytes(vec![0x42u8; 32]);
    let dh_public_key = [0xABu8; 32];
    let nonce = [0; 12];
    let message_number: u32 = 7;

    let plaintext = b"hello from old client";
    let padded = pad_message_default(plaintext).unwrap();

    // Build v2 AD — the version before the 2026-05-18 bump.
    let mut ad_v2: Vec<u8> = Vec::new();
    ad_v2.push(2u8);
    ad_v2.extend_from_slice(alice_uuid.as_bytes()); // contact_id
    ad_v2.extend_from_slice(bob_uuid.as_bytes()); // local_user_id
    ad_v2.extend_from_slice(&session_id_bytes);
    ad_v2.extend_from_slice(&dh_public_key);
    ad_v2.extend_from_slice(&message_number.to_be_bytes());

    let ciphertext = ClassicSuiteProvider::aead_encrypt(&message_key, &nonce, &padded, &ad_v2)
        .expect("test AEAD encrypt with v2 AD failed");

    let old_msg = EncryptedRatchetMessage {
        dh_public_key,
        message_number,
        ciphertext,
        nonce,
        previous_chain_length: 0,
        suite_id: SuiteID::CLASSIC.as_u16(),
        pq_message_epoch: 0,
        pq_key_index: 0,
        pq_ratchet_field: None,
        identity_proof_ciphertext: None,
        ad_version: AD_VERSION_LEGACY,
    };

    let result = bob.decrypt_with_key(&message_key, &old_msg, NOW);
    assert!(
        result.is_err(),
        "a message sealed under AD v2 must not open: {:?}",
        result
            .ok()
            .map(|p| String::from_utf8_lossy(&p).into_owned())
    );
}

/// Current AD version (v3) messages must still decrypt normally (no regression).
#[test]
fn test_ad_v3_normal_path_unaffected() {
    let alice_uuid = "aaaaaaaa-0000-4000-8000-000000000033";
    let bob_uuid = "bbbbbbbb-0000-4000-8000-000000000034";
    let (mut alice, mut bob) = make_session_pair(alice_uuid, bob_uuid);

    let msg = alice.encrypt(b"v3 normal message", NOW).unwrap();
    assert_eq!(bob.decrypt(&msg, NOW).unwrap(), b"v3 normal message");

    let reply = bob.encrypt(b"v3 reply", NOW).unwrap();
    assert_eq!(alice.decrypt(&reply, NOW).unwrap(), b"v3 reply");
}

// ── Sparse continuous PQ ratchet (suite_id = PQ_RATCHET) ─────────────────────
//
// SPQR-style construction (see construct-docs/decisions/
// pq-ratchet-spqr-message-key-mixing.md): the PQ layer never touches the DR
// root key. Completed epoch secrets are mixed into *message keys* only, and
// every suite-3 message carries the epoch tag it was encrypted under, so both
// sides always mix the exact same secret for the same message — interleaving
// and reordering are handled by tags + the classical skipped-key machinery,
// not by a shared-moment assumption. These tests drive the full construction
// through the real `encrypt()`/`decrypt()` path.

/// Session pair on `SuiteID::PQ_RATCHET` — same bootstrap as
/// `make_session_pair`, different suite. Alice is the DR initiator and thus
/// the (sole) PQ exchange initiator.
fn make_pq_session_pair(
    alice_uuid: &str,
    bob_uuid: &str,
) -> (
    DoubleRatchetSession<ClassicSuiteProvider>,
    DoubleRatchetSession<ClassicSuiteProvider>,
) {
    let (alice_priv, alice_pub) = ClassicSuiteProvider::generate_kem_keys().unwrap();
    let (bundle, bob_priv, bob_spk_priv, bob_pub) = make_bob_bundle();

    let (rk_alice, init_state) =
        X3DHProtocol::<ClassicSuiteProvider>::perform_as_initiator(&alice_priv, &bundle, None)
            .unwrap();
    let mut alice = DoubleRatchetSession::<ClassicSuiteProvider>::new_initiator_session(
        &rk_alice,
        init_state,
        &bob_pub,
        bob_uuid.to_string(),
        alice_uuid.to_string(),
        SuiteID::PQ_RATCHET,
        NOW,
    )
    .unwrap();
    let msg0 = alice.encrypt(b"session-init-ping", NOW).unwrap();
    assert_eq!(msg0.suite_id, SuiteID::PQ_RATCHET.as_u16());
    assert_eq!(msg0.pq_message_epoch, 0, "no PQ epoch at bootstrap");

    let alice_eph = ClassicSuiteProvider::kem_public_key_from_bytes(msg0.dh_public_key.to_vec());
    let rk_bob = X3DHProtocol::<ClassicSuiteProvider>::perform_as_responder(
        &bob_priv,
        &bob_spk_priv,
        &alice_pub,
        &alice_eph,
        None,
        None,
    )
    .unwrap();
    let (bob, _) = DoubleRatchetSession::<ClassicSuiteProvider>::new_responder_session(
        &rk_bob,
        &bob_priv,
        &msg0,
        alice_uuid.to_string(),
        bob_uuid.to_string(),
        NOW,
    )
    .unwrap();

    assert!(alice.is_pq_initiator, "initiator drives the PQ cadence");
    assert!(!bob.is_pq_initiator, "responder only answers");
    (alice, bob)
}

/// One full conversational round: Alice → Bob, then Bob → Alice. Each
/// direction change triggers a DH ratchet turn on the receiving side, which is
/// what drives the PQ cadence. Panics if either decrypt fails.
fn pq_round(
    alice: &mut DoubleRatchetSession<ClassicSuiteProvider>,
    bob: &mut DoubleRatchetSession<ClassicSuiteProvider>,
    label: &str,
) {
    let m = alice
        .encrypt(format!("a->b {label}").as_bytes(), NOW)
        .unwrap();
    bob.decrypt(&m, NOW)
        .unwrap_or_else(|e| panic!("bob failed to decrypt a->b {label}: {e}"));
    let r = bob
        .encrypt(format!("b->a {label}").as_bytes(), NOW)
        .unwrap();
    alice
        .decrypt(&r, NOW)
        .unwrap_or_else(|e| panic!("alice failed to decrypt b->a {label}: {e}"));
}

/// Drive a fresh pair up to (at least) the given completed epoch, panicking if
/// it takes unreasonably long. Returns the number of rounds it took.
fn pq_drive_to_epoch(
    alice: &mut DoubleRatchetSession<ClassicSuiteProvider>,
    bob: &mut DoubleRatchetSession<ClassicSuiteProvider>,
    epoch: u32,
) -> u32 {
    let interval = limits::PQ_RATCHET_INTERVAL;
    let budget = (interval + 4) * epoch;
    for round in 1..=budget {
        pq_round(alice, bob, &format!("drive round {round}"));
        if alice.current_pq_epoch >= epoch && bob.current_pq_epoch >= epoch {
            return round;
        }
    }
    panic!(
        "epoch {epoch} not reached within {budget} rounds \
         (alice at {}, bob at {})",
        alice.current_pq_epoch, bob.current_pq_epoch
    );
}

type Dr = DoubleRatchetSession<ClassicSuiteProvider>;

/// This side's chain of `epoch` in the initiator→responder direction (`i2r`) or back — its send
/// chain for its own direction, its receive chain for the other. Provisional (responder, not yet
/// promoted) chains count.
fn pq_chain(s: &Dr, epoch: u32, i2r: bool) -> Option<super::PqChain> {
    let chains = s.pq_chains.iter().find(|c| c.epoch == epoch).or_else(|| {
        s.pending_pq_ciphertext
            .as_ref()
            .filter(|p| p.epoch == epoch)
            .map(|p| &p.chains)
    })?;
    if i2r == s.is_pq_initiator {
        chains.send.clone()
    } else {
        Some(chains.recv.clone())
    }
}

/// The key a chain yields at `index`; `None` if the chain is already past it.
fn pq_key_at(mut chain: super::PqChain, index: u32) -> Option<Vec<u8>> {
    if chain.index > index {
        return None;
    }
    loop {
        let (i, key) = Dr::pq_chain_step(&mut chain).ok()?;
        if i == index {
            return Some(key);
        }
    }
}

/// Two sessions hold the same chains of `epoch`: every direction both still hold yields the same
/// key at the further of their two positions.
fn assert_pq_epoch_agrees(a: &Dr, b: &Dr, epoch: u32) {
    let mut compared = 0;
    for i2r in [true, false] {
        let (Some(x), Some(y)) = (pq_chain(a, epoch, i2r), pq_chain(b, epoch, i2r)) else {
            continue;
        };
        let at = x.index.max(y.index);
        assert_eq!(
            pq_key_at(x, at),
            pq_key_at(y, at),
            "epoch {epoch} chain (i2r={i2r}) must be the same on both sides"
        );
        compared += 1;
    }
    assert!(
        compared > 0,
        "no chain of epoch {epoch} is held on both sides"
    );
}

/// The §A.2 blocker test: a full conversation on the PQ-ratchet suite through the real
/// encrypt/decrypt path, past multiple cadence firings, with every message
/// decrypting and both sides converging on identical epoch chains. Under the
/// removed root-key fold this scenario bricked at the first cadence firing.
#[test]
fn test_pq_ratchet_full_conversation_advances_epochs() {
    let (mut alice, mut bob) = make_pq_session_pair(
        "aaaaaaaa-0000-4000-8000-0000000000b1",
        "bbbbbbbb-0000-4000-8000-0000000000b2",
    );

    pq_drive_to_epoch(&mut alice, &mut bob, 2);

    assert_eq!(alice.current_pq_epoch, 2);
    assert_eq!(bob.current_pq_epoch, 2);
    // Epoch 2 sends, and both sides agree on it. Epoch 1 only reads late messages now: neither
    // side can derive another key it would send on it.
    assert_pq_epoch_agrees(&alice, &bob, 2);
    assert!(
        pq_chain(&alice, 1, true).is_none() && pq_chain(&bob, 1, false).is_none(),
        "both sides stopped sending on epoch 1 when epoch 2 began"
    );
    assert!(
        pq_chain(&bob, 1, true).is_some() && pq_chain(&alice, 1, false).is_some(),
        "epoch 1 keeps its receive chains for late messages"
    );
    assert_ne!(
        pq_chain(&alice, 1, false).unwrap().key,
        pq_chain(&alice, 2, false).unwrap().key,
        "each epoch must contribute fresh key material"
    );

    // Conversation continues normally after multiple mixes.
    pq_round(&mut alice, &mut bob, "post-epoch-2");
}

/// The PQ secret must actually participate in the message key: corrupting one
/// side's epoch secret must make decryption fail (and roll back cleanly).
#[test]
fn test_pq_ratchet_secret_participates_in_message_key() {
    let (mut alice, mut bob) = make_pq_session_pair(
        "aaaaaaaa-0000-4000-8000-0000000000b3",
        "bbbbbbbb-0000-4000-8000-0000000000b4",
    );
    pq_drive_to_epoch(&mut alice, &mut bob, 1);

    // Corrupt Bob's receive chain of epoch 1.
    let original = {
        let chains = bob
            .pq_chains
            .iter_mut()
            .find(|c| c.epoch == 1)
            .expect("bob holds epoch 1");
        std::mem::replace(&mut chains.recv.key, vec![0u8; 32])
    };

    let msg = alice.encrypt(b"tagged with epoch 1", NOW).unwrap();
    assert_eq!(msg.pq_message_epoch, 1);
    assert!(
        bob.decrypt(&msg, NOW).is_err(),
        "a wrong epoch secret must fail AEAD — the PQ mix is load-bearing"
    );

    // Restore the real chain: the same message must now decrypt (proves the
    // failed attempt rolled back chain state instead of corrupting it).
    bob.pq_chains
        .iter_mut()
        .find(|c| c.epoch == 1)
        .unwrap()
        .recv
        .key = original;
    assert_eq!(bob.decrypt(&msg, NOW).unwrap(), b"tagged with epoch 1");
}

/// Tampering with the epoch tag on the wire must reject the message (key
/// mismatch / unknown epoch), and the session must survive for a clean retry.
#[test]
fn test_pq_ratchet_tampered_epoch_tag_rejected_then_recovers() {
    let (mut alice, mut bob) = make_pq_session_pair(
        "aaaaaaaa-0000-4000-8000-0000000000b5",
        "bbbbbbbb-0000-4000-8000-0000000000b6",
    );
    pq_drive_to_epoch(&mut alice, &mut bob, 1);

    let msg = alice.encrypt(b"epoch tag integrity", NOW).unwrap();
    assert_eq!(msg.pq_message_epoch, 1);

    let mut tampered = msg.clone();
    tampered.pq_message_epoch = 0; // "skip the PQ mix" downgrade attempt
    assert!(
        bob.decrypt(&tampered, NOW).is_err(),
        "downgraded tag must not decrypt"
    );

    let mut tampered_up = msg.clone();
    tampered_up.pq_message_epoch = 9; // unknown epoch
    assert!(
        bob.decrypt(&tampered_up, NOW).is_err(),
        "unknown epoch tag must be rejected before AEAD"
    );

    // The untampered original still decrypts — state was rolled back both times.
    assert_eq!(bob.decrypt(&msg, NOW).unwrap(), b"epoch tag integrity");
}

/// Interleaving: reordered delivery across the epoch-activation boundary.
/// Bob receives a message tagged with the *new* epoch before an older message
/// tagged with the *previous* epoch (classical skipped-key path) — both must
/// decrypt, and promotion must not disturb the older message's key.
#[test]
fn test_pq_ratchet_reordered_delivery_across_epoch_boundary() {
    let (mut alice, mut bob) = make_pq_session_pair(
        "aaaaaaaa-0000-4000-8000-0000000000b7",
        "bbbbbbbb-0000-4000-8000-0000000000b8",
    );
    let interval = limits::PQ_RATCHET_INTERVAL;

    // Drive until Alice has an exchange in flight (EK pending).
    for round in 1..=(interval + 2) {
        pq_round(&mut alice, &mut bob, &format!("warmup {round}"));
        if alice.pending_pq_exchange.is_some() {
            break;
        }
    }
    assert!(alice.pending_pq_exchange.is_some(), "EK must be in flight");

    // Alice sends m_old (still tagged with the pre-completion epoch, carrying
    // the EK). We withhold it.
    let m_old = alice.encrypt(b"held back, old epoch tag", NOW).unwrap();
    let old_tag = m_old.pq_message_epoch;

    // Deliver a *copy* of the same EK via the next message so the exchange
    // completes despite m_old being delayed (resend-until-ack).
    let m_ek = alice.encrypt(b"ek resend carrier", NOW).unwrap();
    assert!(matches!(
        m_ek.pq_ratchet_field,
        Some(PqRatchetWireField::PublicKey { .. })
    ));
    bob.decrypt(&m_ek, NOW).unwrap();
    let r_ct = bob.encrypt(b"ct carrier", NOW).unwrap();
    assert!(matches!(
        r_ct.pq_ratchet_field,
        Some(PqRatchetWireField::Ciphertext { .. })
    ));
    alice.decrypt(&r_ct, NOW).unwrap();
    let new_epoch = alice.current_pq_epoch;
    assert_eq!(new_epoch, old_tag + 1, "alice activated the new epoch");

    // Alice's next message is tagged with the new epoch; deliver it first.
    let m_new = alice.encrypt(b"new epoch, delivered early", NOW).unwrap();
    assert_eq!(m_new.pq_message_epoch, new_epoch);
    assert_eq!(
        bob.decrypt(&m_new, NOW).unwrap(),
        b"new epoch, delivered early"
    );
    assert_eq!(
        bob.current_pq_epoch, new_epoch,
        "first new-epoch tag promotes bob's provisional secret"
    );

    // Now the delayed old-epoch message arrives (skipped-key path) — must
    // still decrypt with the *old* epoch's mix.
    assert_eq!(
        bob.decrypt(&m_old, NOW).unwrap(),
        b"held back, old epoch tag"
    );
}

/// A lost EK-carrying message is healed by re-attachment on the next message.
#[test]
fn test_pq_ratchet_lost_ek_carrier_healed_by_resend() {
    let (mut alice, mut bob) = make_pq_session_pair(
        "aaaaaaaa-0000-4000-8000-0000000000b9",
        "bbbbbbbb-0000-4000-8000-0000000000c0",
    );
    let interval = limits::PQ_RATCHET_INTERVAL;
    for round in 1..=(interval + 2) {
        pq_round(&mut alice, &mut bob, &format!("warmup {round}"));
        if alice.pending_pq_exchange.is_some() {
            break;
        }
    }
    assert!(alice.pending_pq_exchange.is_some());

    // First EK carrier is lost in transit.
    let _lost = alice.encrypt(b"lost in transit", NOW).unwrap();

    // Next message re-attaches the same EK; the exchange completes normally.
    let m2 = alice.encrypt(b"ek retry", NOW).unwrap();
    assert!(matches!(
        m2.pq_ratchet_field,
        Some(PqRatchetWireField::PublicKey { .. })
    ));
    bob.decrypt(&m2, NOW).unwrap();
    let r = bob.encrypt(b"ct reply", NOW).unwrap();
    alice.decrypt(&r, NOW).unwrap();
    assert_eq!(alice.current_pq_epoch, 1, "exchange completed despite loss");

    pq_round(&mut alice, &mut bob, "post-loss convergence");
    assert_eq!(bob.current_pq_epoch, 1);
    assert_pq_epoch_agrees(&alice, &bob, 1);
}

/// A lost CT-carrying reply is healed the same way: the responder re-attaches
/// the ciphertext to every message until the initiator's tag acknowledges it.
#[test]
fn test_pq_ratchet_lost_ct_carrier_healed_by_resend() {
    let (mut alice, mut bob) = make_pq_session_pair(
        "aaaaaaaa-0000-4000-8000-0000000000c1",
        "bbbbbbbb-0000-4000-8000-0000000000c2",
    );
    let interval = limits::PQ_RATCHET_INTERVAL;
    for round in 1..=(interval + 2) {
        pq_round(&mut alice, &mut bob, &format!("warmup {round}"));
        if alice.pending_pq_exchange.is_some() {
            break;
        }
    }

    let m_ek = alice.encrypt(b"ek carrier", NOW).unwrap();
    bob.decrypt(&m_ek, NOW).unwrap();

    // Bob's first CT carrier is lost.
    let _lost_ct = bob.encrypt(b"lost ct carrier", NOW).unwrap();
    // His next message still carries the CT (no ack seen yet).
    let r2 = bob.encrypt(b"ct retry", NOW).unwrap();
    assert!(matches!(
        r2.pq_ratchet_field,
        Some(PqRatchetWireField::Ciphertext { .. })
    ));
    alice.decrypt(&r2, NOW).unwrap();
    assert_eq!(alice.current_pq_epoch, 1);

    pq_round(&mut alice, &mut bob, "post-ct-loss convergence");
    assert_eq!(bob.current_pq_epoch, 1);
    assert_pq_epoch_agrees(&alice, &bob, 1);
}

/// Duplicate EK delivery must NOT re-encapsulate: re-encapsulating would
/// silently replace the provisional secret the first ciphertext committed to.
#[test]
fn test_pq_ratchet_duplicate_ek_is_idempotent() {
    let (mut alice, mut bob) = make_pq_session_pair(
        "aaaaaaaa-0000-4000-8000-0000000000c3",
        "bbbbbbbb-0000-4000-8000-0000000000c4",
    );
    let interval = limits::PQ_RATCHET_INTERVAL;
    for round in 1..=(interval + 2) {
        pq_round(&mut alice, &mut bob, &format!("warmup {round}"));
        if alice.pending_pq_exchange.is_some() {
            break;
        }
    }

    let m1 = alice.encrypt(b"ek carrier 1", NOW).unwrap();
    bob.decrypt(&m1, NOW).unwrap();
    let (ct_before, secret_before) = {
        let p = bob.pending_pq_ciphertext.as_ref().unwrap();
        (p.ciphertext.clone(), p.chains.recv.key.clone())
    };

    // Same EK arrives again on the next message.
    let m2 = alice.encrypt(b"ek carrier 2", NOW).unwrap();
    assert!(matches!(
        m2.pq_ratchet_field,
        Some(PqRatchetWireField::PublicKey { .. })
    ));
    bob.decrypt(&m2, NOW).unwrap();
    let p = bob.pending_pq_ciphertext.as_ref().unwrap();
    assert_eq!(
        p.ciphertext, ct_before,
        "duplicate EK must not re-encapsulate"
    );
    assert_eq!(
        p.chains.recv.key, secret_before,
        "provisional chains must be stable"
    );
}

/// Abandon + re-propose: a ciphertext built against an abandoned keypair is
/// rejected by `ek_hash`, and the re-proposed exchange (same epoch id, fresh
/// keypair) completes cleanly.
#[test]
fn test_pq_ratchet_stale_ct_for_abandoned_keypair_ignored() {
    let (mut alice, mut bob) = make_pq_session_pair(
        "aaaaaaaa-0000-4000-8000-0000000000c5",
        "bbbbbbbb-0000-4000-8000-0000000000c6",
    );
    let interval = limits::PQ_RATCHET_INTERVAL;
    for round in 1..=(interval + 2) {
        pq_round(&mut alice, &mut bob, &format!("warmup {round}"));
        if alice.pending_pq_exchange.is_some() {
            break;
        }
    }

    // Bob encapsulates against the original EK.
    let m1 = alice.encrypt(b"original ek", NOW).unwrap();
    bob.decrypt(&m1, NOW).unwrap();
    let stale_ct_msg = bob.encrypt(b"stale ct carrier", NOW).unwrap();

    // Alice's exchange times out and is abandoned; the next cadence firing
    // re-proposes the same epoch id with a fresh keypair.
    let max_age = limits::MAX_SKIPPED_MESSAGE_AGE_SECONDS;
    let later = NOW + max_age + 3600;
    alice.pq_turns_since_mix = interval - 1;
    let old_public = alice
        .pending_pq_exchange
        .as_ref()
        .unwrap()
        .keypair
        .public
        .clone();
    alice.maybe_advance_pq_ratchet(later).unwrap();
    let new_exchange = alice.pending_pq_exchange.as_ref().expect("re-proposed");
    assert_eq!(new_exchange.epoch, 1, "same epoch id is reused");
    assert_ne!(new_exchange.keypair.public, old_public, "fresh keypair");

    // The stale ciphertext arrives — ek_hash mismatch, must be ignored.
    alice.decrypt(&stale_ct_msg, NOW).unwrap();
    assert_eq!(
        alice.current_pq_epoch, 0,
        "stale CT must not activate an epoch"
    );
    assert!(
        alice.pending_pq_exchange.is_some(),
        "re-proposed exchange must survive the stale CT"
    );

    // The fresh EK reaches Bob (replacing his stale provisional state), and
    // the exchange completes end-to-end.
    let m_new_ek = alice.encrypt(b"fresh ek", NOW).unwrap();
    bob.decrypt(&m_new_ek, NOW).unwrap();
    let r_new_ct = bob.encrypt(b"fresh ct", NOW).unwrap();
    alice.decrypt(&r_new_ct, NOW).unwrap();
    assert_eq!(alice.current_pq_epoch, 1);
    pq_round(&mut alice, &mut bob, "post-reproposal convergence");
    assert_eq!(bob.current_pq_epoch, 1);
    assert_pq_epoch_agrees(&alice, &bob, 1);
}

/// A malformed EK must be logged-and-dropped without affecting classical
/// delivery of the message that carried it (fail-open on the PQ bonus layer,
/// fail-closed stays reserved for the classical layer).
#[test]
fn test_pq_ratchet_malformed_field_does_not_block_classical() {
    let (mut alice, mut bob) = make_pq_session_pair(
        "aaaaaaaa-0000-4000-8000-0000000000c7",
        "bbbbbbbb-0000-4000-8000-0000000000c8",
    );

    let mut msg = alice.encrypt(b"carrier of garbage", NOW).unwrap();
    msg.pq_ratchet_field = Some(PqRatchetWireField::PublicKey {
        epoch: 1,
        key: vec![0u8; 10], // not a valid ML-KEM-768 public key
    });
    assert_eq!(
        bob.decrypt(&msg, NOW).unwrap(),
        b"carrier of garbage",
        "classical content must be delivered despite the bad PQ field"
    );
    assert!(
        bob.pending_pq_ciphertext.is_none(),
        "garbage must not create provisional state"
    );
}

/// Existing `CLASSIC`/`PQ_HYBRID` sessions must see zero behavior change: the
/// sparse ratchet is strictly opt-in via `suite_id == PQ_RATCHET`.
#[test]
fn test_pq_ratchet_noop_on_non_pq_ratchet_suite() {
    let (mut alice, _bob) = make_session_pair(
        "aaaaaaaa-0000-4000-8000-0000000000a1",
        "bbbbbbbb-0000-4000-8000-0000000000a2",
    );
    assert_eq!(alice.suite_id, SuiteID::CLASSIC);

    for _ in 0..100 {
        alice.maybe_advance_pq_ratchet(NOW).unwrap();
    }

    assert_eq!(
        alice.pq_turns_since_mix, 0,
        "counter must never advance off PQ_RATCHET"
    );
    assert!(alice.pending_pq_exchange.is_none());
    assert!(alice.pending_pq_ciphertext.is_none());
    assert_eq!(alice.current_pq_epoch, 0);
}

/// Single-initiator discipline: the responder never starts an exchange no
/// matter how many turns pass.
#[test]
fn test_pq_ratchet_responder_never_initiates() {
    let (mut alice, mut bob) = make_pq_session_pair(
        "aaaaaaaa-0000-4000-8000-0000000000c9",
        "bbbbbbbb-0000-4000-8000-0000000000d0",
    );
    let interval = limits::PQ_RATCHET_INTERVAL;
    for round in 1..=(interval * 2) {
        pq_round(&mut alice, &mut bob, &format!("round {round}"));
        assert!(
            bob.pending_pq_exchange.is_none(),
            "responder must never generate an EK proposal"
        );
    }
}

/// Cadence: the initiator starts an exchange on exactly the configured turn.
#[test]
fn test_pq_ratchet_cadence_fires_after_default_interval() {
    let (mut alice, _bob) = make_pq_session_pair(
        "aaaaaaaa-0000-4000-8000-0000000000d1",
        "bbbbbbbb-0000-4000-8000-0000000000d2",
    );
    let interval = limits::PQ_RATCHET_INTERVAL;

    alice.pq_turns_since_mix = interval - 2;
    alice.maybe_advance_pq_ratchet(NOW).unwrap();
    assert!(
        alice.pending_pq_exchange.is_none(),
        "no exchange before the {interval}th turn"
    );
    alice.maybe_advance_pq_ratchet(NOW).unwrap();
    let ex = alice
        .pending_pq_exchange
        .as_ref()
        .expect("must start an exchange exactly on the interval-th turn");
    assert_eq!(ex.epoch, 1, "first proposal targets epoch 1");
    assert_eq!(
        alice.pq_turns_since_mix, 0,
        "counter resets once an exchange starts"
    );
}

/// Chain retention is bounded: the current epoch and the one before it, and only the current one
/// sends.
#[test]
fn test_pq_ratchet_chain_retention_bounded() {
    let (mut alice, _bob) = make_pq_session_pair(
        "aaaaaaaa-0000-4000-8000-0000000000d3",
        "bbbbbbbb-0000-4000-8000-0000000000d4",
    );
    let last = super::PQ_CHAIN_RETENTION as u32 + 2;
    for epoch in 1..=last {
        let chains = DoubleRatchetSession::<ClassicSuiteProvider>::pq_epoch_chains(
            &[epoch as u8; 32],
            epoch,
            true,
        )
        .unwrap();
        alice.insert_pq_epoch_chains(chains);
    }
    let kept: Vec<u32> = alice.pq_chains.iter().map(|c| c.epoch).collect();
    assert_eq!(kept, [last - 1, last], "oldest evicted");
    assert!(
        alice.pq_chains[0].send.is_none(),
        "an older epoch no longer sends"
    );
    assert!(alice.pq_chains[1].send.is_some());
}

// ── PQ ratchet state persistence (step 3 of the activation sequence) ─────────
//
// A restored suite-3 session must behave identically to the live one: keep
// mixing the right epoch secrets, complete in-flight exchanges, and keep
// driving the cadence. The critical field is the responder's provisional
// secret (pending ciphertext) — after the initiator activates an epoch it is
// the responder's only copy, so dropping it on restore bricks the epoch.

/// A live session through the full production path: record → CFE envelope → record → session.
fn cfe_round_trip(
    session: &DoubleRatchetSession<ClassicSuiteProvider>,
) -> DoubleRatchetSession<ClassicSuiteProvider> {
    let record = session.to_record().unwrap();
    let bytes = crate::cfe::encode(crate::cfe::CfeMessageType::SessionState, &record).unwrap();
    let decoded = crate::cfe::decode_as::<crate::cfe::CfeSessionStateV1>(
        &bytes,
        crate::cfe::CfeMessageType::SessionState,
    )
    .unwrap();
    DoubleRatchetSession::from_record(decoded, NOW).unwrap()
}

/// Every field of a record comes back from a loaded session, and the fields a swap would hide
/// (written and read under the wrong name alike) are checked against the session itself.
///
/// Mutation: write a constant for any field in `to_record`, ignore any in `from_record`, or swap
/// two keys or two lengths in both.
#[test]
fn every_record_field_survives_a_load() {
    use crate::cfe::*;
    use crate::crypto::SecretBytes;
    use crate::crypto::kyber_prekey_auth::{PqAuthentication, PqHandshake};
    let key = |n: u8| SecretBytes::from(vec![n; 32]);
    let now = NOW;
    let chains = |epoch, n: u8, send: bool| CfePqEpochChainsV2 {
        epoch,
        send: send.then(|| CfePqChainV2 {
            index: u32::from(n),
            key: key(n),
        }),
        recv: CfePqChainV2 {
            index: u32::from(n) + 1,
            key: key(n + 1),
        },
    };
    let record = CfeSessionStateV1 {
        ver: 1,
        suite_id: SuiteID::PQ_RATCHET.as_u16() as u8,
        contact_id: "bob".into(),
        local_uid: "alice".into(),
        session_id: vec![0x1A; 16].into(),
        rk: key(1),
        sck: key(2),
        rck: key(3),
        scl: 11,
        rcl: 12,
        psl: 13,
        dh_priv: Some(key(4)),
        dh_pub: vec![5; 32].into(),
        rdh_pub: Some(vec![6; 32].into()),
        skipped: vec![CfeSkippedKeyEntryV1 {
            dh_pub: vec![7; 32].into(),
            msg_number: 14,
            key_bytes: key(8),
            timestamp: now - 1,
        }],
        left_chains: vec![CfeLeftChainV1 {
            dh_pub: vec![9; 32].into(),
            reached: 15,
        }],
        prekey_header: Some(CfePrekeyHeaderV1 {
            one_time_prekey_id: 16,
            kyber_prekey_id: 17,
            kem_ciphertext: vec![18].into(),
            kem_identity: vec![19].into(),
        }),
        pq_handshake: Some(PqHandshake::DeferredV1.as_u8()),
        last_ratchet_at: 20,
        peer_ad_version: AD_VERSION_HEADER,
        pq_authentication: PqAuthentication::Received.as_u8(),
        pq_applied: Some(true),
        identity_proof_awaiting: false,
        identity_proof_ciphertext: Some(vec![21].into()),
        pqr: Some(CfePqRatchetStateV2 {
            is_initiator: true,
            current_epoch: 2,
            chains: vec![chains(1, 30, false), chains(2, 40, true)],
            skipped: vec![CfePqSkippedKeyV2 {
                epoch: 1,
                index: 22,
                key: key(23),
                at: now - 2,
            }],
            pending_exchange: None,
            pending_ciphertext: Some(CfePqPendingCiphertextV2 {
                epoch: 3,
                ek_hash: vec![24; 8].into(),
                ciphertext: vec![25; 1088].into(),
                chains: chains(3, 50, true),
            }),
            pending_since: 26,
            turns_since_mix: 27,
            epoch_since: 28,
        }),
        previous: Vec::new(),
        retired: None,
    };

    let session = Dr::from_record(record.clone(), NOW).unwrap();
    assert!(session.to_record().unwrap() == record);
    assert_eq!(session.root_key.as_ref() as &[u8], [1; 32]);
    assert_eq!(session.sending_chain_key.as_ref() as &[u8], [2; 32]);
    assert_eq!(session.receiving_chain_key.as_ref() as &[u8], [3; 32]);
    assert_eq!(session.sending_chain_length, 11);
    assert_eq!(session.receiving_chain_length, 12);
    assert_eq!(session.previous_sending_length, 13);
    assert_eq!(session.pq_pending_since, 26);
    assert_eq!(session.pq_epoch_since, 28);

    // The two states a responder's record cannot hold.
    let mut record = record;
    record.identity_proof_ciphertext = None;
    record.identity_proof_awaiting = true;
    let pq = record.pqr.as_mut().unwrap();
    pq.pending_ciphertext = None;
    pq.pending_exchange = Some(CfePqPendingExchangeV1 {
        epoch: 3,
        public: vec![29; super::storage::MLKEM768_PUBLIC_LEN].into(),
        secret: vec![31; super::storage::MLKEM768_SECRET_LEN].into(),
    });
    let session = Dr::from_record(record.clone(), NOW).unwrap();
    assert!(session.to_record().unwrap() == record);
}

/// A restored session still opens a delayed message from its skipped classical and PQ keys.
#[test]
fn a_restored_session_reads_a_delayed_message() {
    let (mut alice, mut bob) = make_pq_session_pair("alice", "bob");
    pq_drive_to_epoch(&mut alice, &mut bob, 1);
    let late = alice.encrypt(b"delayed", NOW).unwrap();
    for _ in 0..7 {
        let _held = alice.encrypt(b"held", NOW).unwrap();
    }
    let ahead = alice.encrypt(b"ahead", NOW).unwrap();
    assert_eq!(bob.decrypt(&ahead, NOW).unwrap(), b"ahead");
    assert_eq!(bob.skipped_keys.len(), 8);
    assert_eq!(bob.pq_skipped_keys.len(), 8);
    let mut restored = cfe_round_trip(&bob);
    assert_eq!(restored.decrypt(&late, NOW).unwrap(), b"delayed");
    let reply = restored.encrypt(b"continued", NOW).unwrap();
    assert_eq!(alice.decrypt(&reply, NOW).unwrap(), b"continued");
}

/// The scan the next test relies on sees an unwiped copy, and does not see a wiped one.
#[test]
fn freed_secret_scan_sees_a_copy_freed_unwiped() {
    use crate::crypto::SecretBytes;
    use crate::freed_secret_scan::freed_blocks_holding;
    let secret = vec![0xA5; 32];
    let plain = freed_blocks_holding(std::slice::from_ref(&secret), || {
        drop(std::hint::black_box(secret.clone()));
    });
    assert_eq!(
        plain, 1,
        "a plain Vec copy is freed still holding the secret"
    );
    let wiped = freed_blocks_holding(std::slice::from_ref(&secret), || {
        drop(std::hint::black_box(SecretBytes::from_slice(&secret)));
    });
    assert_eq!(wiped, 0, "a SecretBytes copy is wiped before it is freed");
}

/// Every decrypt copies the session and drops the old one (on success) or the copy (on a refusal),
/// and ageing out drops the keys themselves. Until 2026-11-21 the PQ skipped keys were plain
/// `Vec<u8>` in both, so either drop handed copies of live message keys back to the allocator
/// unwiped.
#[test]
fn no_skipped_key_is_freed_unwiped() {
    use crate::freed_secret_scan::freed_blocks_holding;
    let (mut alice, mut bob) = make_pq_session_pair("alice", "bob");
    pq_drive_to_epoch(&mut alice, &mut bob, 1);
    for _ in 0..4 {
        let _held = alice.encrypt(b"held", NOW).unwrap();
    }
    let ahead = alice.encrypt(b"ahead", NOW).unwrap();
    assert_eq!(bob.decrypt(&ahead, NOW).unwrap(), b"ahead");
    let classical = bob.skipped_keys.iter().map(|(_, k, _)| k.expose().to_vec());
    let pq = bob
        .pq_skipped_keys
        .iter()
        .map(|(_, k, _)| k.expose().to_vec());
    let secrets: Vec<Vec<u8>> = classical.chain(pq).collect();
    assert_eq!(secrets.len(), 8, "the gap left four keys in each half");

    let next = alice.encrypt(b"next", NOW).unwrap();
    let mut forged = next.clone();
    forged.ciphertext[0] ^= 1;
    let on_refusal = freed_blocks_holding(&secrets, || {
        assert!(bob.decrypt(&forged, NOW).is_err());
    });
    assert_eq!(on_refusal, 0, "a refused message freed skipped keys");

    let on_success = freed_blocks_holding(&secrets, || {
        assert_eq!(bob.decrypt(&next, NOW).unwrap(), b"next");
    });
    assert_eq!(on_success, 0, "a read message freed skipped keys");
    assert_eq!((bob.skipped_keys.len(), bob.pq_skipped_keys.len()), (4, 4));

    let on_expiry = freed_blocks_holding(&secrets, || {
        bob.drop_expired_skipped_keys(NOW + limits::MAX_SKIPPED_MESSAGE_AGE_SECONDS);
    });
    assert_eq!(on_expiry, 0, "expired skipped keys were freed");
    assert_eq!((bob.skipped_keys.len(), bob.pq_skipped_keys.len()), (0, 0));
}

/// Main persistence test: both sides are serialized mid-exchange (initiator
/// holds a pending epoch-2 keypair, responder holds the provisional epoch-2
/// secret + ciphertext, not yet promoted), restored through the full CFE
/// path, and the conversation + exchange + cadence all continue seamlessly.
#[test]
fn test_pq_ratchet_state_survives_cfe_round_trip_mid_exchange() {
    let (mut alice, mut bob) = make_pq_session_pair(
        "aaaaaaaa-0000-4000-8000-0000000000e3",
        "bbbbbbbb-0000-4000-8000-0000000000e4",
    );
    let interval = limits::PQ_RATCHET_INTERVAL;

    // Reach epoch 1, then drive until the epoch-2 exchange is in flight.
    pq_drive_to_epoch(&mut alice, &mut bob, 1);
    for round in 1..=(interval + 2) {
        pq_round(&mut alice, &mut bob, &format!("toward epoch 2, {round}"));
        if alice.pending_pq_exchange.is_some() {
            break;
        }
    }
    assert!(alice.pending_pq_exchange.is_some(), "epoch-2 EK in flight");

    // Deliver the EK so Bob holds the provisional epoch-2 secret (unpromoted).
    let m_ek = alice.encrypt(b"ek carrier before snapshot", NOW).unwrap();
    bob.decrypt(&m_ek, NOW).unwrap();
    assert!(
        bob.pending_pq_ciphertext.is_some(),
        "provisional CT pending"
    );
    assert_eq!(bob.current_pq_epoch, 1, "not yet promoted");

    // Snapshot + restore BOTH sides through the full CFE path.
    let mut alice2 = cfe_round_trip(&alice);
    let mut bob2 = cfe_round_trip(&bob);
    drop(alice);
    drop(bob);

    assert!(
        alice2.is_pq_initiator,
        "initiator role must survive restore"
    );
    assert!(!bob2.is_pq_initiator);
    assert_eq!(alice2.current_pq_epoch, 1);
    assert_eq!(bob2.current_pq_epoch, 1);
    assert_pq_epoch_agrees(&alice2, &bob2, 1);
    assert!(
        alice2.pending_pq_exchange.is_some(),
        "in-flight exchange survives"
    );
    assert!(
        bob2.pending_pq_ciphertext.is_some(),
        "provisional secret + ciphertext survive (the critical field)"
    );

    // The exchange completes across the restore boundary.
    let r_ct = bob2.encrypt(b"ct after restore", NOW).unwrap();
    assert!(matches!(
        r_ct.pq_ratchet_field,
        Some(PqRatchetWireField::Ciphertext { .. })
    ));
    alice2.decrypt(&r_ct, NOW).unwrap();
    assert_eq!(
        alice2.current_pq_epoch, 2,
        "restored initiator completed epoch 2"
    );

    let m_tag2 = alice2.encrypt(b"tagged 2 after restore", NOW).unwrap();
    assert_eq!(m_tag2.pq_message_epoch, 2);
    assert_eq!(
        bob2.decrypt(&m_tag2, NOW).unwrap(),
        b"tagged 2 after restore"
    );
    assert_eq!(bob2.current_pq_epoch, 2, "restored responder promoted");
    assert_pq_epoch_agrees(&alice2, &bob2, 2);

    // Cadence survives restore: the restored pair reaches epoch 3 unassisted.
    pq_drive_to_epoch(&mut alice2, &mut bob2, 3);
}

/// A suite-3 blob without the `pqr` field (written by the pre-persistence
/// build) restores degraded-but-alive: classical DR state intact, PQ state
/// empty. Peer messages tagged > 0 then fail loudly at decrypt.
#[test]
fn test_pq_ratchet_blob_without_pqr_restores_degraded() {
    let (mut alice, mut bob) = make_pq_session_pair(
        "aaaaaaaa-0000-4000-8000-0000000000e5",
        "bbbbbbbb-0000-4000-8000-0000000000e6",
    );
    pq_drive_to_epoch(&mut alice, &mut bob, 1);

    let mut cfe = bob.to_record().unwrap();
    assert!(cfe.pqr.is_some());
    cfe.pqr = None; // simulate a pre-persistence blob

    let mut bob2 = DoubleRatchetSession::<ClassicSuiteProvider>::from_record(cfe, NOW).unwrap();
    assert_eq!(bob2.current_pq_epoch, 0, "PQ state reset");
    assert!(bob2.pending_pq_ciphertext.is_none());

    // Epoch-tagged traffic fails loudly (no silent downgrade)…
    let tagged = alice.encrypt(b"tagged 1", NOW).unwrap();
    assert_eq!(tagged.pq_message_epoch, 1);
    assert!(
        bob2.decrypt(&tagged, NOW).is_err(),
        "unknown epoch must fail"
    );
}

/// Old decoders (struct without the `pqr` field) must still parse new blobs:
/// rmp_serde named-map encoding ignores unknown keys.
#[test]
fn test_pq_ratchet_new_blob_readable_by_old_decoder() {
    use serde::Deserialize;
    use serde_bytes::ByteBuf;

    /// The required (non-default) subset of `CfeSessionStateV1` as an old
    /// build would have declared it — no `pqr` field.
    #[derive(Deserialize)]
    #[allow(dead_code)]
    struct OldCfeSessionState {
        ver: u8,
        suite_id: u8,
        contact_id: String,
        local_uid: String,
        session_id: ByteBuf,
        rk: ByteBuf,
        sck: ByteBuf,
        rck: ByteBuf,
        scl: u32,
        rcl: u32,
        psl: u32,
        dh_pub: ByteBuf,
    }

    let (mut alice, mut bob) = make_pq_session_pair(
        "aaaaaaaa-0000-4000-8000-0000000000e7",
        "bbbbbbbb-0000-4000-8000-0000000000e8",
    );
    pq_drive_to_epoch(&mut alice, &mut bob, 1);

    let cfe = alice.to_record().unwrap();
    assert!(cfe.pqr.is_some(), "new blob carries the PQ state");
    let bytes = rmp_serde::to_vec_named(&cfe).unwrap();
    let old: Result<OldCfeSessionState, _> = rmp_serde::from_slice(&bytes);
    assert!(
        old.is_ok(),
        "old decoder must ignore the unknown pqr key: {:?}",
        old.err()
    );
}

/// Structurally corrupted PQ state is dropped on restore (degrade-not-fail):
/// the session survives, the PQ state is reset.
#[test]
fn test_pq_ratchet_corrupted_state_dropped_on_restore() {
    use serde_bytes::ByteBuf;

    let (mut alice, mut bob) = make_pq_session_pair(
        "aaaaaaaa-0000-4000-8000-0000000000e9",
        "bbbbbbbb-0000-4000-8000-0000000000f0",
    );
    pq_drive_to_epoch(&mut alice, &mut bob, 1);

    // Corrupt variant 1: wrong chain key length.
    let mut cfe = alice.to_record().unwrap();
    cfe.pqr.as_mut().unwrap().chains[0].recv.key = crate::crypto::SecretBytes::from(vec![0u8; 5]);
    let restored = DoubleRatchetSession::<ClassicSuiteProvider>::from_record(cfe, NOW).unwrap();
    assert_eq!(
        restored.current_pq_epoch, 0,
        "corrupted state must be dropped"
    );
    assert!(restored.pq_chains.is_empty());

    // Corrupt variant 2: pending-exchange epoch violating the current+1 invariant.
    let mut cfe = alice.to_record().unwrap();
    cfe.pqr.as_mut().unwrap().pending_exchange = Some(crate::cfe::CfePqPendingExchangeV1 {
        epoch: 9,
        public: ByteBuf::from(vec![0u8; 1184]),
        secret: crate::crypto::SecretBytes::from(vec![0u8; 2400]),
    });
    let restored = DoubleRatchetSession::<ClassicSuiteProvider>::from_record(cfe, NOW).unwrap();
    assert_eq!(restored.current_pq_epoch, 0);
    assert!(restored.pending_pq_exchange.is_none());
}

// ── PQR-2: one PQ key per message ─────────────────────────────────────────────
//
// construct-docs `decisions/pq-ratchet-per-message-chain.md`. Suite 3 keyed every message of an
// epoch from one stored epoch secret; these pin the chain that replaced it.

/// Forward secrecy of the PQ half, per message: once a message is read, neither side holds
/// anything that yields its PQ key again — no chain at or before its index, no skipped key for
/// it. Under suite 3 the epoch secret stayed for four epochs and derived every such key.
///
/// Mutation: stop advancing the receive chain in `pq_receive_key` (return a key without
/// stepping) — the key is still derivable and this reddens.
#[test]
fn test_pqr2_a_read_message_key_is_gone_from_both_sides() {
    let (mut alice, mut bob) = make_pq_session_pair(
        "aaaaaaaa-0000-4000-8000-0000000001a1",
        "bbbbbbbb-0000-4000-8000-0000000001a2",
    );
    pq_drive_to_epoch(&mut alice, &mut bob, 1);
    let epoch = alice.current_pq_epoch;

    let before = pq_chain(&alice, epoch, true).expect("alice sends on the epoch");
    let msg = alice.encrypt(b"read once", NOW).unwrap();
    assert_eq!(msg.pq_key_index, before.index);
    let used = pq_key_at(before, msg.pq_key_index).unwrap();
    assert_eq!(bob.decrypt(&msg, NOW).unwrap(), b"read once");

    for (side, s) in [("alice", &alice), ("bob", &bob)] {
        for i2r in [true, false] {
            if let Some(chain) = pq_chain(s, epoch, i2r) {
                assert!(
                    pq_key_at(chain, msg.pq_key_index) != Some(used.clone()),
                    "{side} can still derive the PQ key of a message already read"
                );
            }
        }
        assert!(
            !s.pq_skipped_keys
                .iter()
                .any(|(_, k, _)| k.expose() == used.as_slice()),
            "{side} kept the used key as a skipped one"
        );
    }
    // Asking again is refused, not answered with a fresh derivation — and not called a duplicate:
    // the position names no state (TODO 298); the replay test below gets the verdict from the DH
    // chain instead.
    let again = bob
        .pq_receive_key(epoch, msg.pq_key_index, NOW)
        .unwrap_err();
    assert!(
        !again.starts_with(super::MESSAGE_KEY_CONSUMED),
        "a PQ position is not a duplicate verdict: {again}"
    );
}

/// Out of order inside an epoch: later keys first, the passed-over keys kept as skipped ones and
/// spent when their messages arrive.
#[test]
fn test_pqr2_messages_of_one_epoch_read_in_any_order() {
    let (mut alice, mut bob) = make_pq_session_pair(
        "aaaaaaaa-0000-4000-8000-0000000001a3",
        "bbbbbbbb-0000-4000-8000-0000000001a4",
    );
    pq_drive_to_epoch(&mut alice, &mut bob, 1);

    let m1 = alice.encrypt(b"one", NOW).unwrap();
    let m2 = alice.encrypt(b"two", NOW).unwrap();
    let m3 = alice.encrypt(b"three", NOW).unwrap();
    assert_eq!(
        [m1.pq_key_index + 1, m1.pq_key_index + 2],
        [m2.pq_key_index, m3.pq_key_index],
        "consecutive messages take consecutive keys"
    );

    assert_eq!(bob.decrypt(&m3, NOW).unwrap(), b"three");
    assert_eq!(
        bob.pq_skipped_keys.len(),
        2,
        "the two passed-over keys are kept"
    );
    assert_eq!(bob.decrypt(&m1, NOW).unwrap(), b"one");
    assert_eq!(bob.decrypt(&m2, NOW).unwrap(), b"two");
    assert!(
        bob.pq_skipped_keys.len() == 0,
        "each kept key is spent once"
    );
    pq_round(&mut alice, &mut bob, "after reordering");
}

/// The index is authenticated: a message moved to another index fails, and the failed attempt
/// consumes nothing — the original still decrypts.
#[test]
fn test_pqr2_a_tampered_key_index_is_rejected_and_rolled_back() {
    let (mut alice, mut bob) = make_pq_session_pair(
        "aaaaaaaa-0000-4000-8000-0000000001a5",
        "bbbbbbbb-0000-4000-8000-0000000001a6",
    );
    pq_drive_to_epoch(&mut alice, &mut bob, 1);

    let msg = alice.encrypt(b"index integrity", NOW).unwrap();
    let mut moved = msg.clone();
    moved.pq_key_index += 3;
    assert!(
        bob.decrypt(&moved, NOW).is_err(),
        "a moved index must not decrypt"
    );
    assert!(
        bob.pq_skipped_keys.len() == 0,
        "the failed attempt kept nothing"
    );

    let mut far = msg.clone();
    far.pq_key_index = u32::MAX;
    assert!(
        bob.decrypt(&far, NOW).is_err(),
        "a jump past the bound is refused"
    );

    assert_eq!(bob.decrypt(&msg, NOW).unwrap(), b"index integrity");
    let replay = bob.decrypt(&msg, NOW).unwrap_err();
    assert!(
        replay.starts_with(super::MESSAGE_KEY_CONSUMED),
        "a second copy is a duplicate: {replay}"
    );
}

/// Known answers for the three derivations, so another implementation can be checked against
/// this one byte for byte (to be published with the conformance vectors). Changing any label,
/// order or length changes them — and the wire with them.
#[test]
fn test_pqr2_derivations_known_answers() {
    let chains = Dr::pq_epoch_chains(&[0x42; 32], 1, true).unwrap();
    let mut send = chains.send.clone().unwrap();
    let recv = chains.recv.clone();
    let (i0, k0) = Dr::pq_chain_step(&mut send).unwrap();
    let (i1, k1) = Dr::pq_chain_step(&mut send).unwrap();
    let dr_key = Dr::bytes_to_aead_key(&[0x07; 32]).unwrap();
    let mixed = Dr::mix_pq_message_key(&dr_key, Some(&k0)).unwrap();

    let hex = |b: &[u8]| hex::encode(b);
    let got = [
        hex(&chains.send.as_ref().unwrap().key),
        hex(&recv.key),
        hex(&k0),
        hex(&k1),
        hex(mixed.as_ref()),
    ];
    assert_eq!((i0, i1), (0, 1));
    assert_eq!(got, KNOWN_ANSWERS, "a PQR-2 derivation changed");

    // The responder's chains are the initiator's, crossed.
    let other = Dr::pq_epoch_chains(&[0x42; 32], 1, false).unwrap();
    assert_eq!(other.recv.key, chains.send.unwrap().key);
    assert_eq!(other.send.unwrap().key, chains.recv.key);
}

/// secret = 0x42×32, epoch = 1, DR key = 0x07×32: the initiator's send chain key, its receive
/// chain key, the keys at index 0 and 1, and the message key mixed from index 0. All HKDF-SHA256
/// (RFC 5869, empty salt except the mix); recomputed with a separate RFC 5869 implementation
/// (Python `hmac`) when pinned, 2026-09-30.
const KNOWN_ANSWERS: [&str; 5] = [
    "1580b9a74a9abc6d8cefbaf561c65c64adc8b33849656f1b0051db2d9af8842f",
    "30730bf58df681adddf740b817d1c5ff17b8517b05e383fbe1dea05ead8ae57b",
    "c03bff04f55cd6c9b7b1952306a32de0347e12307f0c9265cd88f4111f7e9325",
    "7fc0bad75c864e2a790dbfbb04e1e102763d88098ba1d8b7e7210c8cafd002d3",
    "bd28758bb7c74d3d64fee6e4002b4f6e716169c1148aea322b9800a505976966",
];

/// A stored suite-3 session does not come back: restore refuses the suite, and the caller holds
/// no session, so the next send opens a suite-4 one. Reading it as suite 4 would key every message
/// from chains it does not have.
#[test]
fn test_pqr2_a_stored_suite_3_session_is_refused() {
    let (mut alice, mut bob) = make_pq_session_pair(
        "aaaaaaaa-0000-4000-8000-0000000001a7",
        "bbbbbbbb-0000-4000-8000-0000000001a8",
    );
    pq_drive_to_epoch(&mut alice, &mut bob, 1);
    let mut ser = alice.to_record().unwrap();
    ser.suite_id = SuiteID::RETIRED_PQ_RATCHET_V1 as u8;
    let refused = Dr::from_record(ser, NOW)
        .err()
        .expect("suite 3 must not restore");
    assert!(refused.contains("Invalid suite_id"), "{refused}");
}

// ── PQR-1: an epoch has a maximum age ─────────────────────────────────────────

/// A conversation that never changes direction never takes a DH turn, so the turn count alone
/// never proposes a new epoch. Past `pq_ratchet_max_age_seconds` the initiator's next message
/// carries a proposal anyway.
///
/// Mutation: drop the age check from `maybe_start_pq_exchange_by_age` — this reddens.
#[test]
fn test_pqr1_a_one_way_conversation_rekeys_once_the_epoch_is_old() {
    let (mut alice, mut bob) = make_pq_session_pair(
        "aaaaaaaa-0000-4000-8000-0000000001b1",
        "bbbbbbbb-0000-4000-8000-0000000001b2",
    );
    // One-way: many messages, no replies, no turns — and no proposal while the epoch is young.
    for i in 0..40 {
        let m = alice
            .encrypt(format!("one-way {i}").as_bytes(), NOW)
            .unwrap();
        assert!(
            m.pq_ratchet_field.is_none(),
            "no proposal at {i} while the epoch is young"
        );
        bob.decrypt(&m, NOW).unwrap();
    }

    let max_age = limits::PQ_RATCHET_MAX_AGE_SECONDS;
    let m = alice.encrypt(b"a second short", NOW + max_age - 1).unwrap();
    assert!(m.pq_ratchet_field.is_none(), "not old yet");
    let later = NOW + max_age;
    let m = alice.encrypt(b"old epoch", later).unwrap();
    assert!(
        matches!(
            m.pq_ratchet_field,
            Some(PqRatchetWireField::PublicKey { .. })
        ),
        "an old epoch gets a proposal on the next send"
    );
    bob.decrypt(&m, later).unwrap();

    // The exchange completes as any other and restarts the clock.
    let reply = bob.encrypt(b"ct", later).unwrap();
    alice.decrypt(&reply, later).unwrap();
    assert_eq!(alice.current_pq_epoch, 1);
    assert!(
        !alice.pq_epoch_is_old(later),
        "a completed epoch is young again"
    );
    assert!(
        alice.pq_epoch_is_old(later + max_age),
        "and ages from there"
    );
}

/// Only the exchange initiator proposes, however old the epoch: two proposers would race for
/// the same epoch id.
#[test]
fn test_pqr1_the_responder_does_not_propose() {
    let (_alice, mut bob) = make_pq_session_pair(
        "aaaaaaaa-0000-4000-8000-0000000001b3",
        "bbbbbbbb-0000-4000-8000-0000000001b4",
    );
    let later = NOW + limits::PQ_RATCHET_MAX_AGE_SECONDS;
    assert!(bob.pq_epoch_is_old(later));
    let m = bob.encrypt(b"responder writes", later).unwrap();
    assert!(!matches!(
        m.pq_ratchet_field,
        Some(PqRatchetWireField::PublicKey { .. })
    ));
    assert!(bob.pending_pq_exchange.is_none());
}

/// The case the remaining PQR-1 gap was stated for: only the responder writes. The initiator
/// still answers every delivery with a receipt, and a receipt is an ordinary `encrypt` — so the
/// age check runs on it, the proposal rides on it, and the epoch the responder then writes on
/// is new. Alternating roles would add nothing here: any exchange needs both sides to send once,
/// whoever proposes.
///
/// Mutation: `pq_epoch_is_old` always false — this reddens. (Dropping only the call in
/// `maybe_start_pq_exchange_by_age` does not: receipts also turn the DH ratchet, and the
/// turn-counted path checks the same age.)
#[test]
fn test_pqr1_a_responder_only_conversation_rekeys_through_the_initiators_receipts() {
    let (mut alice, mut bob) = make_pq_session_pair(
        "aaaaaaaa-0000-4000-8000-0000000001b7",
        "bbbbbbbb-0000-4000-8000-0000000001b8",
    );
    let max_age = limits::PQ_RATCHET_MAX_AGE_SECONDS;
    let later = NOW + max_age;

    // Bob writes; Alice only acknowledges. Three rounds: proposal, ciphertext, promotion.
    for round in 0..3 {
        let m = bob
            .encrypt(format!("bob {round}").as_bytes(), later)
            .unwrap();
        alice.decrypt(&m, later).unwrap();
        let receipt = alice.encrypt(b"receipt", later).unwrap();
        bob.decrypt(&receipt, later).unwrap();
    }

    assert_eq!(
        alice.current_pq_epoch, 1,
        "the initiator activated a new epoch"
    );
    let m = bob.encrypt(b"bob writes on", later).unwrap();
    assert_eq!(
        m.pq_message_epoch, 1,
        "the responder writes on the new epoch without ever proposing"
    );
    alice.decrypt(&m, later).unwrap();
}

/// The epoch's start survives a restore, so a restart neither resets the clock nor fires early.
#[test]
fn test_pqr1_the_epoch_age_survives_restore() {
    let (mut alice, mut bob) = make_pq_session_pair(
        "aaaaaaaa-0000-4000-8000-0000000001b5",
        "bbbbbbbb-0000-4000-8000-0000000001b6",
    );
    pq_drive_to_epoch(&mut alice, &mut bob, 1);
    alice.pq_epoch_since = 1_700_000_000;
    let restored = cfe_round_trip(&alice);
    assert_eq!(restored.pq_epoch_since, 1_700_000_000);
}

// ══════════════════════════════════════════════════════════════════════════
// AD v4 — the associated data covers the whole header (TODO 192, 2026-10-20).
// ══════════════════════════════════════════════════════════════════════════

/// Under v4 every header field the receiver acts on is under the MAC: PN, the suite, the PQ
/// exchange field and the identity proof. A tampered one fails AEAD and leaves the session as
/// it was, so the untouched message still reads.
///
/// Mutation: drop any one of the four `extend_from_slice` groups under `version >= 4` in
/// `associated_data` — the matching case below opens the tampered message.
#[test]
fn ad_v4_binds_previous_chain_length_suite_pq_field_and_identity_proof() {
    let (mut alice, mut bob) = make_pq_session_pair("alice", "bob");
    // Alice has read v4 from Bob (as far as her state says), so she seals v4.
    alice.peer_ad_version = AD_VERSION_HEADER;
    let warm = alice.encrypt(b"warm", NOW).unwrap();
    assert_eq!(warm.ad_version, AD_VERSION_HEADER);
    assert_eq!(bob.decrypt(&warm, NOW).unwrap(), b"warm");
    assert_eq!(
        bob.peer_ad_version, AD_VERSION_HEADER,
        "Bob pins v4 on first read"
    );

    let genuine = alice.encrypt(b"genuine", NOW).unwrap();
    let tampered: Vec<(&str, EncryptedRatchetMessage)> = vec![
        ("previous_chain_length", {
            let mut m = genuine.clone();
            m.previous_chain_length = m.previous_chain_length.wrapping_add(1);
            m
        }),
        ("suite_id", {
            let mut m = genuine.clone();
            m.suite_id ^= 1;
            m
        }),
        ("pq_ratchet_field", {
            let mut m = genuine.clone();
            m.pq_ratchet_field = match m.pq_ratchet_field {
                None => Some(PqRatchetWireField::PublicKey {
                    epoch: 7,
                    key: vec![7u8; 1184],
                }),
                Some(_) => None,
            };
            m
        }),
        ("identity_proof_ciphertext", {
            let mut m = genuine.clone();
            m.identity_proof_ciphertext = Some(vec![1, 2, 3]);
            m
        }),
    ];
    for (what, m) in tampered {
        let err = bob.decrypt(&m, NOW).unwrap_err();
        assert!(err.contains("AEAD"), "{what}: {err}");
    }
    assert_eq!(
        bob.decrypt(&genuine, NOW).unwrap(),
        b"genuine",
        "state untouched by the refusals"
    );
    let b1 = bob.encrypt(b"reply", NOW).unwrap();
    assert_eq!(b1.ad_version, AD_VERSION_HEADER, "Bob now seals v4 too");
    assert_eq!(alice.decrypt(&b1, NOW).unwrap(), b"reply");
}

/// The peer's AD version only moves up: a v3 message is read until the first v4 one, and
/// refused after it.
///
/// Mutation: drop the downgrade arm in `try_aead_decrypt` — the last v3 message opens.
#[test]
fn a_peer_that_has_sent_v4_may_not_send_v3_again() {
    let (mut alice, mut bob) = make_session_pair("alice", "bob");
    let legacy = alice.encrypt(b"v3", NOW).unwrap();
    assert_eq!(
        legacy.ad_version, AD_VERSION_LEGACY,
        "phase 1: v3 by default"
    );
    assert_eq!(bob.decrypt(&legacy, NOW).unwrap(), b"v3");
    assert_eq!(bob.peer_ad_version, AD_VERSION_LEGACY);
    assert_eq!(bob.ad_send_version(), AD_VERSION_LEGACY);

    alice.peer_ad_version = AD_VERSION_HEADER;
    let v4 = alice.encrypt(b"v4", NOW).unwrap();
    assert_eq!(bob.decrypt(&v4, NOW).unwrap(), b"v4");
    assert_eq!(bob.peer_ad_version, AD_VERSION_HEADER);
    assert_eq!(bob.ad_send_version(), AD_VERSION_HEADER);

    alice.peer_ad_version = AD_VERSION_LEGACY;
    let again = alice.encrypt(b"v3 again", NOW).unwrap();
    assert_eq!(again.ad_version, AD_VERSION_LEGACY);
    let err = bob.decrypt(&again, NOW).unwrap_err();
    assert!(err.contains("downgrade"), "{err}");
}

/// A message that fails to open does not move the peer's version, and a v4 message that opens
/// with the wrong key does not either: only a verified message pins.
#[test]
fn only_a_verified_v4_message_pins_the_peer() {
    let (mut alice, mut bob) = make_session_pair("alice", "bob");
    alice.peer_ad_version = AD_VERSION_HEADER;
    let mut m = alice.encrypt(b"x", NOW).unwrap();
    m.ciphertext[0] ^= 0xff;
    assert!(bob.decrypt(&m, NOW).is_err());
    assert_eq!(bob.peer_ad_version, AD_VERSION_LEGACY);
}

/// The pinned version survives both persistence paths; a blob from before the field reads as
/// legacy.
#[test]
fn peer_ad_version_is_persisted() {
    let (mut alice, mut bob) = make_session_pair("alice", "bob");
    alice.peer_ad_version = AD_VERSION_HEADER;
    let v4 = alice.encrypt(b"v4", NOW).unwrap();
    bob.decrypt(&v4, NOW).unwrap();
    assert_eq!(bob.peer_ad_version, AD_VERSION_HEADER);

    let plain =
        DoubleRatchetSession::<ClassicSuiteProvider>::from_record(bob.to_record().unwrap(), NOW)
            .unwrap();
    assert_eq!(plain.peer_ad_version, AD_VERSION_HEADER);

    let cfe = bob.to_record().unwrap();
    assert_eq!(cfe.peer_ad_version, AD_VERSION_HEADER);
    let back = DoubleRatchetSession::<ClassicSuiteProvider>::from_record(cfe, NOW).unwrap();
    assert_eq!(back.peer_ad_version, AD_VERSION_HEADER);
    // Through the bytes too: the field is left out of the blob when zero
    // (`skip_serializing_if`), so a wrong skip test drops it only on this path.
    // Mutation: skip it always, or skip it when not zero.
    assert_eq!(cfe_round_trip(&bob).peer_ad_version, AD_VERSION_HEADER);

    let mut old = alice.to_record().unwrap();
    old.peer_ad_version = 0;
    let legacy = DoubleRatchetSession::<ClassicSuiteProvider>::from_record(old, NOW).unwrap();
    assert_eq!(legacy.peer_ad_version, AD_VERSION_LEGACY);
}

/// A session record whose `ver` is one this core does not write is refused, not read as v1
/// with whatever fields happen to match.
#[test]
fn a_session_blob_of_a_later_version_is_refused_not_misread() {
    let (alice, _bob) = make_session_pair(
        "aaaaaaaa-0000-4000-8000-0000000000f1",
        "bbbbbbbb-0000-4000-8000-0000000000f2",
    );
    let mut cfe = alice.to_record().unwrap();
    assert_eq!(cfe.ver, 1);
    cfe.ver = 2;
    match Dr::from_record(cfe, NOW) {
        Err(err) => assert!(err.contains("version 2"), "{err}"),
        Ok(_) => panic!("a version-2 record was read as v1"),
    }
}

// ── Pinned by the core test audit (TODO 302): mutants no test caught ─────────────────────────

/// The session id is in every message's AD, and both peers derive it on their own, each from
/// its own copy of the core: a peer on another core version must get the same bytes, or every
/// message between them fails AEAD. Pinned as a known answer, from both sides.
///
/// Mutation: swap the id order in `derive_shared_session_id` (`<=` → `>`) — both sides still
/// agree with each other, the known answer does not, and this reddens.
#[test]
fn test_session_id_is_a_known_answer_from_either_side() {
    let a = "0123456789abcdef0123456789abcdef";
    let b = "fedcba9876543210fedcba9876543210";
    let root = [7u8; 32];
    let derive = |local: &str, contact: &str| {
        super::derive_shared_session_id::<ClassicSuiteProvider>(&root, local, contact).unwrap()
    };
    assert_eq!(derive(a, b), "c7bae3e93158c4f861f98220f882368e");
    assert_eq!(derive(b, a), "c7bae3e93158c4f861f98220f882368e");
}

/// The responder answers the initiator's KEM identity once, before it sends anything: a second
/// answer would mix a second secret the initiator never sees, and an answer after a send would
/// re-key a chain the peer already reads. Either one ends the session silently.
///
/// Mutation: `||` → `&&` in `answer_initiator_identity`'s guard — each case alone passes the
/// guard and this reddens.
#[test]
fn test_initiator_identity_is_answered_once_and_only_before_sending() {
    let (_alice, mut bob) = make_session_pair(
        "aaaaaaaa-0000-4000-8000-000000000021",
        "bbbbbbbb-0000-4000-8000-000000000022",
    );
    bob.answer_initiator_identity(&[1u8; 32], vec![9u8; 4])
        .expect("first answer, nothing sent yet");
    assert!(
        bob.answer_initiator_identity(&[2u8; 32], vec![8u8; 4])
            .is_err(),
        "a second answer is refused"
    );

    let (_alice, mut bob) = make_session_pair(
        "aaaaaaaa-0000-4000-8000-000000000023",
        "bbbbbbbb-0000-4000-8000-000000000024",
    );
    bob.encrypt(b"sent first", NOW).unwrap();
    assert!(
        bob.answer_initiator_identity(&[1u8; 32], vec![9u8; 4])
            .is_err(),
        "an answer after a send is refused"
    );
}

/// Each PQ secret holder wipes what it holds on `zeroize` — the copies `decrypt` makes and the values
/// `take()` moves out rely on it through `Drop` (TODO 198). `Drop` itself cannot be observed
/// from a test; `zeroize` can.
///
/// Mutation: make any of the five `zeroize` bodies `()` — its secret survives and this reddens.
#[test]
fn test_pq_secret_holders_wipe_their_secrets_on_zeroize() {
    use super::{PendingPqCiphertext, PendingPqExchange, PqChain, PqEpochChains, PqRatchetKeyPair};
    use zeroize::Zeroize;
    let chain = |b: u8| PqChain {
        index: 3,
        key: vec![b; 32],
    };
    let chains = || PqEpochChains {
        epoch: 1,
        send: Some(chain(0xA1)),
        recv: chain(0xA2),
    };

    let mut kp = PqRatchetKeyPair {
        public: vec![1; 8],
        secret: vec![0xB1; 32],
    };
    kp.zeroize();
    assert!(kp.secret.iter().all(|&b| b == 0), "PqRatchetKeyPair");

    let mut ex = PendingPqExchange {
        epoch: 1,
        keypair: PqRatchetKeyPair {
            public: vec![1; 8],
            secret: vec![0xB2; 32],
        },
    };
    ex.zeroize();
    assert!(
        ex.keypair.secret.iter().all(|&b| b == 0),
        "PendingPqExchange"
    );

    let mut c = chain(0xC1);
    c.zeroize();
    assert!(c.key.iter().all(|&b| b == 0), "PqChain");

    let mut ec = chains();
    ec.zeroize();
    assert!(
        ec.send.as_ref().unwrap().key.iter().all(|&b| b == 0)
            && ec.recv.key.iter().all(|&b| b == 0),
        "PqEpochChains"
    );

    let mut ct = PendingPqCiphertext {
        epoch: 1,
        ek_hash: [0; 8],
        ciphertext: vec![5; 8],
        chains: chains(),
    };
    ct.zeroize();
    assert!(
        ct.chains.recv.key.iter().all(|&b| b == 0)
            && ct.chains.send.as_ref().unwrap().key.iter().all(|&b| b == 0),
        "PendingPqCiphertext"
    );
}

/// The PQ secret holders print what identifies them and nothing secret: their `Debug` is
/// hand-written so that a `{:?}` of a session in a log carries no key.
///
/// Mutation: make either `fmt` write nothing — this reddens (and a derived `Debug` would print
/// the key bytes, which this also catches).
#[test]
fn test_pq_secret_holders_debug_names_them_without_their_secret() {
    use super::{PqChain, PqRatchetKeyPair};
    let chain = PqChain {
        index: 3,
        key: vec![0xAB; 32],
    };
    assert_eq!(format!("{chain:?}"), "PqChain { index: 3, .. }");
    let kp = PqRatchetKeyPair {
        public: vec![1; 8],
        secret: vec![0xAB; 32],
    };
    assert_eq!(format!("{kp:?}"), "PqRatchetKeyPair { public_len: 8, .. }");
}

// ── The jump guards bound the work a header can ask for (TODO 302) ───────────────────────────
//
// Each guard refuses before any HKDF step; past it the chain-advance loop does up to
// `max_message_jump` steps for a header that then fails AEAD. A forged header is enough to ask —
// so each guard is pinned by its refusal ("jump too large") and by its edge: a jump of exactly
// `max_message_jump` is not the guard's to refuse (it fails AEAD instead, being forged).

fn refused_by_a_jump_guard(result: Result<Vec<u8>, String>) -> bool {
    matches!(result, Err(e) if e.contains("jump too large"))
}

/// Alice turned her DH key: `turned` is the first message of her new chain, after Bob's reply.
fn turned_message() -> (Dr, Dr, EncryptedRatchetMessage) {
    let (mut alice, mut bob) = make_session_pair(
        "aaaaaaaa-0000-4000-8000-000000000031",
        "bbbbbbbb-0000-4000-8000-000000000032",
    );
    let first = alice.encrypt(b"first", NOW).unwrap();
    bob.decrypt(&first, NOW).unwrap();
    let reply = bob.encrypt(b"reply", NOW).unwrap();
    alice.decrypt(&reply, NOW).unwrap();
    let turned = alice.encrypt(b"turned", NOW).unwrap();
    (alice, bob, turned)
}

/// After a DH step the new chain starts at 0, so the number itself is the jump.
///
/// Mutation: `>` → `==` or `>=` on the after-DH-step guard — this reddens.
#[test]
fn test_jump_guard_after_a_dh_step_refuses_past_the_limit_only() {
    let max_jump = limits::MAX_MESSAGE_JUMP;
    let (_alice, mut bob, turned) = turned_message();

    let mut over = turned.clone();
    over.message_number = max_jump + 1;
    assert!(refused_by_a_jump_guard(bob.decrypt(&over, NOW)));

    let mut edge = turned.clone();
    edge.message_number = max_jump;
    assert!(!refused_by_a_jump_guard(bob.decrypt(&edge, NOW)));
    assert_eq!(
        bob.decrypt(&turned, NOW).unwrap(),
        b"turned",
        "nothing was committed"
    );
}

/// The old chain is walked up to PN before the step: PN past the chain plus the limit is refused.
///
/// Mutation: `>` → `==` or `>=` on the PN guard — this reddens.
#[test]
fn test_jump_guard_on_the_previous_chain_refuses_past_the_limit_only() {
    let max_jump = limits::MAX_MESSAGE_JUMP;
    let (_alice, mut bob, turned) = turned_message();
    let at = bob.receiving_chain_length;

    let mut over = turned.clone();
    over.previous_chain_length = at + max_jump + 1;
    assert!(refused_by_a_jump_guard(bob.decrypt(&over, NOW)));
    let mut kept = Dr::from_record(bob.to_record().unwrap(), NOW).unwrap();
    assert_eq!(
        kept.decrypt(&turned, NOW).unwrap(),
        b"turned",
        "nothing was committed"
    );

    // Under AD v3 PN is outside the AD, so this edge message even decrypts (AD v4 covers it —
    // `AD_VERSION_HEADER`); what is pinned here is only that the guard lets it through.
    let mut edge = turned.clone();
    edge.previous_chain_length = at + max_jump;
    assert!(!refused_by_a_jump_guard(bob.decrypt(&edge, NOW)));
}

/// On the current chain: past the chain plus the limit is refused, the limit itself is not.
///
/// Mutation: `>` → `>=` on the same-chain guard — the edge is refused and this reddens.
#[test]
fn test_jump_guard_on_the_current_chain_refuses_past_the_limit_only() {
    let max_jump = limits::MAX_MESSAGE_JUMP;
    let (mut alice, mut bob) = make_session_pair(
        "aaaaaaaa-0000-4000-8000-000000000033",
        "bbbbbbbb-0000-4000-8000-000000000034",
    );
    let next = alice.encrypt(b"next", NOW).unwrap();
    let at = bob.receiving_chain_length;

    let mut edge = next.clone();
    edge.message_number = at + max_jump;
    assert!(!refused_by_a_jump_guard(bob.decrypt(&edge, NOW)));
    let mut over = next.clone();
    over.message_number = at + max_jump + 1;
    assert!(refused_by_a_jump_guard(bob.decrypt(&over, NOW)));
    assert_eq!(bob.decrypt(&next, NOW).unwrap(), b"next");
}

/// The PQ chain has its own guard: the PQ index is not the DR number (an epoch spans DH chains),
/// so a header can name a far PQ index with a near DR number.
///
/// Mutation: `>` → `==` or `>=` on the PQ guard — this reddens.
#[test]
fn test_pq_jump_guard_refuses_past_the_limit_only() {
    let max_jump = limits::MAX_MESSAGE_JUMP;
    let (mut alice, mut bob) = make_pq_session_pair(
        "aaaaaaaa-0000-4000-8000-000000000035",
        "bbbbbbbb-0000-4000-8000-000000000036",
    );
    pq_drive_to_epoch(&mut alice, &mut bob, 1);
    let epoch = alice.current_pq_epoch;
    let at = pq_chain(&bob, epoch, true)
        .expect("bob reads the epoch")
        .index;

    let over = bob
        .pq_receive_key(epoch, at + max_jump + 1, NOW)
        .unwrap_err();
    assert!(over.contains("jump too large"), "{over}");
    assert!(
        bob.pq_receive_key(epoch, at + max_jump, NOW)
            .unwrap()
            .is_some()
    );
}

// ── Skipped keys age out (TODO 302) ──────────────────────────────────────────────────────────

/// `decrypt` ages keys of both halves out on every hundredth position of the receiving chain — the
/// path that runs between reloads.
///
/// Mutation: age only one half, or at any other time than the message's — this reddens.
#[test]
fn test_decrypt_ages_out_skipped_keys_on_the_hundredth_position() {
    let (mut alice, mut bob) = make_pq_session_pair(
        "aaaaaaaa-0000-4000-8000-000000000039",
        "bbbbbbbb-0000-4000-8000-00000000003a",
    );
    pq_drive_to_epoch(&mut alice, &mut bob, 1);
    let _lost = alice.encrypt(b"lost", NOW).unwrap();
    let read = alice.encrypt(b"read", NOW).unwrap();
    bob.decrypt(&read, NOW).unwrap();
    let held = |bob: &Dr| (bob.skipped_keys.len(), bob.pq_skipped_keys.len());
    assert_eq!(held(&bob), (1, 1));

    let week = limits::MAX_SKIPPED_MESSAGE_AGE_SECONDS;
    while !bob.receiving_chain_length.is_multiple_of(100) {
        let m = alice.encrypt(b"filler", NOW).unwrap();
        bob.decrypt(&m, NOW + week).unwrap();
    }
    assert_eq!(held(&bob), (1, 1), "not yet aged out");
    let mut just_before = bob.clone();
    let m = alice.encrypt(b"hundredth", NOW).unwrap();
    just_before.decrypt(&m, NOW + week - 1).unwrap();
    assert_eq!(held(&just_before), (1, 1), "a second short of the week");
    bob.decrypt(&m, NOW + week).unwrap();
    assert_eq!(held(&bob), (0, 0), "aged out in decrypt");
}

/// An entry that names its chain by a key of another length opens nothing, since a message names
/// one by 32 bytes. It is left out, and the session and its other keys load.
///
/// Mutation: refuse the record, or read the entry under a padded chain key.
#[test]
fn a_skipped_key_of_no_possible_chain_is_left_out_of_a_load() {
    let (mut alice, mut bob) = make_session_pair("alice", "bob");
    let late = alice.encrypt(b"late", NOW).unwrap();
    let ahead = alice.encrypt(b"ahead", NOW).unwrap();
    bob.decrypt(&ahead, NOW).unwrap();
    let mut record = bob.to_record().unwrap();
    let mut damaged = record.skipped[0].clone();
    damaged.dh_pub.pop();
    record.skipped.push(damaged);

    let mut loaded = Dr::from_record(record, NOW).unwrap();
    assert_eq!(loaded.skipped_keys.len(), 1);
    assert_eq!(loaded.decrypt(&late, NOW).unwrap(), b"late");
}

/// A message written before the AD version was carried reads as v3 (`AD_VERSION_LEGACY`), never
/// as 0 or 1.
///
/// Mutation: make `legacy_ad_version` return anything else — this reddens.
#[test]
fn test_a_message_without_an_ad_version_reads_as_legacy() {
    let (mut alice, _bob) = make_session_pair(
        "aaaaaaaa-0000-4000-8000-00000000003d",
        "bbbbbbbb-0000-4000-8000-00000000003e",
    );
    let msg = alice.encrypt(b"x", NOW).unwrap();
    let mut json = serde_json::to_value(&msg).unwrap();
    json.as_object_mut().unwrap().remove("ad_version");
    let read: EncryptedRatchetMessage = serde_json::from_value(json).unwrap();
    assert_eq!(read.ad_version, AD_VERSION_LEGACY);
}

// ── The PQ state survives a reload, or is dropped as corrupt (TODO 302) ──────────────────────
//
// `restore_pq_ratchet_state` drops the whole PQ state when `validate_pq_ratchet_state` refuses
// it, with a log line only: a refusal of a valid state would silently cost every epoch-tagged
// message after a restart. So: valid states — at the retention bound, at epoch 0 — survive; each
// broken invariant, alone, is refused.

fn reloaded(ser: crate::cfe::CfeSessionStateV1) -> Dr {
    Dr::from_record(ser, NOW).unwrap()
}

fn pq_pair_at_epoch(epoch: u32, n: u8) -> (Dr, Dr) {
    let (mut alice, mut bob) = make_pq_session_pair(
        &format!("aaaaaaaa-0000-4000-8000-0000000004{n:02x}"),
        &format!("bbbbbbbb-0000-4000-8000-0000000004{n:02x}"),
    );
    if epoch > 0 {
        pq_drive_to_epoch(&mut alice, &mut bob, epoch);
    }
    (alice, bob)
}

/// Valid states load: one holding exactly `PQ_CHAIN_RETENTION` epochs, and a fresh one at
/// epoch 0 (no chains, no send chain yet).
///
/// Mutation: `>` → `>=` or `==` on the retention check, or `>` → `>=` on `current_epoch > 0`
/// — a valid state is dropped and this reddens.
#[test]
fn test_valid_pq_states_survive_a_reload() {
    let (_alice, bob) = pq_pair_at_epoch(3, 1);
    let ser = bob.to_record().unwrap();
    assert_eq!(
        ser.pqr.as_ref().unwrap().chains.len(),
        super::PQ_CHAIN_RETENTION
    );
    assert_eq!(reloaded(ser).current_pq_epoch, bob.current_pq_epoch);

    let (alice, _bob) = pq_pair_at_epoch(0, 2);
    assert!(alice.is_pq_initiator);
    let back = reloaded(alice.to_record().unwrap());
    assert!(back.is_pq_initiator, "the epoch-0 state was kept");
}

/// Each broken invariant alone makes the PQ state be dropped on load (epoch back to 0).
///
/// Mutations: on the chain-epoch check `||` → `&&` (epoch 0 / ahead of current pass) and
/// `>` → `<` (a held older epoch is refused — the valid-state test reddens); on the current-send
/// check `>` → `<`/`==` and `&&` → `||`; on the skipped bound `>` → `==`; on the pending
/// exchange sizes `||` → `&&` — each reddens one case here.
#[test]
fn test_each_broken_pq_invariant_is_refused_on_load() {
    type Edit = fn(&mut crate::cfe::CfePqRatchetStateV2);
    let cases: [(&str, Edit); 6] = [
        ("one epoch more than retention", |pq| {
            let mut extra = pq.chains[0].clone();
            extra.epoch = pq.current_epoch - pq.chains.len() as u32;
            pq.chains.insert(0, extra);
        }),
        ("an epoch-0 chain", |pq| {
            let older = pq
                .chains
                .iter_mut()
                .find(|c| c.epoch != pq.current_epoch)
                .unwrap();
            older.epoch = 0;
        }),
        ("a chain ahead of current", |pq| {
            let current = pq.current_epoch;
            let older = pq.chains.iter_mut().find(|c| c.epoch != current).unwrap();
            older.epoch = current + 1;
        }),
        ("the current epoch without a send chain", |pq| {
            let current = pq.current_epoch;
            pq.chains
                .iter_mut()
                .find(|c| c.epoch == current)
                .unwrap()
                .send = None;
        }),
        ("one skipped key more than the bound", |pq| {
            let limit = limits::MAX_SKIPPED_MESSAGES;
            pq.skipped = (0..=limit)
                .map(|i| crate::cfe::CfePqSkippedKeyV2 {
                    epoch: pq.current_epoch,
                    index: i,
                    key: vec![1; 32].into(),
                    at: NOW,
                })
                .collect();
        }),
        ("a pending exchange with a short public key", |pq| {
            pq.pending_ciphertext = None;
            pq.pending_exchange = Some(crate::cfe::CfePqPendingExchangeV1 {
                epoch: pq.current_epoch + 1,
                public: vec![0; super::storage::MLKEM768_PUBLIC_LEN - 1].into(),
                secret: vec![0; super::storage::MLKEM768_SECRET_LEN].into(),
            });
        }),
    ];
    let (alice, _bob) = pq_pair_at_epoch(3, 3);
    let epoch = alice.current_pq_epoch;
    assert!(epoch >= 3);

    // The control: the same pending exchange with the right sizes is accepted.
    let mut ok = alice.to_record().unwrap();
    {
        let pq = ok.pqr.as_mut().unwrap();
        pq.pending_ciphertext = None;
        pq.pending_exchange = Some(crate::cfe::CfePqPendingExchangeV1 {
            epoch: epoch + 1,
            public: vec![0; super::storage::MLKEM768_PUBLIC_LEN].into(),
            secret: vec![0; super::storage::MLKEM768_SECRET_LEN].into(),
        });
    }
    assert_eq!(reloaded(ok).current_pq_epoch, epoch, "control case loads");

    for (name, edit) in cases {
        let mut ser = alice.to_record().unwrap();
        edit(ser.pqr.as_mut().unwrap());
        assert_eq!(reloaded(ser).current_pq_epoch, 0, "{name}: must be refused");
    }
}

// ── A repeat from a chain the receiver has left ────────────────────────────────────────────
//
// A message keeps its sender's ratchet key. Once a later turn has been read, that key is no
// longer the current one, and the consumed positions of its chain keep no key. Until 0.77.1 a
// second copy of such a message took the "new ratchet key" branch, stepped from the current root
// key, failed the AEAD and was answered as unreadable — the same verdict as a sender whose state
// forked, so neither side could tell a harmless repeat from a lost message (iOS log of
// 2026-11-21: three messages, each `AEAD decryption failed`). libsignal keeps its last five
// receiver chains and answers `DuplicatedMessage` (`consume_message_key`).

/// Alice writes three on her first chain, Bob answers, Alice writes on a new chain and Bob reads
/// it: Bob has left Alice's first chain. Returns the last of the three.
fn leave_a_chain(
    alice: &mut DoubleRatchetSession<ClassicSuiteProvider>,
    bob: &mut DoubleRatchetSession<ClassicSuiteProvider>,
) -> super::EncryptedRatchetMessage {
    let first: Vec<_> = (0..3)
        .map(|i| {
            alice
                .encrypt(format!("first chain {i}").as_bytes(), NOW)
                .unwrap()
        })
        .collect();
    for m in &first {
        bob.decrypt(m, NOW).unwrap();
    }
    let answer = bob.encrypt(b"answer", NOW).unwrap();
    alice.decrypt(&answer, NOW).unwrap();
    let next = alice.encrypt(b"next chain", NOW).unwrap();
    bob.decrypt(&next, NOW).unwrap();
    first[2].clone()
}

/// Mutations that redden it: no record of left chains; the check after the ratchet step; a
/// verdict that changes the state.
#[test]
fn test_a_repeat_from_a_left_chain_is_a_duplicate() {
    let (mut alice, mut bob) = make_session_pair(
        "aaaaaaaa-0000-4000-8000-0000000003a1",
        "bbbbbbbb-0000-4000-8000-0000000003b1",
    );
    let old = leave_a_chain(&mut alice, &mut bob);
    let before = bob.state_fingerprint();

    let verdict = bob.decrypt(&old, NOW).unwrap_err();
    assert!(
        verdict.starts_with(super::MESSAGE_KEY_CONSUMED),
        "a second copy from a left chain is a duplicate: {verdict}"
    );
    assert_eq!(
        before,
        bob.state_fingerprint(),
        "the verdict changes nothing"
    );

    let after = alice.encrypt(b"after the repeat", NOW).unwrap();
    assert_eq!(bob.decrypt(&after, NOW).unwrap(), b"after the repeat");
}

/// The same on the PQ-ratchet suite, past its first epoch, where the message key also mixes the
/// PQ chain key.
#[test]
fn test_pqr_a_repeat_from_a_left_chain_is_a_duplicate() {
    let (mut alice, mut bob) = make_pq_session_pair(
        "aaaaaaaa-0000-4000-8000-0000000003a2",
        "bbbbbbbb-0000-4000-8000-0000000003b2",
    );
    pq_drive_to_epoch(&mut alice, &mut bob, 1);
    let old = leave_a_chain(&mut alice, &mut bob);

    let verdict = bob.decrypt(&old, NOW).unwrap_err();
    assert!(
        verdict.starts_with(super::MESSAGE_KEY_CONSUMED),
        "a second copy from a left chain is a duplicate: {verdict}"
    );
    let after = alice.encrypt(b"after the repeat", NOW).unwrap();
    assert_eq!(bob.decrypt(&after, NOW).unwrap(), b"after the repeat");
}

/// The record is session state: a relaunch between the two copies must not forget it.
/// Mutations that redden it: the field left out of the CFE copy either way.
#[test]
fn test_left_chains_survive_the_cfe_round_trip() {
    let (mut alice, mut bob) = make_session_pair(
        "aaaaaaaa-0000-4000-8000-0000000003a3",
        "bbbbbbbb-0000-4000-8000-0000000003b3",
    );
    let old = leave_a_chain(&mut alice, &mut bob);
    let mut bob = cfe_round_trip(&bob);

    let verdict = bob.decrypt(&old, NOW).unwrap_err();
    assert!(
        verdict.starts_with(super::MESSAGE_KEY_CONSUMED),
        "after a relaunch the repeat is still a duplicate: {verdict}"
    );
}

/// Only a position the chain had passed is a duplicate. A number at or past the point where the
/// chain was left names a key nobody derived; it stays an ordinary failure.
/// Mutations that redden it: `<=` for `<`; every message on a left chain called a duplicate.
#[test]
fn test_a_position_past_the_left_point_is_not_a_duplicate() {
    let (mut alice, mut bob) = make_session_pair(
        "aaaaaaaa-0000-4000-8000-0000000003a4",
        "bbbbbbbb-0000-4000-8000-0000000003b4",
    );
    let old = leave_a_chain(&mut alice, &mut bob);
    let reached = bob.left_receiving_chains.last().unwrap().reached;
    assert_eq!(
        old.message_number + 1,
        reached,
        "the chain was left just past its last message"
    );
    for n in [reached, reached + 4] {
        let mut beyond = old.clone();
        beyond.message_number = n;
        let verdict = bob.decrypt(&beyond, NOW).unwrap_err();
        assert!(
            !verdict.starts_with(super::MESSAGE_KEY_CONSUMED),
            "position {n} of a chain left at {reached} is not a duplicate: {verdict}"
        );
    }
}

/// Five left chains are kept, as libsignal's `MAX_RECEIVER_CHAINS`; the sixth turn forgets the
/// oldest. Mutations that redden it: no bound; a bound of four or six.
#[test]
fn test_five_left_chains_are_kept() {
    let (mut alice, mut bob) = make_session_pair(
        "aaaaaaaa-0000-4000-8000-0000000003a5",
        "bbbbbbbb-0000-4000-8000-0000000003b5",
    );
    // One message per Alice chain; each round trip makes Bob leave one more.
    let mut olds = Vec::new();
    for i in 0..7 {
        let m = alice.encrypt(format!("chain {i}").as_bytes(), NOW).unwrap();
        bob.decrypt(&m, NOW).unwrap();
        olds.push(m);
        let answer = bob.encrypt(b"answer", NOW).unwrap();
        alice.decrypt(&answer, NOW).unwrap();
    }
    // Bob is on Alice's seventh chain and has left six.
    let duplicate = |bob: &mut DoubleRatchetSession<ClassicSuiteProvider>, m| {
        bob.decrypt(m, NOW)
            .unwrap_err()
            .starts_with(super::MESSAGE_KEY_CONSUMED)
    };
    assert!(
        !duplicate(&mut bob, &olds[0]),
        "the sixth left chain is forgotten"
    );
    for (i, m) in olds.iter().enumerate().take(6).skip(1) {
        assert!(duplicate(&mut bob, m), "left chain {i} is kept");
    }
    assert!(
        duplicate(&mut bob, &olds[6]),
        "the current chain answers as before"
    );
}

/// A step that then fails the AEAD remembers nothing: a forged ratchet key must not push a real
/// chain out of the record, nor record the current one as left.
/// Mutation: decrypt on the session instead of a copy.
#[test]
fn test_a_failed_step_remembers_no_left_chain() {
    let (mut alice, mut bob) = make_session_pair(
        "aaaaaaaa-0000-4000-8000-0000000003a6",
        "bbbbbbbb-0000-4000-8000-0000000003b6",
    );
    let old = leave_a_chain(&mut alice, &mut bob);
    let before = bob.left_receiving_chains.clone();
    assert_eq!(before.len(), 1);

    let mut forged = alice.encrypt(b"forged key", NOW).unwrap();
    forged.dh_public_key = [0x42; 32];
    assert!(bob.decrypt(&forged, NOW).is_err());
    assert_eq!(
        before, bob.left_receiving_chains,
        "the failed step left no trace"
    );
    assert!(
        bob.decrypt(&old, NOW)
            .unwrap_err()
            .starts_with(super::MESSAGE_KEY_CONSUMED)
    );
}

/// Everything of a session that is kept, in an order that does not depend on the hash maps.
fn whole_state(session: &Dr) -> crate::cfe::CfeSessionStateV1 {
    let mut record = session.to_record().unwrap();
    record
        .skipped
        .sort_by_key(|k| (k.dh_pub.to_vec(), k.msg_number));
    record
}

/// A refused message leaves the session exactly as it was, whichever check refused it and however
/// far the ratchet had moved by then. The whole record is compared, so a new field is covered
/// without being named here: until 0.120.1 `last_ratchet_at` moved with a forged ratchet key.
///
/// Mutation: decrypt on the session instead of a copy.
#[test]
fn a_refused_message_changes_nothing() {
    let (mut alice, mut bob) = pq_pair_at_epoch(1, 0x7a);
    let old = leave_a_chain(&mut alice, &mut bob);
    let late = alice.encrypt(b"late", NOW).unwrap();
    let ahead = alice.encrypt(b"ahead", NOW).unwrap();
    bob.decrypt(&ahead, NOW).unwrap();
    // A turn Bob has not seen, with a gap on both sides of it.
    alice
        .decrypt(&bob.encrypt(b"reply", NOW).unwrap(), NOW)
        .unwrap();
    let _lost = alice.encrypt(b"lost after the turn", NOW).unwrap();
    let turned = alice.encrypt(b"turned", NOW).unwrap();
    bob.last_ratchet_at = 1;
    let before = whole_state(&bob);
    assert!(!before.skipped.is_empty() && !before.left_chains.is_empty());

    // Just past the bound: without the bound the test fails instead of walking the chain for hours.
    const FAR: u32 = limits::MAX_MESSAGE_JUMP + 100;
    let broken = |message: &EncryptedRatchetMessage, change: fn(&mut EncryptedRatchetMessage)| {
        let mut message = message.clone();
        change(&mut message);
        message
    };
    let refused = [
        (
            "tampered after a turn",
            broken(&turned, |m| m.ciphertext[0] ^= 1),
        ),
        (
            "forged ratchet key",
            broken(&turned, |m| m.dh_public_key = [0x42; 32]),
        ),
        (
            "unknown PQ epoch",
            broken(&turned, |m| m.pq_message_epoch += 5),
        ),
        (
            "PQ index far ahead",
            broken(&turned, |m| m.pq_key_index = FAR),
        ),
        (
            "number far ahead",
            broken(&turned, |m| m.message_number = FAR),
        ),
        (
            "chain length far ahead",
            broken(&turned, |m| m.previous_chain_length = FAR),
        ),
        (
            "tampered on a skipped key",
            broken(&late, |m| m.ciphertext[0] ^= 1),
        ),
        ("a repeat on the current chain", ahead.clone()),
        ("a repeat on a left chain", old),
    ];
    for (what, message) in &refused {
        assert!(bob.decrypt(message, NOW).is_err(), "{what}: was read");
        assert_eq!(whole_state(&bob), before, "{what}: left a trace");
    }
    assert_eq!(bob.decrypt(&late, NOW).unwrap(), b"late");
    assert_eq!(bob.decrypt(&turned, NOW).unwrap(), b"turned");
    assert!(bob.last_ratchet_at > 1, "a message that is read moves it");
}

/// A skipped key of another length in a damaged record is an error for its message, not a crash.
#[test]
fn a_damaged_skipped_key_does_not_crash_the_decrypt() {
    let (mut alice, mut bob) = make_session_pair("alice", "bob");
    let late = alice.encrypt(b"late", NOW).unwrap();
    let ahead = alice.encrypt(b"ahead", NOW).unwrap();
    bob.decrypt(&ahead, NOW).unwrap();
    let mut record = bob.to_record().unwrap();
    record.skipped[0].key_bytes = vec![1; 31].into();

    let mut loaded = Dr::from_record(record, NOW).unwrap();
    assert!(loaded.decrypt(&late, NOW).is_err());
    let next = alice.encrypt(b"next", NOW).unwrap();
    assert_eq!(loaded.decrypt(&next, NOW).unwrap(), b"next");
}

/// The session id is an AD component and the one secret between a forged first message and the
/// initiator's empty receiving chain; an error goes to the app's log.
#[test]
fn the_error_of_a_corrupt_session_does_not_quote_its_id() {
    let (mut alice, mut bob) = make_session_pair("alice", "bob");
    let message = alice.encrypt(b"hello", NOW).unwrap();
    let corrupt = format!("{}zz", &alice.session_id[..30]);
    alice.session_id = corrupt.clone();
    bob.session_id = corrupt.clone();
    for error in [
        alice.encrypt(b"hello", NOW).err().unwrap(),
        bob.decrypt(&message, NOW).unwrap_err(),
    ] {
        assert!(error.contains("the session id is not hex"), "{error}");
        assert!(!error.contains(&corrupt[..8]), "{error}");
    }
}
