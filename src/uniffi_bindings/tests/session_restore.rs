//! Key and session restore through the Classic UniFFI surface.
use super::{CryptoError, bundle_fields_to_binary, create_crypto_core};
use crate::cfe::{CfeMessageType, CfePrivateKeysV1, CfeSessionStateV1, decode_as, encode};
use zeroize::Zeroizing;

#[test]
fn classic_session_import_checks_the_local_identity() {
    let alice = create_crypto_core().unwrap();
    alice.set_local_user_id("alice-device".to_owned());
    let bob = create_crypto_core().unwrap();
    let bob_id = "bob-device".to_owned();
    let bundle = bundle_fields_to_binary(bob.get_registration_bundle_fields().unwrap());
    alice.init_session(bob_id.clone(), bundle).unwrap();
    let saved = Zeroizing::new(alice.export_session(bob_id.clone()).unwrap());

    let restored = create_crypto_core().unwrap();
    restored.set_local_user_id("another-device".to_owned());
    let err = restored
        .import_session(bob_id.clone(), saved.to_vec())
        .unwrap_err();
    assert!(
        matches!(&err, CryptoError::SerializationFailed { detail }
        if detail.starts_with("classic import_session/identity:") && detail.contains("session identity mismatch")),
        "{err:?}"
    );
    assert!(restored.get_all_session_contact_ids().is_empty());

    restored.set_local_user_id("alice-device".to_owned());
    restored
        .import_session(bob_id.clone(), saved.to_vec())
        .unwrap();
    assert_eq!(restored.get_all_session_contact_ids(), [bob_id]);
}

#[test]
fn importing_keys_replaces_only_after_validation_and_keeps_the_local_id() {
    let core = create_crypto_core().unwrap();
    let local_id = "alice-device".to_owned();
    core.set_local_user_id(local_id.clone());
    let peer = create_crypto_core().unwrap();
    let peer_id = "bob-device".to_owned();
    let bundle = bundle_fields_to_binary(peer.get_registration_bundle_fields().unwrap());
    core.init_session(peer_id.clone(), bundle.clone()).unwrap();
    core.generate_one_time_prekeys(1).unwrap();
    let before = Zeroizing::new(core.export_private_keys().unwrap());
    let held = Zeroizing::new(core.export_session(peer_id.clone()).unwrap());

    let source = create_crypto_core().unwrap();
    let replacement = Zeroizing::new(source.export_private_keys().unwrap());
    assert!(replacement.as_slice() != before.as_slice());
    let mut broken =
        decode_as::<CfePrivateKeysV1>(&replacement, CfeMessageType::PrivateKeys).unwrap();
    broken.ik_priv = crate::crypto::SecretBytes::new(Vec::new());
    let bad = encode(CfeMessageType::PrivateKeys, &broken).unwrap();

    let err = core.import_private_keys(bad).unwrap_err();
    assert!(matches!(err, CryptoError::InitializationFailed), "{err:?}");
    let keys_after = Zeroizing::new(core.export_private_keys().unwrap());
    let state_after = Zeroizing::new(
        core.export_session(peer_id.clone())
            .expect("failed import keeps the held ratchet"),
    );
    assert!(
        keys_after.as_slice() == before.as_slice(),
        "failed import keeps the keys"
    );
    assert!(
        state_after.as_slice() == held.as_slice(),
        "failed import keeps the ratchet"
    );
    assert_eq!(core.one_time_prekey_count(), 1);

    core.import_private_keys(replacement.to_vec()).unwrap();
    let keys_after = Zeroizing::new(core.export_private_keys().unwrap());
    assert!(
        keys_after.as_slice() == replacement.as_slice(),
        "the replacement keys are installed"
    );
    assert!(core.get_all_session_contact_ids().is_empty());
    assert_eq!(core.one_time_prekey_count(), 0);

    core.init_session(peer_id.clone(), bundle)
        .expect("the local ID still permits a new open");
    let bytes = Zeroizing::new(core.export_session(peer_id).unwrap());
    let new_session = decode_as::<CfeSessionStateV1>(&bytes, CfeMessageType::SessionState).unwrap();
    assert_eq!(new_session.local_uid, local_id);
}
