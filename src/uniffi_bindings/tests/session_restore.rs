//! Session restore through the Classic UniFFI surface.
use super::{CryptoError, bundle_fields_to_binary, create_crypto_core};

#[test]
fn classic_session_import_checks_the_local_identity() {
    let alice = create_crypto_core().unwrap();
    alice.set_local_user_id("alice-device".to_owned());
    let bob = create_crypto_core().unwrap();
    let bob_id = "bob-device".to_owned();
    let bundle = bundle_fields_to_binary(bob.get_registration_bundle_fields().unwrap());
    alice.init_session(bob_id.clone(), bundle).unwrap();
    let saved = zeroize::Zeroizing::new(alice.export_session(bob_id.clone()).unwrap());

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
