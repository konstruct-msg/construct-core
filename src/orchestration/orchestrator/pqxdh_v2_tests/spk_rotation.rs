//! The weekly change of both signed prekeys: what each end can still open when the server's answer,
//! or the app itself, is lost on the way (vault todo 449).

use super::*;

/// `device` started again from the records the app had saved.
fn restarted(keys: &[u8], kyber: &[u8], id: &str) -> Orchestrator {
    let record = crate::cfe::decode_as::<crate::cfe::CfePrivateKeysV1>(
        keys,
        crate::cfe::CfeMessageType::PrivateKeys,
    )
    .unwrap();
    let client = ClassicClient::from_private_keys_cfe(record, now()).unwrap();
    let mut o = Orchestrator::new(client, id.to_string());
    o.import_kyber_prekeys_cfe(kyber).unwrap();
    o
}

/// What the app saves after a step: the key record and the Kyber blob.
fn saved(o: &Orchestrator) -> (Vec<u8>, Vec<u8>) {
    (
        o.export_private_keys_cfe().unwrap(),
        o.export_kyber_prekeys_cfe().unwrap(),
    )
}

/// The bundle a server that took `rotation` serves for `o`.
fn bundle_with(
    o: &mut Orchestrator,
    rotation: &crate::crypto::keys::SpkRotation,
) -> (
    crate::crypto::handshake::x3dh::X3DHPublicKeyBundle,
    KyberBundleKeys,
) {
    let (mut x3dh, mut pq) = bundle_of(o, false);
    x3dh.signed_prekey_public = rotation.classic.public_key.clone();
    x3dh.signature = rotation.classic.signature.clone();
    pq.pre_key_id = Some(rotation.kyber.key_id);
    pq.pre_key_public = Some(rotation.kyber.public_key.clone());
    pq.pre_key_created_at = Some(rotation.kyber.created_at);
    pq.pre_key_signature = Some(rotation.kyber.signature.clone());
    pq.pre_key_hybrid_signature = Some(rotation.kyber.hybrid_signature.clone());
    (x3dh, pq)
}

/// A new peer writes to `bob` with `bundle`; what bob reads.
fn first_message(
    bob: &mut Orchestrator,
    bob_id: &str,
    bundle: (
        crate::crypto::handshake::x3dh::X3DHPublicKeyBundle,
        KyberBundleKeys,
    ),
) -> Vec<(String, Vec<u8>)> {
    let (mut peer, peer_id) = named_device();
    let server = trusting_server(bob);
    peer.init_session_with_bundle(bob_id, bundle.0, bundle.1, false)
        .unwrap();
    let wire = peer.encrypt_text_for(bob_id, b"hi").unwrap();
    decrypted(&receive(bob, &peer, &peer_id, &server, "m0", wire))
}

fn read() -> Vec<(String, Vec<u8>)> {
    vec![("m0".to_string(), b"hi".to_vec())]
}

/// The server took both keys, the answer was lost: what peers write to them opens at once and
/// after a restart. Until 0.120.0 the app went back to its saved keys and nobody held the new one.
///
/// Mutations: `all_prekey_private_keys` without the pending key; the record written or restored
/// without it.
#[test]
fn a_first_message_opens_when_the_answer_to_a_rotation_was_lost() {
    let (mut bob, bob_id) = named_device();
    let rotation = bob.begin_spk_rotation().unwrap();
    let (keys, kyber) = saved(&bob);

    let bundle = bundle_with(&mut bob, &rotation);
    assert_eq!(first_message(&mut bob, &bob_id, bundle), read());

    let mut bob = restarted(&keys, &kyber, &bob_id);
    let bundle = bundle_with(&mut bob, &rotation);
    assert_eq!(first_message(&mut bob, &bob_id, bundle), read());
}

/// The server never took them: the old keys are still served, and still open.
///
/// Mutation: `begin_spk_rotation` makes the new key current.
#[test]
fn an_unconfirmed_rotation_leaves_the_bundle_as_it_was() {
    let (mut bob, bob_id) = named_device();
    let before = bundle_of(&mut bob, false);
    bob.begin_spk_rotation().unwrap();
    let after = bundle_of(&mut bob, false);
    assert_eq!(after.0.signed_prekey_public, before.0.signed_prekey_public);
    assert_eq!(after.0.signature, before.0.signature);
    assert_eq!(after.1.pre_key_id, before.1.pre_key_id);
    assert_eq!(first_message(&mut bob, &bob_id, after), read());
}

/// Asked again, also after a restart, it is the same keys: the server may hold them. After the
/// commit the next rotation has new ones under ids of their own.
///
/// Mutations: `begin_signed_prekey_rotation` always generates; `restore_pending_prekey` leaves
/// `next_prekey_id`.
#[test]
fn a_retried_rotation_sends_the_same_keys() {
    let (mut bob, bob_id) = named_device();
    let first = bob.begin_spk_rotation().unwrap();
    assert_eq!(bob.begin_spk_rotation().unwrap().classic, first.classic);

    let (keys, kyber) = saved(&bob);
    let mut bob = restarted(&keys, &kyber, &bob_id);
    let again = bob.begin_spk_rotation().unwrap();
    assert_eq!(again.classic.key_id, first.classic.key_id);
    assert_eq!(again.classic.public_key, first.classic.public_key);
    assert_eq!(again.classic.signature, first.classic.signature);
    assert_eq!(again.kyber.public_key, first.kyber.public_key);

    assert!(bob.commit_spk_rotation(first.classic.key_id, first.kyber.key_id));
    let next = bob.begin_spk_rotation().unwrap();
    assert!(next.classic.key_id > first.classic.key_id);
    assert_ne!(next.classic.public_key, first.classic.public_key);
    assert!(next.kyber.key_id > first.kyber.key_id);
}

/// A Kyber key the server refused is given up alone; the classic one waits on.
#[test]
fn a_refused_kyber_key_does_not_change_the_classic_one() {
    let (mut bob, _) = named_device();
    let first = bob.begin_spk_rotation().unwrap();
    bob.rollback_kyber_spk_rotation();
    let next = bob.begin_spk_rotation().unwrap();
    assert_eq!(next.classic.public_key, first.classic.public_key);
    assert_ne!(next.kyber.key_id, first.kyber.key_id);
}

/// Confirmed: the bundle has both new keys, and a first message to the old ones still opens.
///
/// Mutations: the commit drops the old key; the commit leaves the Kyber half.
#[test]
fn a_confirmed_rotation_serves_the_new_keys_and_opens_the_old() {
    let (mut bob, bob_id) = named_device();
    let old = bundle_of(&mut bob, false);
    let rotation = bob.begin_spk_rotation().unwrap();
    assert!(bob.commit_spk_rotation(rotation.classic.key_id, rotation.kyber.key_id));

    let new = bundle_of(&mut bob, false);
    assert_eq!(new.0.signed_prekey_public, rotation.classic.public_key);
    assert_eq!(new.0.signature, rotation.classic.signature);
    assert_eq!(new.1.pre_key_id, Some(rotation.kyber.key_id));

    let (keys, kyber) = saved(&bob);
    let mut bob = restarted(&keys, &kyber, &bob_id);
    assert_eq!(first_message(&mut bob, &bob_id, old), read());
    assert_eq!(first_message(&mut bob, &bob_id, new), read());
}

/// A commit names the keys it confirms. One for another classic key, or a second one, changes
/// nothing; a Kyber key its first publish confirmed before does not stand in the way.
///
/// Mutations: `take_if` without the id; the Kyber half committed whatever its id.
#[test]
fn a_commit_names_what_it_confirms() {
    let (mut bob, _) = named_device();
    let served = bundle_of(&mut bob, false);
    let rotation = bob.begin_spk_rotation().unwrap();
    let (classic, kyber) = (rotation.classic.key_id, rotation.kyber.key_id);

    assert!(!bob.commit_spk_rotation(classic + 1, kyber));
    let now = bundle_of(&mut bob, false);
    assert_eq!(now.0.signed_prekey_public, served.0.signed_prekey_public);
    assert_eq!(now.1.pre_key_id, served.1.pre_key_id);

    assert!(bob.commit_spk_rotation(classic, kyber + 1));
    let now = bundle_of(&mut bob, false);
    assert_eq!(now.0.signed_prekey_public, rotation.classic.public_key);
    assert_eq!(now.1.pre_key_id, served.1.pre_key_id);
    assert!(!bob.commit_spk_rotation(classic, kyber), "already current");

    let next = bob.begin_spk_rotation().unwrap();
    assert_eq!(next.kyber.key_id, kyber, "still waiting");
    assert!(bob.commit_kyber_spk_rotation());
    assert!(bob.commit_spk_rotation(next.classic.key_id, kyber));
}

/// Both signatures of the classic key verify over the X3DH message, the hybrid one under the
/// device's published hybrid key. Mutation: sign with another suite byte.
#[test]
fn the_offered_classic_key_carries_both_signatures() {
    use crate::crypto::handshake::signing::build_x3dh_sign_message;
    let (mut bob, _) = named_device();
    let classic = bob.begin_spk_rotation().unwrap().classic;
    let message = build_x3dh_sign_message(0x01, &classic.public_key);
    let bundle = bob.get_registration_bundle_fields().unwrap();
    ClassicSuiteProvider::verify(&bundle.verifying_key, &message, &classic.signature).unwrap();
    let hybrid = bob.hybrid_signature_public_key().unwrap();
    crate::crypto::hybrid_signature::verify(&hybrid, &message, &classic.hybrid_signature).unwrap();
}
