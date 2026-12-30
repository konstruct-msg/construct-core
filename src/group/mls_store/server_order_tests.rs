//! A group as its members see it through the server: one line of commits, one taken per epoch.
//! The server here does what construct-server's `SubmitCommit` and `FetchCommits` do and no more.

use openmls::group::MlsGroupJoinConfig;
use openmls::prelude::{
    Capabilities, CredentialType, ExtensionType, LeafNodeParameters, Lifetime, NewSignerBundle,
};

use super::*;
use serde_bytes::ByteBuf;
use std::collections::BTreeMap;

const INVITE: [u8; 16] = [7; 16];

struct Taken {
    commit: Vec<u8>,
    welcome: Vec<u8>,
}

/// The commit taken in epoch `n` is `line[n]`.
#[derive(Default)]
struct Server {
    line: Vec<Taken>,
}

impl Server {
    /// `false` is `EPOCH_MISMATCH`: somebody was first.
    fn submit(&mut self, epoch: u64, commit: Vec<u8>, welcome: Vec<u8>) -> bool {
        if epoch != self.line.len() as u64 {
            return false;
        }
        self.line.push(Taken { commit, welcome });
        true
    }
}

fn new_signer() -> SignatureKeyPair {
    SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).expect("keygen")
}

fn store_of(signer: &SignatureKeyPair) -> MlsStore {
    let kept = construct_store::Store::open_in_memory(&[7; 32]).expect("store");
    MlsStore::open(
        Arc::new(kept),
        signer.private().to_vec(),
        signer.to_public_vec(),
    )
}

fn new_store() -> MlsStore {
    store_of(&new_signer())
}

/// The same device after a restart: what it has is what the disk has.
fn restarted(store: &MlsStore) -> MlsStore {
    MlsStore::open_in(
        store.provider.storage().kept_in(),
        store.signer.private().to_vec(),
        store.signer.to_public_vec(),
    )
}

/// A KeyPackage that answers no invite, as builds before 0.140.0 published them.
fn catalogue_key_package(store: &MlsStore) -> Vec<u8> {
    store.build_key_package(KeyPackage::builder()).expect("kp")
}

fn waits_on_nothing(store: &MlsStore, group: &[u8]) -> bool {
    let own = store.provider.storage().own_commit(group);
    own.expect("read").is_none()
}

fn answer(store: &MlsStore, group: &[u8]) -> InvitedDevice {
    let accepted = store.accept_invite(group, &INVITE).expect("accept");
    InvitedDevice {
        invite_id: INVITE.to_vec(),
        key_package: accepted.key_package,
        consent_signature: accepted.consent_signature,
    }
}

/// Reads the server's line from the epoch the member is in.
fn catch_up(member: &mut MlsStore, group: &[u8], server: &Server) {
    let from = member.epoch(group).expect("epoch") as usize;
    for taken in &server.line[from..] {
        member.process_commit(group, &taken.commit).expect("commit");
    }
}

/// Adds in one commit and lets the newcomers in.
fn add(
    admin: &mut MlsStore,
    group: &[u8],
    server: &mut Server,
    newcomers: &mut [(&mut MlsStore, InvitedDevice)],
) {
    let answers: Vec<InvitedDevice> = newcomers.iter().map(|(_, a)| copy(a)).collect();
    let epoch = admin.epoch(group).expect("epoch");
    let added = admin.add_members(group, &answers).expect("add");
    assert!(server.submit(epoch, added.commit, added.welcome));
    admin.confirm_commit(group, epoch).expect("confirm");
    let welcome = &server.line.last().expect("taken").welcome;
    for (newcomer, _) in newcomers {
        assert_eq!(newcomer.join_from_welcome(welcome).expect("join"), group);
    }
}

fn copy(a: &InvitedDevice) -> InvitedDevice {
    InvitedDevice {
        invite_id: a.invite_id.clone(),
        key_package: a.key_package.clone(),
        consent_signature: a.consent_signature.clone(),
    }
}

fn everybody_reads_everybody(members: &mut [&mut MlsStore], group: &[u8]) {
    for writer in 0..members.len() {
        let sent = members[writer]
            .encrypt(group, &[writer as u8])
            .expect("encrypt");
        for reader in (0..members.len()).filter(|&r| r != writer) {
            let read = members[reader].decrypt(group, &sent).expect("decrypt");
            assert_eq!(read, [writer as u8], "{reader} reads {writer}");
        }
    }
}

/// Alice's group with Bob in it, both in epoch 1.
fn alice_and_bob() -> (MlsStore, MlsStore, Vec<u8>, Server) {
    let (mut alice, mut bob) = (new_store(), new_store());
    let group = alice.create_group().expect("create");
    let mut server = Server::default();
    let bobs = answer(&bob, &group);
    add(&mut alice, &group, &mut server, &mut [(&mut bob, bobs)]);
    (alice, bob, group, server)
}

// ── Task 463: three invited at once ────────────────────────────────────

/// All three have answered before the first of them is added, so two answers are used in an epoch
/// later than the one they were given in.
#[test]
fn three_invited_at_once_come_in_in_any_order() {
    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let mut alice = new_store();
        let group = alice.create_group().expect("create");
        let mut server = Server::default();
        let mut invited = [new_store(), new_store(), new_store()];
        let mut answers: Vec<_> = invited.iter().map(|s| Some(answer(s, &group))).collect();

        for (n, who) in order.into_iter().enumerate() {
            let given = answers[who].take().expect("once");
            add(
                &mut alice,
                &group,
                &mut server,
                &mut [(&mut invited[who], given)],
            );
            for earlier in &order[..n] {
                catch_up(&mut invited[*earlier], &group, &server);
            }
        }

        let [a, b, c] = &mut invited;
        everybody_reads_everybody(&mut [&mut alice, a, b, c], &group);
    }
}

#[test]
fn three_answers_go_into_one_commit() {
    let (mut alice, mut bob, mut carol, mut dave) =
        (new_store(), new_store(), new_store(), new_store());
    let group = alice.create_group().expect("create");
    let (b, c, d) = (
        answer(&bob, &group),
        answer(&carol, &group),
        answer(&dave, &group),
    );
    add(
        &mut alice,
        &group,
        &mut Server::default(),
        &mut [(&mut bob, b), (&mut carol, c), (&mut dave, d)],
    );
    assert_eq!(alice.epoch(&group).expect("epoch"), 1);
    everybody_reads_everybody(&mut [&mut alice, &mut bob, &mut carol, &mut dave], &group);
}

// ── The server's answer to our commit ──────────────────────────────────

/// Two admins add at once. The refused one goes on in the winner's epoch and adds the same answer
/// again: Dave is not asked twice.
#[test]
fn a_refused_commit_is_dropped_and_the_same_answer_is_added_again() {
    let (mut alice, mut bob, group, mut server) = alice_and_bob();
    let (mut carol, mut dave) = (new_store(), new_store());
    let (carols, daves) = (answer(&carol, &group), answer(&dave, &group));

    let refused = alice
        .add_members(&group, std::slice::from_ref(&daves))
        .expect("add");
    add(&mut bob, &group, &mut server, &mut [(&mut carol, carols)]);
    assert!(!server.submit(1, refused.commit, refused.welcome));

    alice.discard_commit(&group, 1).expect("discard");
    assert_eq!(alice.epoch(&group).expect("epoch"), 1);
    catch_up(&mut alice, &group, &server);
    add(&mut alice, &group, &mut server, &mut [(&mut dave, daves)]);
    catch_up(&mut bob, &group, &server);
    catch_up(&mut carol, &group, &server);

    everybody_reads_everybody(&mut [&mut alice, &mut bob, &mut carol, &mut dave], &group);
}

/// The winner's commit arrives before the refusal does: it takes the place of ours.
#[test]
fn anothers_commit_takes_the_place_of_ours() {
    let (mut alice, mut bob, group, mut server) = alice_and_bob();
    let (mut carol, dave) = (new_store(), new_store());
    let carols = answer(&carol, &group);

    alice
        .add_members(&group, &[answer(&dave, &group)])
        .expect("add");
    add(&mut bob, &group, &mut server, &mut [(&mut carol, carols)]);
    catch_up(&mut alice, &group, &server);

    assert_eq!(alice.member_count(&group).expect("count"), 3);
    assert!(
        alice.confirm_commit(&group, 1).is_err(),
        "nothing to confirm"
    );
    assert!(
        alice.confirm_commit(&group, 2).is_err(),
        "nor by a new name"
    );
    assert!(waits_on_nothing(&alice, &group));
    everybody_reads_everybody(&mut [&mut alice, &mut bob, &mut carol], &group);
}

/// The server took the commit, the answer was lost and the app was closed. Our own commit comes
/// back with the others'.
#[test]
fn a_commit_whose_answer_was_lost_is_applied_when_it_comes_back() {
    let (mut alice, mut bob, group, mut server) = alice_and_bob();
    let mut carol = new_store();
    let added = alice
        .add_members(&group, &[answer(&carol, &group)])
        .expect("add");
    assert!(server.submit(1, added.commit, added.welcome.clone()));

    let mut alice = restarted(&alice);
    assert!(matches!(
        alice.add_members(&group, &[answer(&new_store(), &group)]),
        Err(MlsError::CommitPending)
    ));
    catch_up(&mut alice, &group, &server);
    assert_eq!(alice.epoch(&group).expect("epoch"), 2);
    assert!(waits_on_nothing(&alice, &group));

    catch_up(&mut bob, &group, &server);
    carol.join_from_welcome(&added.welcome).expect("join");
    everybody_reads_everybody(&mut [&mut alice, &mut bob, &mut carol], &group);
}

#[test]
fn an_answer_about_another_epoch_changes_nothing() {
    let (mut alice, _, group, _) = alice_and_bob();
    let leaf_of_bob = 1;
    alice.remove_member(&group, leaf_of_bob).expect("remove");

    assert!(alice.confirm_commit(&group, 0).is_err());
    assert!(alice.discard_commit(&group, 2).is_err());
    assert!(matches!(
        alice.remove_member(&group, leaf_of_bob),
        Err(MlsError::CommitPending)
    ));
    assert_eq!(alice.member_count(&group).expect("count"), 2);

    alice.confirm_commit(&group, 1).expect("confirm");
    assert_eq!(alice.member_count(&group).expect("count"), 1);
    assert!(waits_on_nothing(&alice, &group));
}

/// A commit we were refused is not taken for the one that waits now.
#[test]
fn a_discarded_commit_is_not_mistaken_for_the_next_one() {
    let (mut alice, _, group, _) = alice_and_bob();
    let first = alice.remove_member(&group, 1).expect("remove");
    alice.discard_commit(&group, 1).expect("discard");
    assert!(waits_on_nothing(&alice, &group));
    alice
        .add_members(&group, &[answer(&new_store(), &group)])
        .expect("add");

    assert!(alice.process_commit(&group, &first).is_err());
    assert_eq!(alice.epoch(&group).expect("epoch"), 1);
}

// ── Consent, as the inviter checks it ──────────────────────────────────

/// An answer whose signature is right for this group and `INVITE`, whatever the KeyPackage says.
/// The server would take it; the members would not.
fn signed_for_the_server(store: &MlsStore, group: &[u8], key_package: Vec<u8>) -> InvitedDevice {
    let message = Consent::new(group, &INVITE)
        .expect("ids")
        .server_message(&consent::key_package_ref(&key_package));
    InvitedDevice {
        invite_id: INVITE.to_vec(),
        consent_signature: store.signer.sign(&message).expect("sign"),
        key_package,
    }
}

#[test]
fn an_answer_that_is_not_to_this_invite_is_not_added() {
    let mut alice = new_store();
    let group = alice.create_group().expect("create");
    let bob = new_store();

    let mut another_invite = answer(&bob, &group);
    another_invite.invite_id = vec![8; 16];
    let another_group = answer(&bob, &[9; 16]);
    let mut anothers_signature = answer(&bob, &group);
    anothers_signature.consent_signature = answer(&bob, &group).consent_signature;
    let catalogue = catalogue_key_package(&bob);
    let from_the_catalogue = signed_for_the_server(&bob, &group, catalogue);
    let elsewhere = bob.accept_invite(&group, &[8; 16]).expect("accept");
    let inside_another_invite = signed_for_the_server(&bob, &group, elsewhere.key_package);

    for (what, given) in [
        ("another invite", another_invite),
        ("another group", another_group),
        ("another key package's signature", anothers_signature),
        ("a catalogue key package", from_the_catalogue),
        ("a key package for another invite", inside_another_invite),
    ] {
        assert!(
            matches!(
                alice.add_members(&group, &[given]),
                Err(MlsError::NoConsent(_))
            ),
            "{what}"
        );
    }
    alice
        .add_members(&group, &[answer(&bob, &group)])
        .expect("nothing was left waiting");
}

/// What the server gets is what it checks: the hash of the KeyPackage as sent, signed by the key
/// the device is known by.
#[test]
fn the_server_can_check_the_consent() {
    let mut alice = new_store();
    let group = alice.create_group().expect("create");
    assert_eq!((group[6] >> 4, group[8] >> 6), (4, 2), "a UUID, version 4");
    let bob = new_store();
    let bobs = answer(&bob, &group);
    let added = alice
        .add_members(&group, std::slice::from_ref(&bobs))
        .expect("add");

    let hash = Sha256::digest(&bobs.key_package).to_vec();
    assert_eq!(added.key_package_refs, std::slice::from_ref(&hash));
    let line = format!(
        "CONSTRUCT_GROUP_CONSENT:{}:07070707-0707-0707-0707-070707070707:{}",
        crate::uuid::to_text(&group.try_into().expect("16 bytes")),
        hex::encode(hash)
    );
    let key = bob.signer.to_public_vec().try_into().expect("32 bytes");
    ed25519_dalek::VerifyingKey::from_bytes(&key)
        .expect("key")
        .verify_strict(
            line.as_bytes(),
            &ed25519_dalek::Signature::from_slice(&bobs.consent_signature).expect("signature"),
        )
        .expect("the server's check");
}

// ── Consent, as the members check it: the admin's client is dishonest ──

/// Adds whatever it is given, as a client without our checks would. The commit and the Welcome.
fn add_unchecked(admin: &mut MlsStore, group: &[u8], key_package: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let message = MlsMessageIn::tls_deserialize_exact(key_package).expect("kp");
    let MlsMessageBodyIn::KeyPackage(kp) = message.extract() else {
        panic!("not a key package")
    };
    let kp = kp
        .validate(admin.provider.crypto(), ProtocolVersion::Mls10)
        .expect("valid for MLS");
    let (commit, welcome) = admin
        .in_group(group, |held, provider, signer| {
            let (commit, welcome, _) = held.add_members(provider, signer, &[kp]).expect("add");
            held.merge_pending_commit(provider).expect("merge");
            Ok((commit, welcome))
        })
        .expect("group");
    (
        commit.to_bytes().expect("commit"),
        welcome.to_bytes().expect("welcome"),
    )
}

/// By the number and by the size of the keys: an ML-KEM-768 key with an X25519 one behind it.
#[test]
fn a_group_and_an_answer_to_an_invite_are_post_quantum() {
    let (alice, _, group, _) = alice_and_bob();
    let suite = alice.groups[&group].ciphersuite();
    assert_eq!(u16::from(suite), 0x0010);

    let answered = answer(&new_store(), &group).key_package;
    let answered = MlsMessageIn::tls_deserialize_exact(&answered).expect("decode");
    let MlsMessageBodyIn::KeyPackage(answered) = answered.extract() else {
        panic!("not a KeyPackage");
    };
    let answered = answered
        .validate(alice.provider.crypto(), ProtocolVersion::Mls10)
        .expect("valid");
    assert_eq!(u16::from(answered.ciphersuite()), 0x0010);
    assert_eq!(answered.hpke_init_key().as_slice().len(), 1184 + 32);
}

/// A device that agreed with a classical KeyPackage does not get in, and the group is as it was.
#[test]
fn a_classical_answer_is_not_added() {
    let (mut alice, mut bob, group, _) = alice_and_bob();
    let carol = new_store();
    let classical = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
    let consent = Consent::new(&group, &INVITE).and_then(|c| c.extensions());
    let bundle = KeyPackage::builder()
        .leaf_node_capabilities(Capabilities::new(
            None,
            Some(&[classical, CIPHERSUITE]),
            Some(&[ExtensionType::Unknown(consent::CONSENT_EXTENSION)]),
            None,
            Some(&[CredentialType::Basic]),
        ))
        .key_package_extensions(consent.expect("extension"))
        .build(
            classical,
            &carol.provider,
            &carol.signer,
            carol.credential(),
        )
        .expect("build");
    let key_package = MlsMessageOut::from(bundle.key_package().clone())
        .to_bytes()
        .expect("encode");
    let carols = signed_for_the_server(&carol, &group, key_package);

    let refused = alice.add_members(&group, &[carols]);
    assert!(matches!(refused, Err(MlsError::CryptoError(_))));
    everybody_reads_everybody(&mut [&mut alice, &mut bob], &group);
}

/// A KeyPackage of `signer` whose credential shows `shown` instead.
fn key_package_showing(signer: &SignatureKeyPair, shown: Vec<u8>, group: &[u8]) -> Vec<u8> {
    let bundle = KeyPackage::builder()
        .leaf_node_capabilities(consent::capabilities())
        .key_package_extensions(
            Consent::new(group, &INVITE)
                .and_then(|c| c.extensions())
                .expect("extension"),
        )
        .build(
            CIPHERSUITE,
            &new_store().provider,
            signer,
            CredentialWithKey {
                credential: BasicCredential::new(shown).into(),
                signature_key: signer.to_public_vec().into(),
            },
        )
        .expect("build");
    MlsMessageOut::from(bundle.key_package().clone())
        .to_bytes()
        .expect("encode")
}

fn stays_put(member: &mut MlsStore, group: &[u8], commit: &[u8]) -> MlsError {
    let refused = member.process_commit(group, commit).expect_err("refused");
    assert_eq!(member.epoch(group).expect("epoch"), 1);
    assert_eq!(member.member_count(group).expect("count"), 2);
    refused
}

#[test]
fn members_refuse_somebody_who_was_not_asked() {
    let (mut alice, mut bob, group, _) = alice_and_bob();
    let catalogue = catalogue_key_package(&new_store());
    let (commit, _) = add_unchecked(&mut alice, &group, &catalogue);
    assert!(matches!(
        stays_put(&mut bob, &group, &commit),
        MlsError::NoConsent(_)
    ));
}

#[test]
fn members_refuse_somebody_who_agreed_to_another_group() {
    let (mut alice, mut bob, group, _) = alice_and_bob();
    let elsewhere = answer(&new_store(), &[9; 16]).key_package;
    let (commit, _) = add_unchecked(&mut alice, &group, &elsewhere);
    assert!(matches!(
        stays_put(&mut bob, &group, &commit),
        MlsError::NoConsent(_)
    ));
}

/// The admin makes up a device of their own and shows Carol's key as its name.
#[test]
fn a_leaf_that_shows_anothers_name_is_refused_by_everybody() {
    let (mut alice, mut bob, group, _) = alice_and_bob();
    let carol = new_signer().to_public_vec();
    let forged = key_package_showing(&new_signer(), carol, &group);

    let given = InvitedDevice {
        invite_id: INVITE.to_vec(),
        key_package: forged.clone(),
        consent_signature: vec![0; 64],
    };
    assert!(matches!(
        bob.add_members(&group, &[given]),
        Err(MlsError::CryptoError(_))
    ));

    let (commit, _) = add_unchecked(&mut alice, &group, &forged);
    assert!(matches!(
        stays_put(&mut bob, &group, &commit),
        MlsError::CryptoError(_)
    ));

    // Somebody asked honestly learns it from the tree they are let into.
    let mut dave = new_store();
    let daves = answer(&dave, &group).key_package;
    let (_, welcome) = add_unchecked(&mut alice, &group, &daves);
    assert!(matches!(
        dave.join_from_welcome(&welcome),
        Err(MlsError::CryptoError(_))
    ));
    assert!(matches!(dave.epoch(&group), Err(MlsError::NotAMember)));
}

#[test]
fn a_member_cannot_hand_their_seat_to_another_device() {
    let (alice, mut bob, group, _) = alice_and_bob();
    let other = new_signer();
    let mut held = load_group(&alice.provider, &group).expect("group");
    let commit = held
        .self_update_with_new_signer(
            &alice.provider,
            &alice.signer,
            NewSignerBundle {
                signer: &other,
                credential_with_key: CredentialWithKey {
                    credential: BasicCredential::new(other.to_public_vec()).into(),
                    signature_key: other.to_public_vec().into(),
                },
            },
            LeafNodeParameters::default(),
        )
        .expect("update")
        .into_commit()
        .to_bytes()
        .expect("encode");
    assert!(matches!(
        stays_put(&mut bob, &group, &commit),
        MlsError::NoConsent(_)
    ));
}

/// MLS lets a stranger with the group's public state commit themselves in.
#[test]
fn nobody_joins_by_their_own_commit() {
    let (alice, mut bob, group, _) = alice_and_bob();
    let info = load_group(&alice.provider, &group)
        .expect("group")
        .export_group_info(alice.provider.crypto(), &alice.signer, true)
        .expect("info")
        .to_bytes()
        .expect("encode");
    let MlsMessageBodyIn::GroupInfo(info) = MlsMessageIn::tls_deserialize_exact(&info)
        .expect("decode")
        .extract()
    else {
        panic!("not a group info")
    };

    let stranger = new_store();
    let (_, bundle) = OpenMlsGroup::external_commit_builder()
        .with_config(MlsGroupJoinConfig::default())
        .build_group(&stranger.provider, info, stranger.credential())
        .expect("group")
        .load_psks(stranger.provider.storage())
        .expect("psks")
        .build(
            stranger.provider.rand(),
            stranger.provider.crypto(),
            &stranger.signer,
            |_| true,
        )
        .expect("build")
        .finalize(&stranger.provider)
        .expect("finalize");
    let commit = bundle.into_commit().to_bytes().expect("encode");
    assert!(matches!(
        stays_put(&mut bob, &group, &commit),
        MlsError::NoConsent(_)
    ));
}

// ── Consent, as the invited device checks it ───────────────────────────

#[test]
fn an_answer_to_one_group_does_not_open_another() {
    let (mut alice, mut bob) = (new_store(), new_store());
    let agreed = alice.create_group().expect("create");
    let other = alice.create_group().expect("create");
    let bobs = answer(&bob, &agreed);
    let (_, welcome) = add_unchecked(&mut alice, &other, &bobs.key_package);
    assert!(matches!(
        bob.join_from_welcome(&welcome),
        Err(MlsError::NoConsent(_))
    ));
    assert!(matches!(bob.epoch(&other), Err(MlsError::NotAMember)));
}

#[test]
fn a_catalogue_key_package_opens_no_group() {
    let (mut alice, mut bob) = (new_store(), new_store());
    let group = alice.create_group().expect("create");
    let catalogue = catalogue_key_package(&bob);
    let (_, welcome) = add_unchecked(&mut alice, &group, &catalogue);
    assert!(matches!(
        bob.join_from_welcome(&welcome),
        Err(MlsError::NoConsent(_))
    ));
}

/// Mallory makes a group under the id of the one Bob is in. Bob's answer to a third group does not
/// let it take that place.
#[test]
fn a_refused_welcome_leaves_the_group_it_imitates_alone() {
    let (mut alice, mut bob, group, _) = alice_and_bob();
    let mut mallory = new_store();
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHERSUITE)
        .use_ratchet_tree_extension(true)
        .build();
    let imitation = mallory
        .provider
        .keep(|provider| {
            Ok(OpenMlsGroup::new_with_group_id(
                provider,
                &mallory.signer,
                &config,
                GroupId::from_slice(&group),
                mallory.credential(),
            )
            .expect("create"))
        })
        .expect("kept");
    mallory.groups.insert(group.clone(), imitation);
    let elsewhere = answer(&bob, &[9; 16]).key_package;
    let (_, welcome) = add_unchecked(&mut mallory, &group, &elsewhere);

    assert!(matches!(
        bob.join_from_welcome(&welcome),
        Err(MlsError::NoConsent(_))
    ));
    let mut bob = restarted(&bob);
    everybody_reads_everybody(&mut [&mut alice, &mut bob], &group);
}

/// Removed while offline and invited again: the server never shows Bob the removal. The commit he
/// was waiting on belongs to the time before.
#[test]
fn a_device_removed_unawares_comes_back_on_a_new_invite() {
    let (mut alice, mut bob, group, mut server) = alice_and_bob();
    bob.remove_member(&group, 0).expect("remove");
    let removal = alice.remove_member(&group, 1).expect("remove");
    assert!(server.submit(1, removal, vec![]));
    alice.confirm_commit(&group, 1).expect("confirm");

    let bobs = answer(&bob, &group);
    add(&mut alice, &group, &mut server, &mut [(&mut bob, bobs)]);
    assert_eq!(bob.epoch(&group).expect("epoch"), 3);
    assert!(waits_on_nothing(&bob, &group));
    everybody_reads_everybody(&mut [&mut alice, &mut bob], &group);
}

/// Bob joined and has never committed, so his leaf is still the one of his answer, and its term
/// is over. Carol can join all the same.
#[test]
fn a_group_older_than_its_members_answers_still_takes_people_in() {
    let (mut alice, mut bob, mut carol) = (new_store(), new_store(), new_store());
    let group = alice.create_group().expect("create");
    let term = 2;
    let short_lived = bob
        .build_key_package(
            KeyPackage::builder()
                .leaf_node_capabilities(consent::capabilities())
                .key_package_extensions(
                    Consent::new(&group, &INVITE)
                        .and_then(|c| c.extensions())
                        .expect("extension"),
                )
                .key_package_lifetime(Lifetime::new(term)),
        )
        .expect("kp");
    let (_, welcome) = add_unchecked(&mut alice, &group, &short_lived);
    bob.join_from_welcome(&welcome).expect("bob joins");
    std::thread::sleep(std::time::Duration::from_secs(term + 1));

    let (commit, welcome) = {
        let carols = answer(&carol, &group);
        let added = alice.add_members(&group, &[carols]).expect("add");
        alice.confirm_commit(&group, 1).expect("confirm");
        (added.commit, added.welcome)
    };
    bob.process_commit(&group, &commit).expect("bob follows");
    carol.join_from_welcome(&welcome).expect("carol joins");
    everybody_reads_everybody(&mut [&mut alice, &mut bob, &mut carol], &group);
}

/// The bytes the last write put on the disk: a checkpoint follows each commit, so the
/// log holds that commit alone.
fn last_write(dir: &std::path::Path) -> u64 {
    std::fs::metadata(dir.join("store.db-wal"))
        .expect("wal")
        .len()
}

/// Bytes put on the disk by one message sent and one received, by a device in `others` more groups.
fn a_messages_cost(others: usize) -> (u64, u64) {
    let dir = tempfile::tempdir().expect("dir");
    let kept = construct_store::Store::open(dir.path().join("store.db"), &[7; 32]).expect("store");
    let signer = new_signer();
    let mut alice = MlsStore::open(
        Arc::new(kept),
        signer.private().to_vec(),
        signer.to_public_vec(),
    );
    for _ in 0..others {
        alice.create_group().expect("create");
    }
    let (mut bob, mut server) = (new_store(), Server::default());
    let group = alice.create_group().expect("create");
    let bobs = answer(&bob, &group);
    add(&mut alice, &group, &mut server, &mut [(&mut bob, bobs)]);

    // The first message of each side opens its ratchet; the ones after it are the usual ones.
    everybody_reads_everybody(&mut [&mut alice, &mut bob], &group);
    let theirs = bob.encrypt(&group, b"hello").expect("encrypt");
    alice.encrypt(&group, b"hello").expect("encrypt");
    let sent = last_write(dir.path());
    alice.decrypt(&group, &theirs).expect("decrypt");
    (sent, last_write(dir.path()))
}

/// Until 0.140.0 every message rewrote the state of every group: 3.1 MB with 50 groups of 50
/// (todo 340). Mutation: write one more record with each change, a snapshot of all the others.
#[test]
fn a_message_writes_as_much_whatever_other_groups_there_are() {
    let (sent, received) = a_messages_cost(0);
    let (sent_of_many, received_of_many) = a_messages_cost(40);
    // A bigger table is a deeper tree: a page or two more, however many groups there are.
    const TWO_PAGES: u64 = 2 * (4096 + 24);
    assert!(
        sent_of_many <= sent + TWO_PAGES,
        "sent: {sent} alone, {sent_of_many} beside 40 groups"
    );
    assert!(
        received_of_many <= received + TWO_PAGES,
        "received: {received} alone, {received_of_many} beside 40 groups"
    );
    assert!(
        sent.max(received) < 20_000,
        "{sent} sent, {received} received"
    );
}

/// Mutations: put the group back into memory after a failed write; write each record on its own.
#[test]
fn what_the_disk_did_not_take_did_not_happen() {
    use crate::store_handle::DISK_IS_FULL;
    let (mut alice, mut bob, group, _) = alice_and_bob();
    let message = alice.encrypt(&group, b"hello").expect("encrypt");
    let carol = answer(&new_store(), &group);

    DISK_IS_FULL.set(true);
    let refused = [
        bob.decrypt(&group, &message).map(drop),
        bob.add_members(&group, std::slice::from_ref(&carol))
            .map(drop),
        bob.create_group().map(drop),
        bob.accept_invite(&[9; 16], &INVITE).map(drop),
    ];
    DISK_IS_FULL.set(false);
    for one in refused {
        assert!(matches!(one, Err(MlsError::StoreUnavailable(_))), "{one:?}");
    }

    // Its key was not spent and no commit waits: both go as if for the first time.
    assert_eq!(bob.decrypt(&group, &message).expect("again"), b"hello");
    bob.add_members(&group, &[carol]).expect("no commit waits");
    let mut bob = restarted(&bob);
    assert!(
        bob.decrypt(&group, &message).is_err(),
        "a key is spent once, on the disk too"
    );
}

/// Whoever holds a KeyPackage can write a Welcome with it. A false one must not use it up: the
/// true one is still to come. Mutation: write what a refused operation changed.
#[test]
fn a_false_welcome_does_not_spend_the_answer() {
    let (mut alice, mut mallory, mut bob) = (new_store(), new_store(), new_store());
    let group = alice.create_group().expect("create");
    let of_mallory = mallory.create_group().expect("create");
    let given = answer(&bob, &group);

    let (_, false_welcome) = add_unchecked(&mut mallory, &of_mallory, &given.key_package);
    assert!(matches!(
        bob.join_from_welcome(&false_welcome),
        Err(MlsError::NoConsent(_))
    ));

    let added = alice.add_members(&group, &[given]).expect("add");
    alice.confirm_commit(&group, 0).expect("confirm");
    let mut bob = restarted(&bob);
    bob.join_from_welcome(&added.welcome).expect("the true one");
    everybody_reads_everybody(&mut [&mut alice, &mut bob], &group);
}

/// A leave is a proposal: it waits beside the group until somebody commits it, over a restart too.
/// Mutation: keep no order of the proposals.
#[test]
fn a_leave_waits_over_a_restart() {
    let (_, mut bob, group, _) = alice_and_bob();
    bob.leave_group(&group).expect("leave");
    let waiting = restarted(&bob)
        .in_group(&group, |g, _, _| Ok(g.pending_proposals().count()))
        .expect("group");
    assert_eq!(waiting, 1);
}

const KEPT: &str = "src/group/mls_store/fixtures/openmls_0_10_suite_0x0010.rmp";

/// Every phone keeps what an earlier OpenMLS wrote. `KEPT` was written by core 0.140.0: Alice and
/// Bob in epoch 1, his message on its way to her, her commit adding Carol sent and not answered,
/// Carol waiting for the Welcome. The next version of OpenMLS has to go on from there.
///
/// It is read as it is here, never written again: a file a later version wrote proves nothing.
#[test]
fn a_state_written_by_openmls_0_10_goes_on_where_it_stopped() {
    let kept: BTreeMap<String, ByteBuf> =
        rmp_serde::from_slice(include_bytes!("fixtures/openmls_0_10_suite_0x0010.rmp"))
            .expect("fixture");
    let bytes = |name: &str| kept[name].to_vec();
    let device = |name: &str| {
        let store = construct_store::Store::open_in_memory(&[7; 32]).expect("store");
        let records: Vec<(ByteBuf, u8, ByteBuf, ByteBuf)> =
            rmp_serde::from_slice(&kept[&format!("{name}.records")]).expect("records");
        let records: Vec<_> = records
            .into_iter()
            .map(|(group_id, kind, part, value)| {
                let key = construct_store::MlsRecordKey {
                    group_id: group_id.into_vec(),
                    kind,
                    part: part.into_vec(),
                };
                (key, Some(value))
            })
            .collect();
        store.write_mls_records(&records).expect("write");
        MlsStore::open(
            Arc::new(store),
            bytes(&format!("{name}.private")),
            bytes(&format!("{name}.public")),
        )
    };
    let (mut alice, mut bob, mut carol) = (device("alice"), device("bob"), device("carol"));
    let group = bytes("group");

    let read = alice.decrypt(&group, &bytes("message")).expect("decrypt");
    assert_eq!(read, b"on its way");
    // The answer was lost: her own commit comes back from the server, as it was sent.
    alice.process_commit(&group, &bytes("commit")).expect("own");
    bob.process_commit(&group, &bytes("commit")).expect("bob");
    carol.join_from_welcome(&bytes("welcome")).expect("carol");

    everybody_reads_everybody(&mut [&mut alice, &mut bob, &mut carol], &group);
    let mut alice = restarted(&alice);
    everybody_reads_everybody(&mut [&mut alice, &mut bob, &mut carol], &group);
}

/// Writes the state the test above reads, for a new version of OpenMLS or another suite: under a
/// new name, beside the old one. Its KeyPackages live 50 years.
#[test]
#[ignore = "writes a fixture"]
fn write_the_state_as_this_version_keeps_it() {
    let long_lived = |store: &MlsStore, group: &[u8]| {
        let consent = Consent::new(group, &INVITE).and_then(|c| c.extensions());
        let key_package = store
            .build_key_package(
                KeyPackage::builder()
                    .leaf_node_capabilities(consent::capabilities())
                    .key_package_extensions(consent.expect("extension"))
                    .key_package_lifetime(Lifetime::new(50 * 365 * 86_400)),
            )
            .expect("kp");
        signed_for_the_server(store, group, key_package)
    };
    let (mut alice, mut bob, carol) = (new_store(), new_store(), new_store());
    let group = alice.create_group().expect("create");
    let bobs = long_lived(&bob, &group);
    let mut server = Server::default();
    add(&mut alice, &group, &mut server, &mut [(&mut bob, bobs)]);
    everybody_reads_everybody(&mut [&mut alice, &mut bob], &group);
    let message = bob.encrypt(&group, b"on its way").expect("encrypt");
    let carols = long_lived(&carol, &group);
    let added = alice.add_members(&group, &[carols]).expect("add");

    let mut kept: BTreeMap<String, ByteBuf> = [
        ("group", group.clone()),
        ("message", message),
        ("commit", added.commit),
        ("welcome", added.welcome),
    ]
    .map(|(name, bytes)| (name.to_string(), ByteBuf::from(bytes)))
    .into();
    for (name, store) in [("alice", &alice), ("bob", &bob), ("carol", &carol)] {
        let records: Vec<_> = store
            .provider
            .storage()
            .all(&[&[], &group])
            .into_iter()
            .map(|(key, value)| {
                (
                    ByteBuf::from(key.group_id),
                    key.kind,
                    ByteBuf::from(key.part),
                    ByteBuf::from(value.to_vec()),
                )
            })
            .collect();
        let records = rmp_serde::to_vec(&records).expect("encode");
        kept.insert(format!("{name}.records"), records.into());
        kept.insert(
            format!("{name}.private"),
            store.signer.private().to_vec().into(),
        );
        kept.insert(
            format!("{name}.public"),
            store.signer.to_public_vec().into(),
        );
    }
    assert!(!std::path::Path::new(KEPT).exists(), "it is there already");
    std::fs::write(KEPT, rmp_serde::to_vec(&kept).expect("encode")).expect("write");
}
