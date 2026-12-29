//! A group as its members see it through the server: one line of commits, one taken per epoch.
//! The server here does what construct-server's `SubmitCommit` and `FetchCommits` do and no more.

use openmls::group::MlsGroupJoinConfig;
use openmls::prelude::{LeafNodeParameters, Lifetime, NewSignerBundle};

use super::*;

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
    MlsStore::new(signer.private().to_vec(), signer.to_public_vec())
}

fn new_store() -> MlsStore {
    store_of(&new_signer())
}

fn restarted(store: &MlsStore) -> MlsStore {
    MlsStore::import_cfe(
        &store.export_cfe().expect("export"),
        store.signer.private().to_vec(),
        store.signer.to_public_vec(),
    )
    .expect("import")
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
    assert!(alice.own_commits.is_empty());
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
    assert!(alice.own_commits.is_empty());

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
    assert!(alice.own_commits.is_empty());
}

/// A commit we were refused is not taken for the one that waits now.
#[test]
fn a_discarded_commit_is_not_mistaken_for_the_next_one() {
    let (mut alice, _, group, _) = alice_and_bob();
    let first = alice.remove_member(&group, 1).expect("remove");
    alice.discard_commit(&group, 1).expect("discard");
    assert!(alice.own_commits.is_empty());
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
    let catalogue = bob.generate_key_package().expect("kp");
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
    let held = load_group(&admin.provider, &mut admin.groups, group).expect("group");
    let (commit, welcome, _) = held
        .add_members(&admin.provider, &admin.signer, &[kp])
        .expect("add");
    held.merge_pending_commit(&admin.provider).expect("merge");
    (
        commit.to_bytes().expect("commit"),
        welcome.to_bytes().expect("welcome"),
    )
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
            &OpenMlsRustCrypto::default(),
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
    let catalogue = new_store().generate_key_package().expect("kp");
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
    let (mut alice, mut bob, group, _) = alice_and_bob();
    let other = new_signer();
    let held = load_group(&alice.provider, &mut alice.groups, &group).expect("group");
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
    let (mut alice, mut bob, group, _) = alice_and_bob();
    let info = load_group(&alice.provider, &mut alice.groups, &group)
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
    let catalogue = bob.generate_key_package().expect("kp");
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
    let imitation = OpenMlsGroup::new_with_group_id(
        &mallory.provider,
        &mallory.signer,
        &config,
        GroupId::from_slice(&group),
        mallory.credential(),
    )
    .expect("create");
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
    assert!(bob.own_commits.is_empty());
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

// ── Persisted state ────────────────────────────────────────────────────

/// A store written before 0.130.0 has no `own` field.
#[test]
fn a_store_without_own_commits_is_written_and_read_as_before() {
    #[derive(serde::Serialize)]
    struct Before {
        ver: u8,
        entries: Vec<CfeMlsStoreEntryV1>,
    }
    let before = Before {
        ver: 1,
        entries: vec![],
    };
    let blob = cfe::encode(CfeMessageType::MlsStore, &before).expect("encode");
    let store = MlsStore::import_cfe(&blob, vec![0; 32], vec![0; 32]).expect("read");
    assert_eq!(store.export_cfe().expect("export"), blob);
}

/// Every phone with a build before 0.138.0 keeps a store openmls 0.8.1 wrote. Written by core
/// 0.137.0 (`b728281`): Alice and Bob in epoch 1, his message on its way to her, her commit adding
/// Carol sent and not answered, Carol waiting for the Welcome. KeyPackages there live 50 years, so
/// this does not start to fail when 84 days are over.
#[test]
fn a_store_written_by_openmls_0_8_1_goes_on_where_it_stopped() {
    let kept: BTreeMap<String, ByteBuf> =
        rmp_serde::from_slice(include_bytes!("fixtures/openmls_0_8_1.rmp")).expect("fixture");
    let bytes = |name: &str| kept[name].to_vec();
    let store = |name: &str| {
        MlsStore::import_cfe(
            &bytes(&format!("{name}.store")),
            bytes(&format!("{name}.private")),
            bytes(&format!("{name}.public")),
        )
        .expect("import")
    };
    let (mut alice, mut bob, mut carol) = (store("alice"), store("bob"), store("carol"));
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
