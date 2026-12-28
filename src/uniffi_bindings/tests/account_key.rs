use super::{named_core, pq_bundle};
use crate::{
    AccountKeyRefused, AccountKeyRoot, AccountKeyStanding, AccountKeyUpload, AccountKeyVerdict,
    ContactAccountListing, ContactAlarm, ContactJudgement, CryptoError, DeviceCertKeys,
    DeviceLinkEvidence, DeviceLinkQr, OfferedAccountDevice, OfferedAccountKey, OfferedPeerDevice,
    OrchestratorCore, OwnAccountListing, PeerDeviceVerdict, check_approver, contact_account_code,
    create_orchestrator_core_from_keys, device_join_request_qr, new_device_link_secret,
    read_device_link_qr, recovery_public_key, take_checked_contact_key,
};
use std::sync::Arc;

const ACCOUNT: &str = "14f28d31-0000-4000-8000-000000000001";
const PHRASE: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

/// A device and what its app keeps between launches.
struct App {
    core: Arc<OrchestratorCore>,
    id: String,
    keyring: Option<Vec<u8>>,
    pins: Option<Vec<u8>>,
    address: Option<Vec<u8>>,
}

impl App {
    fn new() -> Self {
        let (core, id) = named_core();
        Self {
            core,
            id,
            keyring: None,
            pins: None,
            address: None,
        }
    }

    fn keys(&self) -> DeviceCertKeys {
        let bundle = pq_bundle(&self.core);
        DeviceCertKeys {
            identity_public: bundle.identity_public,
            verifying_key: bundle.verifying_key,
            hybrid_public: bundle.hybrid_identity_key.unwrap(),
            hybrid_binding: bundle.hybrid_identity_signature.unwrap(),
        }
    }

    fn relaunch(&mut self) {
        let keys = self.core.export_private_keys().unwrap();
        self.core = create_orchestrator_core_from_keys(keys, self.id.clone()).unwrap();
        if let Some(keyring) = &self.keyring {
            self.core.import_account_keyring(keyring.clone()).unwrap();
        }
    }
}

/// What the server keeps.
#[derive(Default)]
struct Server {
    key: Option<OfferedAccountKey>,
    listed: Vec<Listed>,
}

struct Listed {
    id: String,
    certificate: Option<Vec<u8>>,
    by_account: Option<Vec<u8>>,
    over_account: Option<Vec<u8>>,
}

impl Server {
    fn list(&mut self, app: &App, certificate: Option<Vec<u8>>) {
        self.listed.push(Listed {
            id: app.id.clone(),
            certificate,
            by_account: None,
            over_account: None,
        });
    }

    fn put(&mut self, from: &App, upload: AccountKeyUpload) {
        for device in &mut self.listed {
            if let Some(signature) = upload.devices.iter().find(|s| s.device_id == device.id) {
                device.by_account = Some(signature.signature.clone());
            }
            if device.id == from.id {
                let before = device.over_account.take();
                device.over_account = upload.membership.clone().or(before);
            }
        }
        let root = upload
            .root
            .or(self.key.take().and_then(|key| key.root))
            .map(|r| AccountKeyRoot {
                recovery_public: r.recovery_public,
                signature: r.signature,
            });
        self.key = Some(OfferedAccountKey {
            generation: upload.generation,
            public_key: upload.public_key,
            root,
        });
    }

    fn devices(&self, apps: &[&App]) -> Vec<OfferedAccountDevice> {
        self.listed
            .iter()
            .map(|device| {
                let app = apps.iter().find(|app| app.id == device.id).unwrap();
                OfferedAccountDevice {
                    device: OfferedPeerDevice {
                        device_id: device.id.clone(),
                        keys: app.keys(),
                        certificate: device.certificate.clone(),
                    },
                    signed_by_account: device.by_account.clone(),
                    signs_account: device.over_account.clone(),
                }
            })
            .collect()
    }

    fn own(&self, to: &App, apps: &[&App]) -> OwnAccountListing {
        OwnAccountListing {
            account_id: ACCOUNT.into(),
            address: to.address.clone(),
            key: self.key.clone(),
            devices: self.devices(apps),
            pins: to.pins.clone(),
        }
    }

    fn contact(
        &self,
        address: Option<&Vec<u8>>,
        trusted: &[&App],
        known: Option<Vec<u8>>,
        apps: &[&App],
    ) -> ContactJudgement {
        let (peer, _) = named_core();
        peer.judge_contact_account(ContactAccountListing {
            account_id: ACCOUNT.into(),
            address: address.cloned(),
            key: self.key.clone(),
            devices: self.devices(apps),
            trusted_device_ids: trusted.iter().map(|app| app.id.clone()).collect(),
            known,
        })
        .unwrap()
    }
}

/// The new device shows its code; the account's one answers the secret in it, and by the answer the
/// new one knows it. Returns the certificate.
fn link(new: &mut App, old: &App) -> Vec<u8> {
    let secret = new_device_link_secret();
    let (keys, hybrid) = (new.keys(), new.keys().hybrid_public);
    let text = device_join_request_qr(
        keys.identity_public,
        hybrid,
        secret.clone(),
        "Mac".into(),
        "macos".into(),
    )
    .unwrap();
    let Some(DeviceLinkQr::JoinRequest {
        fingerprint: Some(fingerprint),
        secret: Some(shown),
        ..
    }) = read_device_link_qr(text)
    else {
        panic!("a join request reads back whole");
    };
    let certificate = old
        .core
        .issue_device_certificate(
            new.keys(),
            DeviceLinkEvidence::QrFingerprint { fingerprint },
        )
        .unwrap();
    let proof = old.core.device_link_key_proof(shown).unwrap();
    let listed = |app: &App| OfferedPeerDevice {
        device_id: app.id.clone(),
        keys: app.keys(),
        certificate: None,
    };
    let planted = App::new();
    let check = |secret: &[u8], devices: Vec<OfferedPeerDevice>| {
        check_approver(secret.to_vec(), proof.clone(), devices, Some(vec![5; 32]))
    };
    // Mutations: take the first device listed; take a proof over another secret.
    assert_eq!(check(&secret, vec![listed(&planted), listed(new)]), None);
    assert_eq!(check(&new_device_link_secret(), vec![listed(old)]), None);
    new.pins = check(&secret, vec![listed(&planted), listed(new), listed(old)]);
    let keys = old.keys();
    let old = crate::history_qr_fingerprint(keys.identity_public, keys.hybrid_public);
    assert_eq!(new.pins, Some([vec![5; 32], old].concat()));
    certificate
}

/// The key's whole way through the bindings, with an app that is closed at the worst moment: made,
/// asked for, handed over with the address, signed by the phrase, replaced. A contact follows.
/// Mutations that redden it: any field of a listing or an upload dropped or swapped; a keyring taken
/// before the change; the pins or the address not passed on.
#[test]
fn the_account_key_crosses_the_bridge() {
    let (mut phone, mut mac) = (App::new(), App::new());
    phone.address = Some(recovery_public_key(PHRASE.into()).unwrap()[..32].to_vec());
    let mut server = Server::default();
    server.list(&phone, None);

    let step = phone
        .core
        .account_key_step(server.own(&phone, &[&phone]))
        .unwrap();
    assert_eq!(step.standing, AccountKeyStanding::Made);
    phone.keyring = Some(step.keyring);
    let upload = step.upload.unwrap();
    phone.relaunch();
    let again = phone
        .core
        .account_key_step(server.own(&phone, &[&phone]))
        .unwrap();
    assert_eq!(again.upload.unwrap().public_key, upload.public_key);
    server.put(&phone, upload);
    let step = phone
        .core
        .account_key_step(server.own(&phone, &[&phone]))
        .unwrap();
    assert_eq!(step.standing, AccountKeyStanding::Held);
    assert_eq!((step.upload, step.request), (None, None));

    // A device whose app is from before the hybrid key.
    let mut with_an_old_app = server.own(&phone, &[&phone]);
    let mut old = server.devices(&[&phone]).remove(0);
    old.device.device_id = "0b".repeat(16);
    old.device.keys.hybrid_public = vec![];
    with_an_old_app.devices.push(old);
    let step = phone.core.account_key_step(with_an_old_app).unwrap();
    assert_eq!(
        (step.unknown, step.outdated),
        (vec![], vec!["0b".repeat(16)])
    );

    // A contact met the account by its phone.
    let first = server.contact(None, &[], None, &[&phone]);
    assert_eq!(first.key, Some(AccountKeyVerdict::FirstOfAccount));

    let certificate = link(&mut mac, &phone);
    server.list(&mac, Some(certificate));
    let listing = |server: &Server, app: &App| server.own(app, &[&phone, &mac]);
    let step = mac.core.account_key_step(listing(&server, &mac)).unwrap();
    assert_eq!(step.standing, AccountKeyStanding::Waiting);
    assert_eq!((step.ask, step.unknown), (vec![phone.id.clone()], vec![]));
    let request = step.request.unwrap();
    let body = phone
        .core
        .answer_account_key_request(listing(&server, &phone), mac.id.clone(), request.clone())
        .unwrap();
    let take = |from: &App, body: &[u8]| {
        mac.core
            .take_account_key(listing(&server, &mac), from.id.clone(), body.to_vec())
    };
    assert!(matches!(
        take(&App::new(), &body),
        Err(AccountKeyRefused::Unproven)
    ));
    assert!(matches!(
        take(&phone, &[1]),
        Err(AccountKeyRefused::Malformed)
    ));
    let taken = take(&phone, &body).unwrap();
    assert_eq!(taken.address, phone.address);
    assert!(
        mac.core
            .answer_account_key_request(listing(&server, &mac), phone.id.clone(), request)
            .is_some()
    );

    // The rest of the signatures, and the phrase.
    let step = phone
        .core
        .account_key_step(listing(&server, &phone))
        .unwrap();
    server.put(&phone, step.upload.unwrap());
    let step = mac.core.account_key_step(listing(&server, &mac)).unwrap();
    server.put(&mac, step.upload.unwrap());
    assert!(
        server
            .listed
            .iter()
            .all(|d| d.by_account.is_some() && d.over_account.is_some())
    );
    let sign = |server: &Server| {
        phone
            .core
            .sign_account_key_with_phrase(listing(server, &phone), PHRASE.into())
            .unwrap()
    };
    let upload = sign(&server).unwrap();
    assert!(upload.devices.is_empty() && upload.membership.is_none());
    server.put(&phone, upload);
    assert_eq!(sign(&server), None);

    // The contact trusts the Mac by the key alone.
    let seen = server.contact(None, &[&phone], Some(first.known), &[&phone, &mac]);
    assert_eq!(seen.key, Some(AccountKeyVerdict::Held));
    assert!(matches!(
        seen.devices[1],
        PeerDeviceVerdict::Vouched { .. } | PeerDeviceVerdict::Pinned
    ));
    assert_eq!(seen.alarms, []);
    // One who trusts the phone but never opened a session with it, so holds no key of it to go by;
    // and one who knows the address alone.
    let apps = [&phone, &mac];
    let by_phone = server.contact(None, &[&phone], None, &apps).key;
    assert_eq!(by_phone, Some(AccountKeyVerdict::Unproven));
    let by_address = server.contact(phone.address.as_ref(), &[], None, &apps).key;
    assert_eq!(by_address, Some(AccountKeyVerdict::VouchedByPhrase));

    // The phone is gone: the Mac was handed the address, and takes over by the words.
    let keyring = taken.keyring;
    let (address, keys) = (taken.address, mac.core.export_private_keys().unwrap());
    let restarted = create_orchestrator_core_from_keys(keys, mac.id.clone()).unwrap();
    restarted.import_account_keyring(keyring).unwrap();
    let mut listing = server.own(&mac, &[&phone, &mac]);
    listing.address = address;
    let replaced = restarted
        .replace_account_key(listing, PHRASE.into(), vec![])
        .unwrap();
    assert_eq!(replaced.upload.generation, 2);
    let named: Vec<_> = replaced
        .upload
        .devices
        .iter()
        .map(|s| &s.device_id)
        .collect();
    assert_eq!(named, [&mac.id]);
    let kept = create_orchestrator_core_from_keys(
        restarted.export_private_keys().unwrap(),
        mac.id.clone(),
    )
    .unwrap();
    kept.import_account_keyring(replaced.keyring).unwrap();
    server.listed.remove(0);
    server.put(&mac, replaced.upload);
    let step = kept.account_key_step(server.own(&mac, &[&mac])).unwrap();
    assert_eq!(step.standing, AccountKeyStanding::Held);
}

/// Mutations: judge a damaged record as if nothing were known; raise the alarm each time; take the
/// planted device for the first of its account.
#[test]
fn a_contacts_alarm_crosses_the_bridge_once() {
    let (phone, planted) = (App::new(), App::new());
    let mut server = Server::default();
    server.list(&phone, None);
    let step = phone
        .core
        .account_key_step(server.own(&phone, &[&phone]))
        .unwrap();
    server.put(&phone, step.upload.unwrap());
    let known = server.contact(None, &[], None, &[&phone]).known;

    server.list(&planted, None);
    let apps = [&phone, &planted];
    let seen = server.contact(None, &[&phone], Some(known.clone()), &apps);
    assert_eq!(
        seen.alarms,
        [ContactAlarm::Device {
            device_id: planted.id.clone()
        }]
    );
    assert!(matches!(seen.devices[1], PeerDeviceVerdict::Unvouched));
    assert_eq!(
        server
            .contact(None, &[&phone], Some(seen.known), &apps)
            .alarms,
        []
    );

    // Another key, and nobody known speaks for it.
    let other = App::new();
    let mut theirs = Server::default();
    theirs.list(&other, None);
    let step = other
        .core
        .account_key_step(theirs.own(&other, &[&other]))
        .unwrap();
    server.listed.pop();
    server.key = Some(OfferedAccountKey {
        generation: 2,
        public_key: step.upload.unwrap().public_key,
        root: None,
    });
    let seen = server.contact(None, &[&phone], Some(known.clone()), &[&phone]);
    assert_eq!(seen.key, Some(AccountKeyVerdict::Replaced));
    assert_eq!(seen.alarms, [ContactAlarm::AccountKey]);

    let (peer, _) = named_core();
    let judged = peer.judge_contact_account(ContactAccountListing {
        account_id: ACCOUNT.into(),
        address: None,
        key: None,
        devices: vec![],
        trusted_device_ids: vec![],
        known: Some(known[1..].to_vec()),
    });
    assert!(judged.is_err());
}

/// The two compare the code of a key nothing speaks for, and the contact's device is known again.
/// Mutations: our code is of the listed key and not the held one; `known` is dropped or not kept.
#[test]
fn a_checked_code_crosses_the_bridge() {
    let (before, now) = (App::new(), App::new());
    let account_of = |app: &App| {
        let mut server = Server::default();
        server.list(app, None);
        let step = || app.core.account_key_step(server.own(app, &[app])).unwrap();
        let made = step();
        assert_eq!(app.core.own_account_code(ACCOUNT.into()), None);
        server.put(app, made.upload.unwrap());
        app.core.account_key_step(server.own(app, &[app])).unwrap();
        server
    };
    let known = account_of(&before)
        .contact(None, &[], None, &[&before])
        .known;
    let server = account_of(&now);
    let seen = server.contact(None, &[&before], Some(known), &[&now]);
    assert_eq!(seen.key, Some(AccountKeyVerdict::Replaced));

    let read_out = now.core.own_account_code(ACCOUNT.into()).unwrap();
    let key = server.key.clone().unwrap();
    let shown = contact_account_code(ACCOUNT.into(), key.clone()).unwrap();
    assert_eq!(shown, read_out);
    let take = |known: Vec<u8>, code: String| {
        take_checked_contact_key(Some(known), ACCOUNT.into(), key.clone(), code)
    };
    let of_another = before.core.own_account_code(ACCOUNT.into()).unwrap();
    assert!(matches!(
        take(seen.known.clone(), of_another),
        Err(CryptoError::OperationFailed { .. })
    ));
    assert!(matches!(
        take(vec![1], shown.clone()),
        Err(CryptoError::SerializationFailed { .. })
    ));
    let checked = take(seen.known, shown).unwrap();
    let seen = server.contact(None, &[&before], Some(checked), &[&now]);
    assert_eq!(seen.key, Some(AccountKeyVerdict::Held));
    assert_eq!(seen.alarms, []);
    assert!(matches!(seen.devices[0], PeerDeviceVerdict::Pinned));
}

/// Mutation: swap two arms.
#[test]
fn each_answer_keeps_its_name() {
    use crate::crypto::account_key::{held::Standing as S, trust::KeyVerdict as V};
    for standing in [
        S::Held,
        S::Made,
        S::Waiting,
        S::NeedsCheck,
        S::Disputed,
        S::NotListed,
    ] {
        let name = format!("{standing:?}");
        assert_eq!(format!("{:?}", AccountKeyStanding::from(standing)), name);
    }
    for verdict in [
        V::Held,
        V::FirstOfAccount,
        V::VouchedByDevice { by: "a".into() },
        V::VouchedByPhrase,
        V::Restored,
        V::Unproven,
        V::Replaced,
        V::Outdated,
        V::Malformed,
    ] {
        let name = format!("{verdict:?}");
        assert_eq!(format!("{:?}", AccountKeyVerdict::from(verdict)), name);
    }
}
