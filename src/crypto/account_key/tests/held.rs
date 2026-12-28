//! The key's life on the devices of one account, over a server that keeps what it is given.

use super::*;
use crate::crypto::account_key::held::*;
use std::result::Result;

/// Recovery public key and signature.
type PhraseOver = (Vec<u8>, Vec<u8>);

/// The server's account: the key once, a newer one by the phrase only.
#[derive(Default)]
struct Server {
    key: Option<(u32, Vec<u8>, Option<PhraseOver>)>,
    listed: Vec<Member>,
}

#[derive(Clone)]
struct Member {
    seed: u8,
    certificate: Option<Vec<u8>>,
    signed_by_account: Option<Vec<u8>>,
    signs_account: Option<Vec<u8>>,
    /// Its app is from before the hybrid key: the server has none for it.
    old_app: bool,
}

impl Server {
    fn with(seeds: &[u8]) -> Self {
        let mut server = Self::default();
        for seed in seeds {
            server.add(*seed, None);
        }
        server
    }

    fn add(&mut self, seed: u8, linked_by: Option<u8>) {
        let device = TestDevice::new(seed);
        self.listed.push(Member {
            seed,
            certificate: linked_by.map(|by| TestDevice::new(by).vouch(&device)),
            signed_by_account: None,
            signs_account: None,
            old_app: false,
        });
    }

    fn add_old_app(&mut self, seed: u8) {
        self.add(seed, None);
        self.listed.last_mut().unwrap().old_app = true;
    }

    /// Whether it was taken.
    fn put(&mut self, from: u8, upload: &Upload) -> bool {
        let current = self.key.as_ref().map_or(0, |(generation, ..)| *generation);
        if upload.generation == current + 1 && (current == 0 || upload.root.is_some()) {
            if current > 0 {
                let stays = |m: &Member| {
                    let id = TestDevice::new(m.seed).id();
                    upload.devices.iter().any(|(device, _)| *device == id)
                };
                self.listed.retain(stays);
            }
            for member in &mut self.listed {
                member.signed_by_account = None;
                member.signs_account = None;
            }
            self.key = Some((upload.generation, upload.public.clone(), None));
        } else if upload.generation != current
            || self
                .key
                .as_ref()
                .is_none_or(|(_, key, _)| *key != upload.public)
        {
            return false;
        }
        if let (Some(root), Some((_, _, kept))) = (&upload.root, &mut self.key) {
            *kept = Some(root.clone());
        }
        for member in &mut self.listed {
            let id = TestDevice::new(member.seed).id();
            if let Some((_, signature)) = upload.devices.iter().find(|(device, _)| *device == id) {
                member.signed_by_account = Some(signature.clone());
            }
            if member.seed == from && upload.membership.is_some() {
                member.signs_account = upload.membership.clone();
            }
        }
        true
    }

    /// `f` with what the server lists, as `device` sees it.
    fn seen<T>(&self, device: &Own, f: impl FnOnce(&OwnAccount<'_>) -> T) -> T {
        let devices: Vec<_> = self
            .listed
            .iter()
            .map(|m| TestDevice::new(m.seed))
            .collect();
        let ids: Vec<_> = devices.iter().map(TestDevice::id).collect();
        let offered: Vec<_> = self
            .listed
            .iter()
            .zip(devices.iter().zip(&ids))
            .map(|(member, (device, id))| OfferedMember {
                device: OfferedDevice {
                    device_id: id,
                    keys: if member.old_app {
                        DeviceKeys {
                            hybrid_public: &[],
                            hybrid_binding: &[],
                            ..device.keys()
                        }
                    } else {
                        device.keys()
                    },
                    certificate: member.certificate.as_deref(),
                },
                signed_by_account: member.signed_by_account.as_deref(),
                signs_account: member.signs_account.as_deref(),
            })
            .collect();
        let trusted: Vec<_> = std::iter::once(&device.seed)
            .chain(&device.codes)
            .map(|seed| TestDevice::new(*seed).trusted())
            .collect();
        f(&OwnAccount {
            account_id: ACCOUNT,
            address: device.address.as_deref(),
            key: self
                .key
                .as_ref()
                .map(|(generation, public, root)| OfferedKey {
                    generation: *generation,
                    public,
                    root: root.as_ref().map(|(recovery_public, signature)| Root {
                        recovery_public,
                        signature,
                    }),
                }),
            devices: &offered,
            trusted: &trusted,
        })
    }
}

/// A device of ours. `codes`: the devices a code named to it.
struct Own {
    seed: u8,
    codes: Vec<u8>,
    address: Option<Vec<u8>>,
    keyring: Keyring,
}

impl Own {
    fn new(seed: u8, codes: &[u8]) -> Self {
        Self {
            seed,
            codes: codes.to_vec(),
            address: None,
            keyring: Keyring::default(),
        }
    }

    fn with_address(mut self) -> Self {
        self.address = Some(address());
        self
    }

    fn id(&self) -> String {
        TestDevice::new(self.seed).id()
    }

    fn step(&mut self, server: &Server) -> Step {
        let device = TestDevice::new(self.seed);
        let me = ThisDevice {
            id: &device.id(),
            hybrid: &device.hybrid_private,
        };
        let mut keyring = std::mem::take(&mut self.keyring);
        let step = server.seen(self, |account| keyring.step(account, &me).unwrap());
        // As kept between launches.
        self.keyring = Keyring::import_cfe(&keyring.export_cfe().unwrap()).unwrap();
        step
    }

    /// Steps and uploads until there is nothing left to send.
    fn settle(&mut self, server: &mut Server) -> Step {
        for _ in 0..4 {
            let step = self.step(server);
            match &step.upload {
                Some(upload) if server.put(self.seed, upload) => {}
                _ => return step,
            }
        }
        panic!("a step that never ends");
    }

    fn take(
        &mut self,
        server: &Server,
        from: u8,
        body: &[u8],
    ) -> Result<Option<Vec<u8>>, NotTaken> {
        let mut keyring = std::mem::take(&mut self.keyring);
        let from = TestDevice::new(from).id();
        let taken = server.seen(self, |account| keyring.take(account, &from, body));
        self.keyring = keyring;
        taken
    }

    fn answer(&self, server: &Server, to: u8, wanted: &[u8]) -> Option<Vec<u8>> {
        let to = TestDevice::new(to).id();
        server.seen(self, |account| self.keyring.answer(account, &to, wanted))
    }

    fn replace(
        &mut self,
        server: &Server,
        phrase: &str,
        stay: &[u8],
    ) -> crate::crypto::Result<Upload> {
        let device = TestDevice::new(self.seed);
        let me = ThisDevice {
            id: &device.id(),
            hybrid: &device.hybrid_private,
        };
        let stay: Vec<_> = stay.iter().map(|s| TestDevice::new(*s).id()).collect();
        let stay: Vec<_> = stay.iter().map(String::as_str).collect();
        let mut keyring = std::mem::take(&mut self.keyring);
        let upload = server.seen(self, |account| keyring.replace(phrase, account, &stay, &me));
        self.keyring = keyring;
        upload
    }

    fn held(&self) -> Option<(u32, Vec<u8>)> {
        let held = self.keyring.held()?;
        Some((held.generation(), held.public().to_vec()))
    }
}

/// `waiting` asks, `holder` answers, and the key is taken.
fn pass(server: &mut Server, holder: &Own, waiting: &mut Own) -> Option<Vec<u8>> {
    let step = waiting.settle(server);
    assert_eq!(step.standing, Standing::Waiting);
    assert!(step.ask.contains(&holder.id()), "{:?}", step.ask);
    let body = holder
        .answer(server, waiting.seed, &step.wanted.unwrap())
        .expect("a device of ours is answered");
    let address = waiting.take(server, holder.seed, &body).expect("taken");
    assert_eq!(waiting.settle(server).standing, Standing::Held);
    address
}

fn hexes(seeds: &[u8]) -> Vec<String> {
    seeds.iter().map(|s| TestDevice::new(*s).id()).collect()
}

const PHONE: u8 = 1;
const MAC: u8 = 2;
const PAD: u8 = 3;
const PLANTED: u8 = 9;

/// Phone and Mac, linked by the phone's code, both with the first key.
fn two_with_the_key() -> (Server, Own, Own) {
    let mut server = Server::with(&[PHONE]);
    server.add(MAC, Some(PHONE));
    let mut phone = Own::new(PHONE, &[]).with_address();
    let mut mac = Own::new(MAC, &[PHONE]);
    assert_eq!(phone.settle(&mut server).standing, Standing::Held);
    mac.address = pass(&mut server, &phone, &mut mac);
    (server, phone, mac)
}

/// The upload may be lost, or its answer: the same key goes out again, and is held once the server
/// lists it.
/// Mutations: make a new key at each step; hold it before the server lists it; never confirm.
#[test]
fn the_first_device_makes_one_key_however_often_it_asks() {
    let mut server = Server::with(&[PHONE]);
    let mut phone = Own::new(PHONE, &[]);
    let first = phone.step(&server);
    assert_eq!(first.standing, Standing::Made);
    let upload = first.upload.unwrap();
    assert_eq!(phone.step(&server).upload.unwrap().public, upload.public);
    assert_eq!(phone.held(), None);

    assert!(server.put(PHONE, &upload));
    let step = phone.step(&server);
    assert_eq!((step.standing, step.upload), (Standing::Held, None));
    assert_eq!(phone.held(), Some((1, upload.public)));
}

/// Two devices of one account make a key at once: the server takes one, and the other device asks
/// for it instead of insisting on its own.
/// Mutations: ask nobody; call the other key disputed; leave out this device's own signature.
#[test]
fn of_two_first_keys_one_is_the_accounts() {
    let mut server = Server::with(&[PHONE]);
    server.add(MAC, Some(PHONE));
    let mut phone = Own::new(PHONE, &[]);
    let mut mac = Own::new(MAC, &[PHONE]);
    let (by_phone, by_mac) = (phone.step(&server), mac.step(&server));
    assert_eq!(by_mac.standing, Standing::Made);
    assert!(server.put(PHONE, &by_phone.upload.unwrap()));
    assert!(!server.put(MAC, &by_mac.upload.unwrap()));

    phone.settle(&mut server);
    pass(&mut server, &phone, &mut mac);
    assert_eq!(mac.held(), phone.held());
    assert!(server.listed.iter().all(|m| m.signed_by_account.is_some()));
    assert!(server.listed.iter().all(|m| m.signs_account.is_some()));
}

/// The key goes the way the linking went, first to second to third, though the third knows the
/// second alone.
/// Mutation: ask only the device that made the key.
#[test]
fn the_key_goes_down_the_chain() {
    let (mut server, phone, mac) = two_with_the_key();
    server.add(PAD, Some(MAC));
    let mut pad = Own::new(PAD, &[MAC]);
    let step = pad.step(&server);
    assert_eq!((step.ask, step.unknown), (hexes(&[MAC]), vec![]));
    pass(&mut server, &mac, &mut pad);
    assert_eq!(pad.held(), phone.held());
}

/// A device nobody vouches for stops the making, gets no key, and is named to the person.
/// Mutations: make the key anyway; answer any device listed; name nobody.
#[test]
fn a_device_the_server_added_gets_no_key() {
    let mut server = Server::with(&[PHONE, PLANTED]);
    let mut phone = Own::new(PHONE, &[]);
    let step = phone.step(&server);
    assert_eq!(step.standing, Standing::NeedsCheck);
    assert_eq!((step.unknown, step.upload), (hexes(&[PLANTED]), None));

    server.listed.pop();
    phone.settle(&mut server);
    server.add(PLANTED, None);
    let step = phone.settle(&mut server);
    assert_eq!(step.standing, Standing::Held);
    assert_eq!((step.unknown, step.upload), (hexes(&[PLANTED]), None));
    let (_, public) = phone.held().unwrap();
    assert_eq!(phone.answer(&server, PLANTED, &fingerprint(&public)), None);

    // The person compared its code after all: it is signed and answered.
    phone.codes.push(PLANTED);
    assert_eq!(phone.settle(&mut server).unknown, Vec::<String>::new());
    assert!(
        phone
            .answer(&server, PLANTED, &fingerprint(&public))
            .is_some()
    );
}

/// A key is taken from a device we believe, only the one the account has, and only as an answer in
/// one piece.
/// Mutations: take it from any device listed; take a key the server does not list; answer whatever
/// key is asked for.
#[test]
fn a_key_is_taken_from_a_believed_device_and_is_the_accounts() {
    let mut server = Server::with(&[PHONE]);
    server.add(MAC, Some(PHONE));
    let mut phone = Own::new(PHONE, &[]);
    phone.settle(&mut server);
    let wanted = fingerprint(&phone.held().unwrap().1);
    let body = phone.answer(&server, MAC, &wanted).unwrap();
    assert_eq!(phone.answer(&server, MAC, &[0; 32]), None);
    assert_eq!(phone.answer(&server, PAD, &wanted), None);

    // The Mac was linked by its own code: it knows no device, and is told which to compare.
    let mut mac = Own::new(MAC, &[]);
    let step = mac.step(&server);
    assert_eq!((step.ask, step.unknown), (vec![], hexes(&[PHONE])));
    assert_eq!(mac.take(&server, PHONE, &body), Err(NotTaken::Unproven));
    mac.codes.push(PHONE);
    assert_eq!(mac.take(&server, PLANTED, &body), Err(NotTaken::Unproven));
    assert_eq!(
        mac.take(&server, PHONE, &body[1..]),
        Err(NotTaken::Malformed)
    );
    assert_eq!(mac.held(), None);

    let mut another = Server::with(&[PHONE]);
    another.add(MAC, Some(PHONE));
    Own::new(PHONE, &[]).settle(&mut another);
    assert_eq!(
        mac.take(&another, PHONE, &body),
        Err(NotTaken::NotTheAccounts)
    );
    another.key = None;
    assert_eq!(
        mac.take(&another, PHONE, &body),
        Err(NotTaken::NotTheAccounts)
    );

    assert_eq!(mac.take(&server, PHONE, &body), Ok(None));
    assert_eq!(mac.held(), phone.held());
    // Handed twice: nothing changes.
    assert_eq!(mac.take(&server, PHONE, &body), Ok(None));
}

/// The phone was stolen. By the words the Mac makes a new key and names who stays; the tablet takes it
/// because the phrase of our address signed it, whoever hands it over.
/// Mutations: leave `root` out; sign for every device listed; take a newer key from a sender.
#[test]
fn a_stolen_device_is_left_behind_by_the_words() {
    let (mut server, phone, mut mac) = two_with_the_key();
    server.add(PAD, Some(PHONE));
    let mut pad = Own::new(PAD, &[PHONE]);
    pad.address = pass(&mut server, &phone, &mut pad);
    mac.settle(&mut server);

    let old = fingerprint(&phone.held().unwrap().1);
    let upload = mac.replace(&server, PHRASE, &[MAC, PAD]).unwrap();
    assert_eq!(upload.generation, 2);
    let named: Vec<_> = upload.devices.iter().map(|(id, _)| id.clone()).collect();
    assert_eq!(named, hexes(&[MAC, PAD]));
    assert!(server.put(MAC, &upload));
    assert_eq!(server.listed.len(), 2);
    // Who still holds the old key hands it to nobody.
    assert_eq!(pad.answer(&server, MAC, &old), None);
    assert_eq!(mac.settle(&mut server).standing, Standing::Held);
    pass(&mut server, &mac, &mut pad);
    assert_eq!(pad.held().unwrap().0, 2);

    // Listed again by a server on the thief's side, it is unknown and gets nothing.
    server.add(PHONE, None);
    assert_eq!(mac.step(&server).unknown, hexes(&[PHONE]));
    let wanted = fingerprint(&mac.held().unwrap().1);
    assert_eq!(mac.answer(&server, PHONE, &wanted), None);
}

/// The thief makes the next key and has the server list it. A device that holds the account's key
/// does not follow, though the thief's device was named to it by a code.
/// Mutations: count the sender for a newer key; follow a lower or an equal generation.
#[test]
fn no_device_follows_a_key_the_phrase_did_not_sign() {
    let (server, _, mac) = two_with_the_key();
    for (generation, signed_by) in [
        (2, None),
        (2, Some(OTHER_PHRASE)),
        (1, None),
        (1, Some(PHRASE)),
    ] {
        let thiefs = key(generation, 77);
        let root = signed_by.map(|phrase| root(&thiefs, phrase));
        let listing = Server {
            key: Some((
                generation,
                thiefs.public().to_vec(),
                root.map(|r| (r.public_key, r.signature)),
            )),
            listed: server.listed.clone(),
        };
        let mut mac = Own {
            keyring: mac.keyring.clone(),
            codes: mac.codes.clone(),
            address: mac.address.clone(),
            seed: MAC,
        };
        let step = mac.step(&listing);
        assert_eq!(
            step.standing,
            Standing::Disputed,
            "{generation} {signed_by:?}"
        );
        assert_eq!((step.ask, step.upload), (vec![], None));
        let body = cfe::encode(
            CfeMessageType::AccountKey,
            &CfeAccountKeyHandedV1 {
                generation,
                seeds: SecretBytes::new(vec![77; SEEDS_LEN]),
                address: None,
            },
        )
        .unwrap();
        assert_eq!(mac.take(&listing, PHONE, &body), Err(NotTaken::Unproven));
        assert_eq!(mac.held().unwrap().0, 1);
    }
    // Our own key under another number is not the account's either.
    let mut renumbered = Own::new(MAC, &[PHONE]).with_address();
    renumbered.keyring = mac.keyring.clone();
    let listing = Server {
        key: Some((2, mac.held().unwrap().1, None)),
        listed: server.listed.clone(),
    };
    assert_eq!(renumbered.step(&listing).standing, Standing::Disputed);

    // Nor is a key gone from the listing made anew.
    let mut mac = mac;
    let listing = Server {
        key: None,
        listed: server.listed.clone(),
    };
    let step = mac.step(&listing);
    assert_eq!((step.standing, step.upload), (Standing::Disputed, None));
}

/// A device without the key is linked after a replacement: it knows only the device that linked it,
/// and that is enough. Another phrase over the key is not.
/// Mutation: take the sender's word against another phrase.
#[test]
fn a_device_linked_after_a_replacement_gets_the_key() {
    let (mut server, _, mut mac) = two_with_the_key();
    let upload = mac.replace(&server, PHRASE, &[]).unwrap();
    server.put(MAC, &upload);
    mac.settle(&mut server);
    server.add(PAD, Some(MAC));
    let mut pad = Own::new(PAD, &[MAC]);
    assert_eq!(pass(&mut server, &mac, &mut pad), Some(address()));

    let mut wrong = Own::new(PAD, &[MAC]);
    wrong.address = Some(recovery::recovery_public_key(OTHER_PHRASE).unwrap()[..32].to_vec());
    assert_eq!(wrong.step(&server).standing, Standing::Disputed);
}

/// The server refused the replacement, or never saw it: the key there was is not lost.
/// Mutation: put the new key in place at once.
#[test]
fn a_replacement_the_server_did_not_take_changes_nothing() {
    let (mut server, phone, mut mac) = two_with_the_key();
    let before = mac.held();
    let upload = mac.replace(&server, PHRASE, &[PHONE]).unwrap();
    assert_eq!(mac.held(), before);
    let step = mac.settle(&mut server);
    assert_eq!((step.standing, step.upload), (Standing::Held, None));
    let wanted = fingerprint(&phone.held().unwrap().1);
    assert!(mac.answer(&server, PHONE, &wanted).is_some());

    // It had taken it after all, and only the answer was lost.
    assert!(server.put(MAC, &upload));
    assert_eq!(mac.settle(&mut server).standing, Standing::Held);
    assert_eq!(mac.held(), Some((2, upload.public)));
}

/// Two of our devices replace the key at once and the server takes the Mac's; the phone follows it.
/// The phone's own never comes back, though the server lists it one day: it was named the account's
/// by nobody but the server.
/// Mutations: keep the pending key past a newer one; confirm it over the key held.
#[test]
fn a_replacement_that_lost_does_not_come_back() {
    let (mut server, mut phone, mut mac) = two_with_the_key();
    let lost = phone.replace(&server, PHRASE, &[MAC]).unwrap();
    let won = mac.replace(&server, PHRASE, &[PHONE]).unwrap();
    assert!(server.put(MAC, &won));
    mac.settle(&mut server);
    pass(&mut server, &mac, &mut phone);

    server.key = Some((lost.generation, lost.public, lost.root));
    assert_eq!(phone.step(&server).standing, Standing::Disputed);
    assert_eq!(phone.held(), mac.held());
}

/// The key made by the words was not taken, and the server lists none now: the account starts from
/// the first one again, which alone needs no phrase.
/// Mutation: send the pending key of a later generation as the first.
#[test]
fn the_first_key_is_of_the_first_generation() {
    let mut server = Server::with(&[PAD]);
    server.key = Some((1, key(1, 5).public().to_vec(), None));
    let mut pad = Own::new(PAD, &[]).with_address();
    assert_eq!(pad.replace(&server, PHRASE, &[]).unwrap().generation, 2);
    server.key = None;
    assert_eq!(pad.step(&server).upload.unwrap().generation, 1);
}

/// The tablet was linked by the Mac's code: the phone knows it by the account's key alone, and that is
/// enough for it to stay.
/// Mutation: let only the devices of our own chain stay.
#[test]
fn a_device_the_key_signed_stays() {
    let (mut server, mut phone, mut mac) = two_with_the_key();
    server.add(PAD, None);
    mac.codes.push(PAD);
    assert_eq!(phone.step(&server).unknown, hexes(&[PAD]));
    assert!(phone.replace(&server, PHRASE, &[PAD]).is_err());
    mac.settle(&mut server);
    let mut pad = Own::new(PAD, &[MAC]);
    pass(&mut server, &mac, &mut pad);
    let upload = phone.replace(&server, PHRASE, &[PAD]).unwrap();
    assert_eq!(upload.devices.len(), 2);
}

/// Mutations: skip the check of the words; skip it when no address is known; let any listed device
/// stay.
#[test]
fn a_replacement_needs_our_words_and_devices_we_believe() {
    let (mut server, _, mut mac) = two_with_the_key();
    assert!(mac.replace(&server, OTHER_PHRASE, &[]).is_err());
    server.add(PLANTED, None);
    assert!(mac.replace(&server, PHRASE, &[PLANTED]).is_err());
    assert!(mac.replace(&server, PHRASE, &[PAD]).is_err());
    mac.address = None;
    assert!(mac.replace(&server, PHRASE, &[]).is_err());
    assert!(mac.replace(&server, OTHER_PHRASE, &[]).is_err());
    assert_eq!(server.key.as_ref().unwrap().0, 1);
}

/// Everything was lost and the account came back by the words: the key follows the one the phrase or
/// nobody vouches for, never a number the server made up to be the last.
/// Mutations: count from the server's number as it is; start from the first generation always.
#[test]
fn the_next_generation_is_counted_from_what_is_proven() {
    let mut server = Server::with(&[PAD]);
    let mut pad = Own::new(PAD, &[]).with_address();
    assert_eq!(pad.replace(&server, PHRASE, &[]).unwrap().generation, 1);

    let proven = |generation| {
        let old = key(generation, 5);
        let by = root(&old, PHRASE);
        Some((
            generation,
            old.public().to_vec(),
            Some((by.public_key, by.signature)),
        ))
    };
    server.key = proven(6);
    assert_eq!(pad.replace(&server, PHRASE, &[]).unwrap().generation, 7);
    server.key = proven(u32::MAX);
    assert!(pad.replace(&server, PHRASE, &[]).is_err());
    server.key = Some((u32::MAX, key(1, 5).public().to_vec(), None));
    assert_eq!(pad.replace(&server, PHRASE, &[]).unwrap().generation, 1);

    // Our own key counts, whatever the server lists.
    let (_, _, mut mac) = two_with_the_key();
    let own = mac.replace(&two_with_the_key().0, PHRASE, &[]).unwrap();
    assert_eq!(own.generation, 2);
    let gone = Server::with(&[PHONE, MAC]);
    assert_eq!(mac.replace(&gone, PHRASE, &[]).unwrap().generation, 2);

    // The first key of an account that had no phrase over it.
    server.key = Some((1, key(1, 5).public().to_vec(), None));
    assert_eq!(pad.replace(&server, PHRASE, &[]).unwrap().generation, 2);
}

/// The words come to hand later: the key gets its signature once.
/// Mutations: sign again; sign with other words; sign a key that is not the account's.
#[test]
fn the_phrase_is_added_to_the_key_once() {
    let (mut server, phone, mut mac) = two_with_the_key();
    let sign = |own: &Own, server: &Server, phrase: &str| {
        server.seen(own, |account| own.keyring.root(phrase, account))
    };
    assert!(sign(&phone, &server, OTHER_PHRASE).is_err());
    let upload = sign(&phone, &server, PHRASE).unwrap().unwrap();
    assert!(upload.devices.is_empty() && upload.membership.is_none());
    server.put(PHONE, &upload);
    assert_eq!(sign(&phone, &server, PHRASE).unwrap(), None);
    // By it a device takes the key from whoever hands it, and that one's word on our address is not taken.
    server.add(PAD, Some(MAC));
    let mut pad = Own::new(PAD, &[]).with_address();
    assert_eq!(pad.step(&server).ask, hexes(&[PHONE, MAC]));
    mac.address = Some(vec![1; 32]);
    assert_eq!(pass(&mut server, &mac, &mut pad), None);

    server.key = Some((1, key(1, 5).public().to_vec(), None));
    assert_eq!(sign(&phone, &server, PHRASE).unwrap(), None);
}

/// Our address travels with the key, whole or not at all.
/// Mutation: take an address of any length.
#[test]
fn only_a_whole_address_is_taken() {
    let (server, mut phone, _) = two_with_the_key();
    let wanted = fingerprint(&phone.held().unwrap().1);
    for (length, taken) in [(32, true), (31, false), (0, false)] {
        phone.address = Some(vec![4; length]);
        let body = phone.answer(&server, MAC, &wanted).unwrap();
        let address = Own::new(MAC, &[PHONE]).take(&server, PHONE, &body).unwrap();
        assert_eq!(address.is_some(), taken, "{length}");
    }
}

/// Mutation: act before the server lists this device, or lists it with other keys.
#[test]
fn a_device_not_listed_yet_does_nothing() {
    let mut mac = Own::new(MAC, &[PHONE]);
    let step = mac.step(&Server::with(&[PHONE]));
    assert_eq!((step.standing, step.upload), (Standing::NotListed, None));
    let kept = |keyring: &Keyring| keyring.export_cfe().unwrap();
    assert_eq!(kept(&mac.keyring), kept(&Keyring::default()));
}

/// Mutations: write only the held key; read a record of another kind.
#[test]
fn the_keyring_reads_back_as_it_was_written() {
    let (server, _, mut mac) = two_with_the_key();
    mac.replace(&server, PHRASE, &[]).unwrap();
    let written = mac.keyring.export_cfe().unwrap();
    let back = Keyring::import_cfe(&written).unwrap();
    assert_eq!(back.export_cfe().unwrap(), written);
    assert_eq!(back.held().map(AccountKey::generation), Some(1));

    let wanted = fingerprint(&mac.held().unwrap().1);
    let handed = mac.answer(&server, PHONE, &wanted).unwrap();
    assert!(Keyring::import_cfe(&handed).is_err());
    let damaged = CfeAccountKeyringV1 {
        held: Some(CfeAccountKeyV1 {
            generation: 1,
            seeds: SecretBytes::new(vec![7; 63]),
        }),
        pending: None,
    };
    let damaged = cfe::encode(CfeMessageType::AccountKeyring, &damaged).unwrap();
    assert!(Keyring::import_cfe(&damaged).is_err());
}

/// A device whose app is from before the hybrid key can neither be signed nor checked by a code: the
/// account gets its key without it, and the person is told to update it, not to compare it.
/// Mutations: it stops the making; it is named among the unknown; nobody is told.
#[test]
fn an_old_app_does_not_keep_the_account_from_its_key() {
    let mut server = Server::with(&[PHONE]);
    server.add_old_app(PAD);
    let mut phone = Own::new(PHONE, &[]).with_address();
    let made = phone.step(&server);
    assert_eq!(
        (made.standing, made.outdated),
        (Standing::Made, hexes(&[PAD]))
    );
    let step = phone.settle(&mut server);
    assert_eq!(step.standing, Standing::Held);
    assert_eq!((step.unknown, step.outdated), (vec![], hexes(&[PAD])));
    assert_eq!(server.listed[1].signed_by_account, None);

    // It gets no key, and cannot stay when the key is replaced.
    let (_, public) = phone.held().unwrap();
    assert_eq!(phone.answer(&server, PAD, &fingerprint(&public)), None);
    assert!(phone.replace(&server, PHRASE, &[PAD]).is_err());

    // Updated, it is a device like any other: nothing says it is ours until a code does.
    server.listed[1].old_app = false;
    let step = phone.settle(&mut server);
    assert_eq!((step.unknown, step.outdated), (hexes(&[PAD]), vec![]));
    phone.codes.push(PAD);
    let step = phone.settle(&mut server);
    assert_eq!((step.unknown, step.outdated), (vec![], vec![]));
    assert!(server.listed[1].signed_by_account.is_some());
}

/// Nobody asks an old app for the key, though the phrase would let anybody hand it over; and it
/// does not stand in for the devices that could.
/// Mutation: ask every device listed.
#[test]
fn an_old_app_is_not_asked_for_the_key() {
    let (mut server, phone, _) = two_with_the_key();
    server.add_old_app(PAD);
    let root = server.seen(&phone, |account| phone.keyring.root(PHRASE, account));
    server.put(PHONE, &root.unwrap().unwrap());
    server.add(PLANTED, None);
    let mut fresh = Own::new(PLANTED, &[]).with_address();
    let step = fresh.step(&server);
    assert_eq!(step.standing, Standing::Waiting);
    assert_eq!(
        (step.ask, step.outdated),
        (hexes(&[PHONE, MAC]), hexes(&[PAD]))
    );
}

/// The app was just updated and the server does not have its hybrid key yet.
#[test]
fn a_device_listed_without_its_hybrid_key_waits_for_the_listing() {
    let mut server = Server::default();
    server.add_old_app(PHONE);
    let step = Own::new(PHONE, &[]).step(&server);
    assert_eq!((step.standing, step.upload), (Standing::NotListed, None));
    assert!(step.outdated.is_empty());
}
