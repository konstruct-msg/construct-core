use super::code::account_code;
use super::trust::*;
use super::*;
use crate::cfe::{
    self, CfeAccountKeyHandedV1, CfeAccountKeyV1, CfeAccountKeyringV1, CfeMessageType,
};
use crate::crypto::device_certificate::tests::TestDevice;
use crate::crypto::device_certificate::{DeviceVerdict, OfferedDevice, TrustedDevice};
use crate::device_id::derive_device_id_bytes;
use sha2::{Digest, Sha256};

mod held;

const ACCOUNT: &str = "14f28d31-0000-4000-8000-000000000001";
const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                      abandon abandon about";
const OTHER_PHRASE: &str =
    "legal winner thank year wave sausage worth useful legal winner thank yellow";

fn key(generation: u32, seed: u8) -> AccountKey {
    AccountKey::from_seeds(generation, SecretBytes::new(vec![seed; SEEDS_LEN])).unwrap()
}

fn address() -> Vec<u8> {
    recovery::recovery_public_key(PHRASE).unwrap()[..32].to_vec()
}

fn root(key: &AccountKey, phrase: &str) -> recovery::RecoverySigned {
    sign_root(phrase, ACCOUNT, key.generation(), key.public()).unwrap()
}

/// What the server lists for one device, as owned bytes.
struct Listed<'a> {
    device: &'a TestDevice,
    id: String,
    certificate: Option<Vec<u8>>,
    signed_by_account: Option<Vec<u8>>,
    signs_account: Option<Vec<u8>>,
}

impl<'a> Listed<'a> {
    fn bare(device: &'a TestDevice) -> Self {
        Self {
            device,
            id: device.id(),
            certificate: None,
            signed_by_account: None,
            signs_account: None,
        }
    }

    fn linked_by(mut self, old: &TestDevice) -> Self {
        self.certificate = Some(old.vouch(self.device));
        self
    }

    fn signed(mut self, key: &AccountKey) -> Self {
        self.signed_by_account = Some(key.sign_device(ACCOUNT, &self.device.keys()).unwrap());
        self
    }

    fn signs(mut self, key: &AccountKey) -> Self {
        let id = derive_device_id_bytes(&self.device.identity);
        let m = membership_message(ACCOUNT, key.generation(), key.public(), &id).unwrap();
        self.signs_account = Some(hybrid_signature::sign(&self.device.hybrid_private, &m).unwrap());
        self
    }

    /// Both signatures: a device of the account that has the key.
    fn holds(self, key: &AccountKey) -> Self {
        self.signed(key).signs(key)
    }

    fn view(&self) -> OfferedMember<'_> {
        OfferedMember {
            device: OfferedDevice {
                device_id: &self.id,
                keys: self.device.keys(),
                certificate: self.certificate.as_deref(),
            },
            signed_by_account: self.signed_by_account.as_deref(),
            signs_account: self.signs_account.as_deref(),
        }
    }
}

/// A contact as the platform knows them.
#[derive(Default)]
struct Known {
    address: Option<Vec<u8>>,
    trusted: Vec<TrustedDevice>,
    trust: PeerTrust,
}

impl Known {
    fn by(devices: &[&TestDevice]) -> Self {
        Self {
            trusted: devices.iter().map(|d| d.trusted()).collect(),
            ..Self::default()
        }
    }

    fn with_address(mut self) -> Self {
        self.address = Some(address());
        self
    }

    fn judge(
        &self,
        key: Option<(&AccountKey, Option<&recovery::RecoverySigned>)>,
        listed: &[Listed<'_>],
    ) -> Judgement {
        let offered: Vec<_> = listed.iter().map(Listed::view).collect();
        let key = key.map(|(key, root)| OfferedKey {
            generation: key.generation(),
            public: key.public(),
            root: root.map(|r| Root {
                recovery_public: &r.public_key,
                signature: &r.signature,
            }),
        });
        let contact = Contact {
            account_id: ACCOUNT,
            address: self.address.as_deref(),
            trusted: &self.trusted,
            known: &self.trust,
        };
        judge_contact(&contact, key.as_ref(), &offered)
    }

    /// The platform keeps what came out: the record, and every device that got a verdict.
    fn keep(&mut self, judged: &Judgement, listed: &[Listed<'_>]) {
        self.trust = PeerTrust::import_cfe(&judged.trust.export_cfe().unwrap()).unwrap();
        for (l, verdict) in listed.iter().zip(&judged.devices) {
            let settled = !matches!(verdict, DeviceVerdict::KeyChanged | DeviceVerdict::Invalid);
            if settled && !self.trusted.iter().any(|t| t.device_id == l.id) {
                self.trusted.push(l.device.trusted());
            }
        }
    }
}

fn believed(verdict: &DeviceVerdict) -> bool {
    matches!(
        verdict,
        DeviceVerdict::Pinned | DeviceVerdict::FirstOfAccount | DeviceVerdict::Vouched { .. }
    )
}

fn device_alarm(device: &TestDevice) -> Alarm {
    Alarm::Device {
        device_id: device.id(),
    }
}

// ── A contact ────────────────────────────────────────────────────────────────

/// The attack the second signature is for: the server makes an account key of its own and signs the
/// real phone, whose public keys it has, beside a device of its own.
///
/// Mutation: any signature by the key over a known device is evidence for the key.
#[test]
fn a_key_the_server_made_is_not_taken_for_signing_a_real_phone() {
    let (phone, rogue) = (TestDevice::new(1), TestDevice::new(9));
    let forged = key(1, 99);
    let listed = [
        Listed::bare(&phone).signed(&forged),
        Listed::bare(&rogue).holds(&forged),
    ];
    let judged = Known::by(&[&phone]).judge(Some((&forged, None)), &listed);
    assert_eq!(judged.key, Some(KeyVerdict::Unproven));
    assert_eq!(
        judged.devices,
        [DeviceVerdict::Pinned, DeviceVerdict::Unvouched]
    );
    assert_eq!(judged.alarms, [device_alarm(&rogue)]);
    assert_eq!(judged.trust.generation(), None);
}

/// The false alarm of TODO 465: the contact knows the Mac, by whose invite they met, and the phone
/// linked the Mac, not the other way round. By the chain the phone is a stranger.
///
/// Mutation: a device's signature over the key is not looked at.
#[test]
fn a_device_we_know_brings_the_key_and_the_key_the_rest() {
    let (phone, mac) = (TestDevice::new(1), TestDevice::new(2));
    let by_chain = [Listed::bare(&phone), Listed::bare(&mac).linked_by(&phone)];
    let judged = Known::by(&[&mac]).judge(None, &by_chain);
    assert_eq!(judged.alarms, [device_alarm(&phone)]);

    let own = key(1, 7);
    let listed = [
        Listed::bare(&phone).holds(&own),
        Listed::bare(&mac).linked_by(&phone).holds(&own),
    ];
    let judged = Known::by(&[&mac]).judge(Some((&own, None)), &listed);
    assert_eq!(
        judged.key,
        Some(KeyVerdict::VouchedByDevice { by: mac.id() })
    );
    assert!(judged.devices.iter().all(believed));
    assert_eq!(judged.alarms, []);
    assert_eq!(judged.trust.generation(), Some(1));
}

/// A device that signed the key as another account's, or another generation's, has not signed this.
#[test]
fn a_membership_is_of_one_account_and_one_generation() {
    let phone = TestDevice::new(1);
    let own = key(1, 7);
    let mut listed = Listed::bare(&phone).holds(&own);
    let known = Known::by(&[&phone]);
    let taken = |l: &Listed<'_>| {
        let l = std::slice::from_ref(l);
        known.judge(Some((&own, None)), l).key != Some(KeyVerdict::Unproven)
    };
    assert!(taken(&listed));
    let id = derive_device_id_bytes(&phone.identity);
    for m in [
        membership_message("another", 1, own.public(), &id),
        membership_message(ACCOUNT, 2, own.public(), &id),
        membership_message(ACCOUNT, 1, key(1, 8).public(), &id),
        membership_message(ACCOUNT, 1, own.public(), &[0; 16]),
    ] {
        listed.signs_account =
            Some(hybrid_signature::sign(&phone.hybrid_private, &m.unwrap()).unwrap());
        assert!(!taken(&listed));
    }
}

/// Known by its id alone, a device says nothing about the key yet: beside its real identity key the
/// server can give a signing key and a hybrid key of its own, and they hold together.
///
/// Mutation: evidence is taken from a device with no hybrid pin.
#[test]
fn a_device_known_by_its_id_alone_is_no_evidence() {
    let (phone, server) = (TestDevice::new(1), TestDevice::new(9));
    let posing = TestDevice {
        identity: phone.identity.clone(),
        ..TestDevice::new(9)
    };
    let forged = key(1, 99);
    let listed = [
        Listed::bare(&posing).holds(&forged),
        Listed::bare(&server).holds(&forged),
    ];
    let mut known = Known::by(&[&phone]);
    known.trusted[0].hybrid_pin = None;
    let judged = known.judge(Some((&forged, None)), &listed);
    assert_eq!(judged.key, Some(KeyVerdict::Unproven));
    assert_eq!(judged.alarms, [device_alarm(&server)]);
}

/// The person is warned about a device once and copies still go to it, so the platform lists it as
/// known. That is not belief: it brings no key and vouches for nobody.
///
/// Mutations: warned devices stay among the anchors; the alarm is raised again each time.
#[test]
fn a_device_the_person_was_warned_about_vouches_for_nothing() {
    let (phone, rogue, second) = (TestDevice::new(1), TestDevice::new(9), TestDevice::new(10));
    let mut known = Known::by(&[&phone]);
    let listed = [Listed::bare(&phone), Listed::bare(&rogue)];
    let judged = known.judge(None, &listed);
    assert_eq!(judged.alarms, [device_alarm(&rogue)]);
    known.keep(&judged, &listed);
    assert_eq!(known.judge(None, &listed).alarms, []);
    // Gone from one answer, it is no better known in the next.
    let without = known.judge(None, &listed[..1]);
    known.keep(&without, &listed[..1]);

    let forged = key(1, 99);
    let listed = [
        Listed::bare(&phone).signed(&forged),
        Listed::bare(&rogue).holds(&forged),
        Listed::bare(&second).linked_by(&rogue).holds(&forged),
    ];
    let judged = known.judge(Some((&forged, None)), &listed);
    assert_eq!(judged.key, Some(KeyVerdict::Unproven));
    assert_eq!(judged.alarms, [device_alarm(&second)]);
}

/// A device warned about and then signed by the account's key is a device like any other again.
#[test]
fn a_signature_that_comes_late_ends_the_warning() {
    let (phone, mac) = (TestDevice::new(1), TestDevice::new(2));
    let own = key(1, 7);
    let mut known = Known::by(&[&phone]);
    let early = [Listed::bare(&phone).holds(&own), Listed::bare(&mac)];
    let judged = known.judge(Some((&own, None)), &early);
    assert_eq!(judged.alarms, [device_alarm(&mac)]);
    known.keep(&judged, &early);

    let late = [
        Listed::bare(&phone).holds(&own),
        Listed::bare(&mac).holds(&own),
    ];
    let judged = known.judge(Some((&own, None)), &late);
    assert!(judged.devices.iter().all(believed));
    known.keep(&judged, &late);
    let tablet = TestDevice::new(3);
    let listed = [Listed::bare(&tablet).linked_by(&mac)];
    assert!(believed(&known.judge(None, &listed).devices[0]));
}

/// The same where an old app's certificate is what came late: from then on the device is known by
/// itself, and what it links is known through it.
///
/// Mutation: a warning never ends.
#[test]
fn a_certificate_that_comes_late_ends_the_warning() {
    let (phone, mac, tablet) = (TestDevice::new(1), TestDevice::new(2), TestDevice::new(3));
    let mut known = Known::by(&[&phone]);
    for listed in [[Listed::bare(&mac)], [Listed::bare(&mac).linked_by(&phone)]] {
        known.keep(&known.judge(None, &listed), &listed);
    }
    let listed = [Listed::bare(&mac), Listed::bare(&tablet).linked_by(&mac)];
    assert!(known.judge(None, &listed).devices.iter().all(believed));
}

/// A device's keys and signature, listed under the id of another, are not that other device.
///
/// Mutation: a member's id is taken from the list.
#[test]
fn a_member_is_the_device_its_keys_make() {
    let (phone, mac) = (TestDevice::new(1), TestDevice::new(2));
    let own = key(1, 7);
    let mut known = Known::by(&[&phone]);
    let mut under_the_macs_id = Listed::bare(&phone).signed(&own);
    under_the_macs_id.id = mac.id();
    let listed = [Listed::bare(&phone).holds(&own), under_the_macs_id];
    let judged = known.judge(Some((&own, None)), &listed);
    assert_eq!(
        judged.devices,
        [DeviceVerdict::Pinned, DeviceVerdict::Invalid]
    );
    known.keep(&judged, &listed);
    let listed = [Listed::bare(&mac).linked_by(&phone)];
    let judged = known.judge(Some((&own, None)), &listed);
    assert_eq!(judged.devices, [DeviceVerdict::Vouched { by: phone.id() }]);
}

/// With the key held, a new device it signed comes in silently, one it did not is an alarm, and a
/// device an old app linked still comes in by the chain.
#[test]
fn a_held_key_lets_in_the_devices_it_signed() {
    let (phone, mac, old, rogue) = (
        TestDevice::new(1),
        TestDevice::new(2),
        TestDevice::new(3),
        TestDevice::new(9),
    );
    let own = key(1, 7);
    let mut known = Known::by(&[&phone]);
    let first = [Listed::bare(&phone).holds(&own)];
    known.keep(&known.judge(Some((&own, None)), &first), &first);

    let listed = [
        Listed::bare(&phone),
        Listed::bare(&mac).signed(&own),
        Listed::bare(&old).linked_by(&mac),
        Listed::bare(&rogue).signed(&key(1, 99)),
    ];
    let judged = known.judge(Some((&own, None)), &listed);
    assert_eq!(judged.key, Some(KeyVerdict::Held));
    assert!(judged.devices[..3].iter().all(believed));
    assert_eq!(judged.alarms, [device_alarm(&rogue)]);
}

/// The first key we see of an account known before takes nobody's place: a device it did not sign,
/// for its app is an old one, is known as it was.
///
/// Mutation: any key taken leaves only its own devices.
#[test]
fn a_first_key_leaves_the_devices_known_before_it() {
    let (phone, old_app) = (TestDevice::new(1), TestDevice::new(3));
    let own = key(1, 7);
    let listed = [Listed::bare(&phone).holds(&own), Listed::bare(&old_app)];
    let judged = Known::by(&[&phone, &old_app]).judge(Some((&own, None)), &listed);
    assert_eq!(
        judged.key,
        Some(KeyVerdict::VouchedByDevice { by: phone.id() })
    );
    assert_eq!(judged.devices[1], DeviceVerdict::Pinned);
    assert_eq!(judged.alarms, []);
}

/// The answer without the key, once its signatures were seen, changes nothing.
#[test]
fn a_member_is_remembered_without_its_signature() {
    let (phone, mac) = (TestDevice::new(1), TestDevice::new(2));
    let own = key(1, 7);
    let mut known = Known::by(&[&phone]);
    let listed = [
        Listed::bare(&phone).holds(&own),
        Listed::bare(&mac).signed(&own),
    ];
    known.keep(&known.judge(Some((&own, None)), &listed), &listed);
    known.trusted = vec![];
    let judged = known.judge(None, &[Listed::bare(&phone), Listed::bare(&mac)]);
    assert_eq!(judged.key, None);
    assert_eq!(judged.devices, [const { DeviceVerdict::Pinned }; 2]);
}

/// Somebody met for the first time is taken as the server gives them: there is nothing to compare
/// with. Their next key is not.
#[test]
fn the_first_key_of_a_stranger_is_taken_and_the_second_is_not() {
    let (phone, mac) = (TestDevice::new(1), TestDevice::new(2));
    let own = key(1, 7);
    let mut known = Known::default();
    let listed = [
        Listed::bare(&phone).holds(&own),
        Listed::bare(&mac).holds(&own),
    ];
    let judged = known.judge(Some((&own, None)), &listed);
    assert_eq!(judged.key, Some(KeyVerdict::FirstOfAccount));
    assert_eq!(judged.devices, [const { DeviceVerdict::FirstOfAccount }; 2]);
    known.keep(&judged, &listed);

    // Signed by a device we know: whoever stole one could do that.
    let next = key(1, 8);
    let listed = [
        Listed::bare(&phone).holds(&next),
        Listed::bare(&mac).holds(&next),
    ];
    let judged = known.judge(Some((&next, None)), &listed);
    assert_eq!(judged.key, Some(KeyVerdict::Replaced));
    assert_eq!(judged.alarms, [Alarm::AccountKey]);
    known.keep(&judged, &listed);
    assert_eq!(known.judge(Some((&next, None)), &listed).alarms, []);
    let kept = known.judge(Some((&own, None)), &[]);
    assert_eq!(kept.key, Some(KeyVerdict::Held));
}

/// A key that is no key leaves a stranger a stranger, not an account full of unknown devices.
#[test]
fn a_malformed_key_is_as_no_key() {
    let phone = TestDevice::new(1);
    let listed = [Listed::bare(&phone)];
    let offered: Vec<_> = listed.iter().map(Listed::view).collect();
    let own = key(1, 7);
    let known = PeerTrust::default();
    let stranger = Contact {
        account_id: ACCOUNT,
        address: None,
        trusted: &[],
        known: &known,
    };
    for (generation, public) in [(0, own.public()), (1, &own.public()[1..])] {
        let offered_key = OfferedKey {
            generation,
            public,
            root: None,
        };
        let judged = judge_contact(&stranger, Some(&offered_key), &offered);
        assert_eq!(judged.key, Some(KeyVerdict::Malformed));
        assert_eq!(judged.devices, [DeviceVerdict::FirstOfAccount]);
        assert_eq!(judged.trust, PeerTrust::default());
    }
}

// ── The phrase ───────────────────────────────────────────────────────────────

/// An invite named the address; the phrase of that address signed the key. No device is needed, and
/// a device the key did not sign is an alarm from the first answer on.
#[test]
fn the_phrase_of_a_known_address_brings_the_key() {
    let (phone, rogue) = (TestDevice::new(1), TestDevice::new(9));
    let own = key(1, 7);
    let signed = root(&own, PHRASE);
    let listed = [Listed::bare(&phone).signed(&own), Listed::bare(&rogue)];
    let judged = Known::default()
        .with_address()
        .judge(Some((&own, Some(&signed))), &listed);
    assert_eq!(judged.key, Some(KeyVerdict::VouchedByPhrase));
    assert_eq!(judged.alarms, [device_alarm(&rogue)]);
}

/// The key signed by another phrase than the address names is not theirs, whatever a device says.
///
/// Mutations: only the signature is checked, not whose it is; a device outweighs the phrase.
#[test]
fn another_phrase_speaks_against_the_key() {
    let phone = TestDevice::new(1);
    let own = key(1, 7);
    let listed = [Listed::bare(&phone).holds(&own)];
    let known = Known::by(&[&phone]).with_address();
    let theirs = root(&own, PHRASE);
    let of_another = root(&own, OTHER_PHRASE);
    let of_another_key = root(&key(1, 8), PHRASE);
    let verdict = |r| known.judge(Some((&own, Some(r))), &listed).key;
    assert_eq!(verdict(&theirs), Some(KeyVerdict::VouchedByPhrase));
    assert_eq!(verdict(&of_another), Some(KeyVerdict::Unproven));
    assert_eq!(verdict(&of_another_key), Some(KeyVerdict::Unproven));
    // No phrase signed at all, as for every account made before this: the device is enough.
    let without = known.judge(Some((&own, None)), &listed).key;
    assert_eq!(
        without,
        Some(KeyVerdict::VouchedByDevice { by: phone.id() })
    );
}

/// With the address known and nothing else, a key no phrase signed waits until a device of the
/// account is known; the devices are a stranger's until then.
#[test]
fn a_key_no_phrase_signed_waits_for_a_device() {
    let phone = TestDevice::new(1);
    let own = key(1, 7);
    let mut known = Known::default().with_address();
    let listed = [Listed::bare(&phone).holds(&own)];
    let judged = known.judge(Some((&own, None)), &listed);
    assert_eq!(judged.key, Some(KeyVerdict::Unproven));
    assert_eq!(judged.devices, [DeviceVerdict::FirstOfAccount]);
    assert_eq!(judged.alarms, []);
    known.keep(&judged, &listed);
    let judged = known.judge(Some((&own, None)), &listed);
    assert_eq!(
        judged.key,
        Some(KeyVerdict::VouchedByDevice { by: phone.id() })
    );
}

/// The account of TODO 465, item "stolen": the phone was stolen, the Mac stays, the person entered
/// the words. The server, in league with the thief, goes on listing the phone.
///
/// Mutations: devices known before stay believed after the key was replaced; members of the old key
/// are kept with the new.
#[test]
fn a_stolen_device_ends_with_the_key_it_had() {
    let (stolen, mac, planted, tablet) = (
        TestDevice::new(1),
        TestDevice::new(2),
        TestDevice::new(9),
        TestDevice::new(3),
    );
    let (old, new) = (key(1, 7), key(2, 8));
    let mut known = Known::by(&[&stolen]).with_address();
    let before = [
        Listed::bare(&stolen).holds(&old),
        Listed::bare(&mac).linked_by(&stolen).holds(&old),
    ];
    known.keep(&known.judge(Some((&old, None)), &before), &before);

    let signed = root(&new, PHRASE);
    let after = [
        Listed::bare(&stolen).holds(&old),
        Listed::bare(&mac).linked_by(&stolen).holds(&new),
        Listed::bare(&planted).linked_by(&stolen).holds(&old),
        Listed::bare(&tablet).linked_by(&mac),
    ];
    let judged = known.judge(Some((&new, Some(&signed))), &after);
    assert_eq!(judged.key, Some(KeyVerdict::Restored));
    assert_eq!(
        judged.devices,
        [
            DeviceVerdict::Unvouched,
            DeviceVerdict::Pinned,
            DeviceVerdict::Unvouched,
            DeviceVerdict::Vouched { by: mac.id() },
        ]
    );
    assert_eq!(
        judged.alarms,
        [device_alarm(&stolen), device_alarm(&planted)]
    );
    known.keep(&judged, &after);

    // The server withholds the new key, then brings the old one back with a phrase signature.
    let judged = known.judge(None, &after);
    assert_eq!(judged.devices[0], DeviceVerdict::Unvouched);
    assert_eq!(judged.devices[1], DeviceVerdict::Pinned);
    let old_root = root(&old, PHRASE);
    let judged = known.judge(Some((&old, Some(&old_root))), &after);
    assert_eq!(judged.key, Some(KeyVerdict::Outdated));
    assert_eq!(judged.devices[0], DeviceVerdict::Unvouched);
    assert_eq!(judged.trust.generation(), Some(2));
}

/// The new key and only the stolen phone, unsigned: nobody is believed, which is not the same as
/// nobody having been known.
///
/// Mutation: with nothing to start from the account is a new one.
#[test]
fn a_new_key_that_signed_nobody_listed_leaves_nobody_believed() {
    let stolen = TestDevice::new(1);
    let new = key(2, 8);
    let signed = root(&new, PHRASE);
    let judged = Known::by(&[&stolen])
        .with_address()
        .judge(Some((&new, Some(&signed))), &[Listed::bare(&stolen)]);
    assert_eq!(judged.devices, [DeviceVerdict::Unvouched]);
    assert_eq!(judged.alarms, [device_alarm(&stolen)]);
}

/// A higher generation is not taken on its number, nor with a phrase that proves nothing to us.
///
/// Mutation: a higher generation alone replaces the key.
#[test]
fn a_new_generation_needs_the_phrase_of_the_address() {
    let phone = TestDevice::new(1);
    let (old, new) = (key(1, 7), key(2, 8));
    let first = [Listed::bare(&phone).holds(&old)];
    let after = [Listed::bare(&phone).holds(&new)];
    let (theirs, of_another) = (root(&new, PHRASE), root(&new, OTHER_PHRASE));
    for (has_address, signed, expected) in [
        (true, Some(&theirs), KeyVerdict::Restored),
        (true, Some(&of_another), KeyVerdict::Replaced),
        (true, None, KeyVerdict::Replaced),
        (false, Some(&theirs), KeyVerdict::Replaced),
    ] {
        let mut known = Known::by(&[&phone]);
        known.keep(&known.judge(Some((&old, None)), &first), &first);
        if has_address {
            known = known.with_address();
        }
        let judged = known.judge(Some((&new, signed)), &after);
        let refused = expected == KeyVerdict::Replaced;
        assert_eq!(judged.key, Some(expected));
        assert_eq!(judged.alarms.contains(&Alarm::AccountKey), refused);
        assert_eq!(judged.trust.generation(), Some(if refused { 1 } else { 2 }));
    }
}

/// Restored before we ever saw a key: all their devices are new to us and the phrase says whose they
/// are. Where one we know is among them there is nothing to tell.
#[test]
fn an_account_restored_before_we_saw_its_key_is_told_as_restored() {
    let (lost, fresh) = (TestDevice::new(1), TestDevice::new(2));
    let new = key(2, 8);
    let signed = root(&new, PHRASE);
    let known = Known::by(&[&lost]).with_address();
    let verdict = |listed: &[Listed<'_>]| {
        let judged = known.judge(Some((&new, Some(&signed))), listed);
        assert_eq!(judged.alarms, []);
        judged.key.unwrap()
    };
    assert_eq!(
        verdict(&[Listed::bare(&fresh).holds(&new)]),
        KeyVerdict::Restored
    );
    let both = [
        Listed::bare(&fresh).holds(&new),
        Listed::bare(&lost).holds(&new),
    ];
    assert_eq!(verdict(&both), KeyVerdict::VouchedByPhrase);
}

// ── Our own devices ──────────────────────────────────────────────────────────

fn judge_ours(key: &AccountKey, trusted: &[&TestDevice], listed: &[Listed<'_>]) -> Vec<OwnDevice> {
    let trusted: Vec<_> = trusted.iter().map(|d| d.trusted()).collect();
    let offered: Vec<_> = listed.iter().map(Listed::view).collect();
    judge_own(key, ACCOUNT, &trusted, &offered)
}

/// A device the server added to our account gets no copy of what we send. Until this nothing on our
/// side looked: the fan-out to our devices takes the server's list, and contacts alone were warned
/// (TODO 465, item 5).
///
/// Mutation: `gets_copies` for `Unknown`.
#[test]
fn a_device_the_server_added_to_our_account_gets_no_copies() {
    let (this, mac, rogue) = (TestDevice::new(1), TestDevice::new(2), TestDevice::new(9));
    let own = key(1, 7);
    let listed = [
        Listed::bare(&this).holds(&own),
        Listed::bare(&mac).holds(&own),
        Listed::bare(&rogue).holds(&key(1, 99)),
    ];
    let verdicts = judge_ours(&own, &[&this], &listed);
    assert_eq!(
        verdicts,
        [OwnDevice::Signed, OwnDevice::Signed, OwnDevice::Unknown]
    );
    let copies: Vec<bool> = verdicts.into_iter().map(OwnDevice::gets_copies).collect();
    assert_eq!(copies, [true, true, false]);
}

/// Ours by a code or by a device certificate, without the key's signature: signed now, and copies
/// do not wait for it.
#[test]
fn a_device_a_code_or_the_chain_names_is_to_be_signed() {
    let (this, coded, linked) = (TestDevice::new(1), TestDevice::new(2), TestDevice::new(3));
    let own = key(1, 7);
    let listed = [
        Listed::bare(&coded),
        Listed::bare(&linked).linked_by(&coded),
    ];
    let verdicts = judge_ours(&own, &[&this, &coded], &listed);
    assert_eq!(verdicts, [OwnDevice::ToSign; 2]);
    assert!(OwnDevice::ToSign.gets_copies());
}

/// After the key was replaced an old code names nobody: the stolen phone was once shown by one. What
/// a device the new key signed has linked still counts.
///
/// Mutation: the codes count in every generation.
#[test]
fn a_code_from_before_the_key_was_replaced_names_nobody() {
    let (this, stolen, mac, tablet) = (
        TestDevice::new(1),
        TestDevice::new(4),
        TestDevice::new(2),
        TestDevice::new(3),
    );
    let new = key(2, 8);
    let listed = [
        Listed::bare(&this).holds(&new),
        Listed::bare(&stolen).holds(&key(1, 7)),
        Listed::bare(&mac).signed(&new),
        Listed::bare(&tablet).linked_by(&mac),
    ];
    assert_eq!(
        judge_ours(&new, &[&this, &stolen], &listed),
        [
            OwnDevice::Signed,
            OwnDevice::Unknown,
            OwnDevice::Signed,
            OwnDevice::ToSign,
        ]
    );
}

/// Keys that do not hold together, and other keys than a code showed, are not a device to sign.
#[test]
fn a_device_with_other_keys_is_invalid() {
    let (this, mac, other) = (TestDevice::new(1), TestDevice::new(2), TestDevice::new(3));
    let own = key(1, 7);
    let mut under_a_foreign_id = Listed::bare(&other).signed(&own);
    under_a_foreign_id.id = this.id();
    let posing = TestDevice {
        identity: mac.identity.clone(),
        ..TestDevice::new(9)
    };
    let listed = [under_a_foreign_id, Listed::bare(&posing)];
    let verdicts = judge_ours(&own, &[&this, &mac], &listed);
    assert_eq!(verdicts, [OwnDevice::Invalid; 2]);
    assert!(!OwnDevice::Invalid.gets_copies());
}

// ── The key and the records ──────────────────────────────────────────────────

#[test]
fn a_key_signs_only_keys_that_hold_together() {
    let (a, b) = (TestDevice::new(1), TestDevice::new(2));
    let mixed = crate::crypto::device_certificate::DeviceKeys {
        hybrid_public: &b.hybrid_public,
        ..a.keys()
    };
    let own = key(1, 7);
    assert!(own.sign_device(ACCOUNT, &a.keys()).is_ok());
    assert!(own.sign_device(ACCOUNT, &mixed).is_err());
}

#[test]
fn a_new_key_is_random_and_of_the_generation_asked_for() {
    let (a, b) = (
        AccountKey::generate(1).unwrap(),
        AccountKey::generate(3).unwrap(),
    );
    assert_eq!((a.generation(), b.generation()), (1, 3));
    assert_ne!(a.fingerprint(), b.fingerprint());
    assert_eq!(a.fingerprint(), fingerprint(a.public()));
    assert!(AccountKey::generate(0).is_err());
}

/// A key the server made was taken on first sight, with a device of its own. The phrase then brings
/// the account's real first key: of what came with the forged one nothing stays believed.
///
/// Mutation: in the first generation every device the platform has counts, whatever key it came by.
#[test]
fn what_a_forged_first_key_brought_goes_with_it() {
    let (phone, rogue) = (TestDevice::new(1), TestDevice::new(9));
    let (forged, own) = (key(1, 99), key(1, 7));
    let mut known = Known::default();
    let first = [Listed::bare(&rogue).holds(&forged)];
    let judged = known.judge(Some((&forged, None)), &first);
    assert_eq!(judged.key, Some(KeyVerdict::FirstOfAccount));
    known.keep(&judged, &first);

    let signed = root(&own, PHRASE);
    let listed = [Listed::bare(&phone).holds(&own), Listed::bare(&rogue)];
    let judged = known
        .with_address()
        .judge(Some((&own, Some(&signed))), &listed);
    assert_eq!(judged.key, Some(KeyVerdict::Restored));
    assert_eq!(judged.alarms, [device_alarm(&rogue)]);
}

// ── The code ─────────────────────────────────────────────────────────────────

fn code(key: &AccountKey) -> String {
    account_code(ACCOUNT, &key.offered()).unwrap()
}

impl Known {
    fn check(&mut self, key: &AccountKey, code: &str) -> bool {
        let checked = self.trust.check(ACCOUNT, &key.offered(), code);
        let taken = checked.is_some();
        self.trust = checked.unwrap_or_else(|| self.trust.clone());
        taken
    }
}

/// The contact replaced the key and nothing we know proves it. The two compare the code, and from
/// then on their new devices come in silently, as before.
///
/// Mutations: the key is taken and the old one's members stay; the alarm for the key comes again.
#[test]
fn a_checked_code_ends_the_alarm() {
    let (phone, mac, tablet) = (TestDevice::new(1), TestDevice::new(2), TestDevice::new(3));
    let (old, new) = (key(1, 7), key(2, 8));
    let mut known = Known::by(&[&phone]);
    let before = [Listed::bare(&phone).holds(&old)];
    known.keep(&known.judge(Some((&old, None)), &before), &before);

    let after = [Listed::bare(&phone), Listed::bare(&mac).holds(&new)];
    let judged = known.judge(Some((&new, None)), &after);
    assert_eq!(judged.key, Some(KeyVerdict::Replaced));
    assert_eq!(judged.alarms, [Alarm::AccountKey, device_alarm(&mac)]);
    known.keep(&judged, &after);

    assert!(known.check(&new, &code(&new)));
    let judged = known.judge(Some((&new, None)), &after);
    assert_eq!(judged.key, Some(KeyVerdict::Held));
    // The phone was the old key's, and the new one did not sign it: stolen, for all we know.
    assert_eq!(judged.devices[0], DeviceVerdict::Unvouched);
    assert!(believed(&judged.devices[1]));
    assert_eq!(judged.alarms, [device_alarm(&phone)]);
    known.keep(&judged, &after);

    let next = [
        Listed::bare(&mac).holds(&new),
        Listed::bare(&tablet).holds(&new),
    ];
    let judged = known.judge(Some((&new, None)), &next);
    assert!(judged.devices.iter().all(believed));
    assert_eq!(judged.alarms, []);

    // The key given up comes back in the listing: not taken, and it brings nobody.
    let judged = known.judge(Some((&old, None)), &before);
    assert_eq!(judged.key, Some(KeyVerdict::Outdated));
    assert!(!believed(&judged.devices[0]));
}

/// Mutations: the code is not looked at; it is of the key alone, without its generation or account.
#[test]
fn a_code_is_of_one_key_one_generation_and_one_account() {
    let own = key(1, 7);
    let shown = code(&own);
    let same_key_later = key(2, 7);
    let mut known = Known::default();
    for other in [&key(1, 8), &same_key_later] {
        assert!(!known.check(other, &shown));
    }
    assert!(!known.check(&own, ""));
    assert_eq!(known.trust, PeerTrust::default());
    assert_ne!(account_code("another", &own.offered()).unwrap(), shown);
    assert!(known.check(&own, &shown));
    assert_eq!(known.trust.generation(), Some(1));
}

/// The server's own key was taken on first sight, under a number no real one reaches. The code is
/// the way back, and what came with that key does not outlive it.
///
/// Mutations: a lower generation is refused; the first generation's devices are believed for having
/// been known.
#[test]
fn a_checked_code_undoes_a_forged_first_key() {
    let (phone, rogue) = (TestDevice::new(1), TestDevice::new(9));
    let own = key(1, 7);
    for forged in [key(1, 99), key(u32::MAX, 99)] {
        let mut known = Known::default();
        let first = [Listed::bare(&rogue).holds(&forged)];
        known.keep(&known.judge(Some((&forged, None)), &first), &first);

        assert!(known.check(&own, &code(&own)));
        let listed = [Listed::bare(&phone).holds(&own), Listed::bare(&rogue)];
        let judged = known.judge(Some((&own, None)), &listed);
        assert_eq!(judged.key, Some(KeyVerdict::Held));
        assert!(believed(&judged.devices[0]));
        assert_eq!(judged.alarms, [device_alarm(&rogue)]);
    }
}

/// No key was held, and a device the server gave at the start is on the platform's list: it was
/// never warned about, so only the checked key can tell.
#[test]
fn a_checked_first_key_does_not_believe_what_was_known_before_it() {
    let (phone, rogue, old_app) = (TestDevice::new(1), TestDevice::new(9), TestDevice::new(3));
    let own = key(1, 7);
    let mut known = Known::by(&[&rogue]);
    let listed = [
        Listed::bare(&phone).holds(&own),
        Listed::bare(&rogue),
        Listed::bare(&old_app).linked_by(&phone),
    ];
    let judged = known.judge(Some((&own, None)), &listed);
    assert_eq!(judged.key, Some(KeyVerdict::Unproven));
    assert_eq!(judged.devices[1], DeviceVerdict::Pinned);
    known.keep(&judged, &listed);

    assert!(known.check(&own, &code(&own)));
    let judged = known.judge(Some((&own, None)), &listed);
    let ok: Vec<_> = judged.devices.iter().map(believed).collect();
    assert_eq!(ok, [true, false, true]);
    assert_eq!(judged.alarms, [device_alarm(&rogue)]);
}

/// Checking the key already held forgets nobody it signed: the answer without the key is the same.
#[test]
fn checking_the_held_key_keeps_its_devices() {
    let (phone, mac) = (TestDevice::new(1), TestDevice::new(2));
    let own = key(1, 7);
    let mut known = Known::by(&[&phone]);
    let listed = [
        Listed::bare(&phone).holds(&own),
        Listed::bare(&mac).signed(&own),
    ];
    known.keep(&known.judge(Some((&own, None)), &listed), &listed);
    assert!(known.check(&own, &code(&own)));
    let judged = known.judge(None, &[Listed::bare(&phone), Listed::bare(&mac)]);
    assert_eq!(judged.devices, [const { DeviceVerdict::Pinned }; 2]);

    // The key was refused once and is held now. Refused again, it is told again.
    let next = key(1, 8);
    for _ in 0..2 {
        let judged = known.judge(Some((&next, None)), &listed);
        assert_eq!(judged.alarms, [Alarm::AccountKey]);
        known.keep(&judged, &listed);
        assert!(known.check(&own, &code(&own)));
    }
}

/// What is no key has no code: one for each of them would be one they share.
#[test]
fn what_is_no_key_has_no_code() {
    let own = key(1, 7);
    let of = |account: &str, generation, public| {
        let key = OfferedKey {
            generation,
            public,
            root: None,
        };
        account_code(account, &key)
    };
    assert!(of(ACCOUNT, 1, own.public()).is_some());
    let long = "a".repeat(usize::from(u16::MAX) + 1);
    for (account, generation, public) in [
        ("", 1, own.public()),
        (&*long, 1, own.public()),
        (ACCOUNT, 0, own.public()),
        (ACCOUNT, 1, &own.public()[1..]),
        (ACCOUNT, 1, &[]),
    ] {
        assert_eq!(of(account, generation, public), None);
    }
}

#[test]
fn a_key_is_whole_seeds_of_a_generation() {
    let read = |generation, len| AccountKey::from_seeds(generation, SecretBytes::new(vec![7; len]));
    assert_eq!(read(3, 64).unwrap().public(), key(3, 7).public());
    for (generation, len) in [(0, 64), (1, 32), (1, 63), (1, 96)] {
        assert!(read(generation, len).is_err());
    }
    // Never the seeds in a log line.
    assert_eq!(format!("{:?}", key(3, 7)), "AccountKey(generation 3)");
}

/// What a contact is believed by is kept, or refused whole: half of it would let a key pass for the
/// one we hold.
#[test]
fn a_damaged_trust_record_is_refused() {
    use crate::cfe::{CfeAccountMemberV1, CfePeerAccountTrustV1};
    let read_alone = |generation, key: usize, member: usize, warned: usize, alone| {
        let record = CfePeerAccountTrustV1 {
            alone,
            generation,
            key: vec![1; key].into(),
            members: vec![CfeAccountMemberV1 {
                device_id: "d".into(),
                hybrid: vec![2; member].into(),
            }],
            warned: vec!["w".into()],
            warned_key: vec![3; warned].into(),
        };
        let bytes = cfe::encode(CfeMessageType::PeerAccountTrust, &record).unwrap();
        PeerTrust::import_cfe(&bytes)
    };
    let read = |g, key, member, warned| read_alone(g, key, member, warned, false);
    let alone = read_alone(1, 32, 32, 0, true).unwrap();
    assert_ne!(alone, read(1, 32, 32, 0).unwrap());
    let again = PeerTrust::import_cfe(&alone.export_cfe().unwrap()).unwrap();
    assert_eq!(again, alone);
    assert!(read_alone(0, 0, 32, 0, true).is_err());
    for (generation, key, warned) in [(1, 32, 32), (2, 32, 0), (0, 0, 32)] {
        let trust = read(generation, key, 32, warned).unwrap();
        let again = PeerTrust::import_cfe(&trust.export_cfe().unwrap()).unwrap();
        assert_eq!(again, trust);
    }
    for (generation, key, member, warned) in [
        (0, 32, 32, 0),
        (1, 0, 32, 0),
        (1, 31, 32, 0),
        (1, 32, 31, 0),
        (1, 32, 32, 31),
    ] {
        assert!(read(generation, key, member, warned).is_err());
    }
}

/// Pinned vectors: the contract with the server and every other implementation, mirrored in
/// `construct-protos/conformance/knst_account_key.json`. The signed bytes are rebuilt there from
/// the prose; the signatures are this module's. Changing a value here is a wire change.
#[test]
fn pinned_vectors() {
    let own = key(1, 7);
    let phone = TestDevice::new(1);
    let listed = Listed::bare(&phone).holds(&own);
    let signed = root(&own, PHRASE);
    let hash = |bytes: &[u8]| hex::encode(Sha256::digest(bytes));
    let id = derive_device_id_bytes(&phone.identity);
    // What one device hands another: `Keyring::answer`.
    let handed = CfeAccountKeyHandedV1 {
        generation: 1,
        seeds: SecretBytes::new(vec![7; SEEDS_LEN]),
        address: Some(vec![9; 32].into()),
    };
    let got = [
        hash(own.public()),
        hex::encode(own.fingerprint()),
        hash(&device_message(ACCOUNT, 1, &phone.keys()).unwrap()),
        hash(&membership_message(ACCOUNT, 1, own.public(), &id).unwrap()),
        hash(&root_message(ACCOUNT, 1, own.public()).unwrap()),
        hash(listed.signed_by_account.as_deref().unwrap()),
        hash(listed.signs_account.as_deref().unwrap()),
        hash(&signed.signature),
        hex::encode(cfe::encode(CfeMessageType::AccountKey, &handed).unwrap()),
        code(&own),
        code(&key(2, 7)),
    ];
    assert_eq!(
        got,
        [
            "7213a65149ebf0b48c7ded9d06e7469ea21a21fc166f5a222375e3d278c28d84",
            "2065af8942b466cdcfa4e4fcc8ef4cec557588f28a02780fa686f50a7320458c",
            "5140e86ea4da74fe5497cce569c5830558ce57dcca37f9276c1d84a466b7cb2b",
            "77e55169f6ecfa198a4dbd00f84f3eefca9ad1da7c4ddf133d930779d96702b6",
            "b381ca963a2615eed8e2a6ad61b798b41b08070f62936d6f723be9887478e0c4",
            "13b40476fd81171a1f723710272e32b9e0d012aaf4fef05aa3a97ae0016441dc",
            "017f27403cae762b763ec3dc38fb381f1f44276c859dde4d3b996738bcb98f78",
            "ac0de6c1929d091e626525ef5b1d1c3b72b99d66a9821d3238e572e4f627c769",
            &format!(
                "4346010600000000750000007522443f83a367656e01a57365656473c440{}a461646472c420{}",
                "07".repeat(SEEDS_LEN),
                "09".repeat(32)
            ),
            "66531 21024 07384 01881 48512 60164",
            "41167 36282 95361 49514 17786 38843",
        ]
    );
}
