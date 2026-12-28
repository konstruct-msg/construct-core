//! Whom to believe about an account's devices: the same answer on every client.
//!
//! Two questions, one procedure. [`judge_contact`]: are these devices, which the server lists for
//! somebody, that person's? [`judge_own`]: are these devices, which it lists for us, ours?
//!
//! A device is believed when the account key signed it, or when the chain of device certificates
//! leads to it from one already believed. The chain goes when every supported app signs with the
//! account key; until then the two stand side by side, and a device linked by an old app is not an
//! alarm.
//!
//! What a contact's devices are believed from:
//!
//! - in the first generation, every device the platform already trusts, except those the person was
//!   warned about;
//! - after the key was replaced, or the person checked its code ([`PeerTrust::check`]), **only the
//!   devices the key signed**. That is what replacing it is for: a stolen device stays in the lists
//!   of whoever knew it, and its certificates stop counting. And a key that was false until now
//!   leaves its devices in the same lists.

use std::collections::{BTreeMap, BTreeSet};

use super::code::account_code;
use super::{AccountKey, FIRST_GENERATION, Fingerprint, device_message, fingerprint};
use crate::cfe::{self, CfeAccountMemberV1, CfeError, CfeMessageType, CfePeerAccountTrustV1};
use crate::crypto::device_certificate::{
    self, DeviceVerdict, OfferedDevice, TrustedDevice, hybrid_pin,
};
use crate::crypto::hybrid_signature;

/// The phrase's signature over an account key, and the recovery key that made it.
#[derive(Clone, Copy, Debug)]
pub struct Root<'a> {
    pub recovery_public: &'a [u8],
    pub signature: &'a [u8],
}

/// The account key the server gives for an account.
#[derive(Clone, Copy, Debug)]
pub struct OfferedKey<'a> {
    pub generation: u32,
    pub public: &'a [u8],
    pub root: Option<Root<'a>>,
}

/// A device the server lists, with both signatures that tie it to the offered key.
#[derive(Clone, Copy, Debug)]
pub struct OfferedMember<'a> {
    pub device: OfferedDevice<'a>,
    /// By the account key, over the device.
    pub signed_by_account: Option<&'a [u8]>,
    /// By the device, over the account key.
    pub signs_account: Option<&'a [u8]>,
}

/// What is known about a contact's account, kept between answers. The platform stores the bytes
/// ([`PeerTrust::export_cfe`]) and hands them back; nothing in it is secret.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerTrust {
    key: Option<(u32, Fingerprint)>,
    /// Devices this key signed, seen with their signatures.
    members: BTreeMap<String, [u8; 32]>,
    /// The key came in place of another, or by its code: nobody is known but by it, in the first
    /// generation too.
    alone: bool,
    /// Devices the person was warned about. The platform's own list has them as known, because
    /// copies still go to them; nothing they sign is evidence.
    warned: BTreeSet<String>,
    /// The key the person was warned about.
    warned_key: Option<Fingerprint>,
}

impl PeerTrust {
    pub fn generation(&self) -> Option<u32> {
        self.key.map(|(generation, _)| generation)
    }

    pub fn export_cfe(&self) -> Result<Vec<u8>, CfeError> {
        cfe::encode(
            CfeMessageType::PeerAccountTrust,
            &CfePeerAccountTrustV1 {
                generation: self.key.map_or(0, |(generation, _)| generation),
                key: self.key.map_or(Vec::new(), |(_, key)| key.to_vec()).into(),
                members: self
                    .members
                    .iter()
                    .map(|(device_id, hybrid)| CfeAccountMemberV1 {
                        device_id: device_id.clone(),
                        hybrid: hybrid.to_vec().into(),
                    })
                    .collect(),
                alone: self.alone,
                warned: self.warned.iter().cloned().collect(),
                warned_key: self.warned_key.map_or(Vec::new(), |k| k.to_vec()).into(),
            },
        )
    }

    pub fn import_cfe(data: &[u8]) -> Result<Self, CfeError> {
        let record: CfePeerAccountTrustV1 = cfe::decode_as(data, CfeMessageType::PeerAccountTrust)?;
        let malformed = || CfeError::DeserializeFailed("peer account trust".into());
        let hash = |bytes: &[u8]| <[u8; 32]>::try_from(bytes).map_err(|_| malformed());
        let optional = |bytes: &[u8]| (!bytes.is_empty()).then(|| hash(bytes)).transpose();
        let key = optional(&record.key)?.map(|key| (record.generation, key));
        // A generation without its key, or a key of none, would let any key pass for this one.
        if key.map_or(0, |(generation, _)| generation) != record.generation
            || (key.is_some() && record.generation < FIRST_GENERATION)
            || (key.is_none() && record.alone)
        {
            return Err(malformed());
        }
        Ok(Self {
            key,
            members: record
                .members
                .iter()
                .map(|m| Ok((m.device_id.clone(), hash(&m.hybrid)?)))
                .collect::<Result<_, CfeError>>()?,
            alone: record.alone,
            warned: record.warned.into_iter().collect(),
            warned_key: optional(&record.warned_key)?,
        })
    }

    /// The person compared `code` with what the contact reads off their own screen, and `key` is the
    /// key it is of: the account's from now on, whatever was held, whichever generation. The one way
    /// past [`KeyVerdict::Replaced`], [`KeyVerdict::Unproven`] and [`KeyVerdict::Outdated`] when no
    /// phrase speaks for the key. Then judge again: whom the key did not sign is an alarm.
    ///
    /// By the code and not by "yes": the listing may have changed while the two were comparing.
    /// `None`: it has.
    pub fn check(&self, account_id: &str, key: &OfferedKey<'_>, code: &str) -> Option<Self> {
        if account_code(account_id, key)? != code {
            return None;
        }
        let checked = Some((key.generation, fingerprint(key.public)));
        let mut trust = self.clone();
        if trust.key != checked {
            trust.members.clear();
        }
        trust.key = checked;
        trust.alone = true;
        trust.warned_key = None;
        Some(trust)
    }
}

/// Who the contact is, as far as we know.
#[derive(Clone, Copy, Debug)]
pub struct Contact<'a> {
    pub account_id: &'a str,
    /// Their address, from an invite or a contact card: the Ed25519 half of the recovery key.
    pub address: Option<&'a [u8]>,
    /// The devices of the account the platform has a verdict for.
    pub trusted: &'a [TrustedDevice],
    pub known: &'a PeerTrust,
}

/// What the offered account key is to us.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyVerdict {
    /// The one we hold.
    Held,
    /// Taken: nothing at all was known about the account.
    FirstOfAccount,
    /// Taken: a device we believe signed it.
    VouchedByDevice {
        by: String,
    },
    /// Taken: the phrase of the address we know signed it.
    VouchedByPhrase,
    /// Taken by the phrase in place of the one we knew: the person restored the account or gave up a
    /// lost device. A calm line in the chat, not an alarm: the phrase may have been found by
    /// somebody.
    Restored,
    /// Not taken, for now: we hold no key, and nothing we know speaks for this one. Its devices are
    /// judged by the chain, which raises what there is to raise.
    Unproven,
    /// Not taken: another key than the one we hold, and the phrase does not say it is theirs. An
    /// alarm, until the person checks its code ([`PeerTrust::check`]).
    Replaced,
    /// Not taken on anybody's word: older than the one we hold. Only by its code.
    Outdated,
    Malformed,
}

impl KeyVerdict {
    fn taken(&self) -> bool {
        matches!(
            self,
            Self::Held
                | Self::FirstOfAccount
                | Self::VouchedByDevice { .. }
                | Self::VouchedByPhrase
                | Self::Restored
        )
    }
}

/// What to warn the person about, once each.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Alarm {
    /// Nobody we believe speaks for this device.
    Device {
        device_id: String,
    },
    AccountKey,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Judgement {
    /// `None`: the server gave no key.
    pub key: Option<KeyVerdict>,
    /// One per offered device, in order.
    pub devices: Vec<DeviceVerdict>,
    pub alarms: Vec<Alarm>,
    /// To be kept once the alarms are shown: it counts them as raised.
    pub trust: PeerTrust,
}

/// Judge what the server gives for a contact's account.
pub fn judge_contact(
    contact: &Contact<'_>,
    key: Option<&OfferedKey<'_>>,
    offered: &[OfferedMember<'_>],
) -> Judgement {
    let mut trust = contact.known.clone();
    let devices: Vec<OfferedDevice<'_>> = offered.iter().map(|m| m.device).collect();
    let new_to_us = contact.trusted.is_empty() && trust.key.is_none();

    let verdict = key.map(|key| judge_key(contact, key, offered, &devices, new_to_us));
    if let (Some(key), Some(verdict)) = (key, &verdict)
        && verdict.taken()
    {
        if *verdict != KeyVerdict::Held {
            trust.members.clear();
            trust.alone = trust.key.is_some();
        }
        trust.key = Some((key.generation, fingerprint(key.public)));
        for member in signed_members(contact.account_id, key.generation, key.public, offered) {
            let pin = hybrid_pin(member.device.keys.hybrid_public);
            trust.members.insert(member.device.device_id.into(), pin);
        }
    }

    // The phrase of a known address says more than a first sight does.
    let first = new_to_us && verdict != Some(KeyVerdict::VouchedByPhrase);
    let verdicts = if first {
        device_certificate::judge(&[], &devices)
    } else {
        by_chain(&anchors(contact.trusted, &trust), &devices)
    };

    let mut alarms = Vec::new();
    if let (Some(key), Some(KeyVerdict::Replaced)) = (key, &verdict) {
        let refused = fingerprint(key.public);
        if trust.warned_key.replace(refused) != Some(refused) {
            alarms.push(Alarm::AccountKey);
        }
    }
    for (device, verdict) in devices.iter().zip(&verdicts) {
        match verdict {
            DeviceVerdict::Unvouched => {
                if trust.warned.insert(device.device_id.into()) {
                    alarms.push(Alarm::Device {
                        device_id: device.device_id.into(),
                    });
                }
            }
            DeviceVerdict::Pinned
            | DeviceVerdict::FirstOfAccount
            | DeviceVerdict::Vouched { .. } => {
                trust.warned.remove(device.device_id);
            }
            DeviceVerdict::KeyChanged | DeviceVerdict::Invalid => {}
        }
    }
    Judgement {
        key: verdict,
        devices: verdicts,
        alarms,
        trust,
    }
}

fn judge_key(
    contact: &Contact<'_>,
    key: &OfferedKey<'_>,
    offered: &[OfferedMember<'_>],
    devices: &[OfferedDevice<'_>],
    new_to_us: bool,
) -> KeyVerdict {
    let account = contact.account_id;
    if key.generation < FIRST_GENERATION || key.public.len() != hybrid_signature::PUBLIC_KEY_LEN {
        return KeyVerdict::Malformed;
    }
    let by_phrase = || {
        contact
            .address
            .zip(key.root)
            .is_some_and(|(address, root)| root_holds(account, key, &root, address))
    };
    if let Some((generation, held)) = contact.known.key {
        return if key.generation < generation {
            KeyVerdict::Outdated
        } else if (key.generation, fingerprint(key.public)) == (generation, held) {
            KeyVerdict::Held
        } else if by_phrase() {
            KeyVerdict::Restored
        } else {
            // A device is no evidence against a key we hold: whoever stole one would be believed.
            KeyVerdict::Replaced
        };
    }
    if by_phrase() {
        let one_we_know = signed_members(account, key.generation, key.public, offered).any(|m| {
            contact
                .trusted
                .iter()
                .any(|t| t.device_id == m.device.device_id)
        });
        return if contact.trusted.is_empty() || one_we_know {
            KeyVerdict::VouchedByPhrase
        } else {
            KeyVerdict::Restored
        };
    }
    // The address is theirs and the phrase that signed is another one.
    if contact.address.is_some() && key.root.is_some() {
        return KeyVerdict::Unproven;
    }
    if new_to_us && contact.address.is_none() {
        return KeyVerdict::FirstOfAccount;
    }
    match vouching_device(contact, key, offered, devices) {
        Some(by) => KeyVerdict::VouchedByDevice { by },
        None => KeyVerdict::Unproven,
    }
}

/// A device we believe that signed this key as its account's.
///
/// Its hybrid key must be known from elsewhere than this answer, pinned with a session or named by
/// a certificate: with only the id known, the server could give a hybrid key of its own beside the
/// device's real identity key.
fn vouching_device(
    contact: &Contact<'_>,
    key: &OfferedKey<'_>,
    offered: &[OfferedMember<'_>],
    devices: &[OfferedDevice<'_>],
) -> Option<String> {
    let mut believed = anchors(contact.trusted, contact.known);
    believed.retain(|t| t.hybrid_pin.is_some());
    by_chain(&believed, devices)
        .iter()
        .zip(offered)
        .filter(|(verdict, _)| {
            matches!(
                verdict,
                DeviceVerdict::Pinned | DeviceVerdict::Vouched { .. }
            )
        })
        .find(|(_, member)| {
            let device = &member.device;
            let id = <[u8; 16]>::try_from(hex::decode(device.device_id).unwrap_or_default());
            let (Some(signature), Ok(id)) = (member.signs_account, id) else {
                return false;
            };
            super::membership_message(contact.account_id, key.generation, key.public, &id)
                .and_then(|m| hybrid_signature::verify(device.keys.hybrid_public, &m, signature))
                .is_ok()
        })
        .map(|(_, member)| member.device.device_id.to_owned())
}

pub(super) fn root_holds(
    account_id: &str,
    key: &OfferedKey<'_>,
    root: &Root<'_>,
    address: &[u8],
) -> bool {
    root.recovery_public.get(..32) == Some(address)
        && super::root_message(account_id, key.generation, key.public)
            .and_then(|m| hybrid_signature::verify(root.recovery_public, &m, root.signature))
            .is_ok()
}

fn signed_members<'a>(
    account_id: &'a str,
    generation: u32,
    account_key: &'a [u8],
    offered: &'a [OfferedMember<'a>],
) -> impl Iterator<Item = &'a OfferedMember<'a>> {
    offered.iter().filter(move |member| {
        device_certificate::holds(&member.device)
            && member.signed_by_account.is_some_and(|signature| {
                device_message(account_id, generation, &member.device.keys)
                    .and_then(|m| hybrid_signature::verify(account_key, &m, signature))
                    .is_ok()
            })
    })
}

/// The devices the chain may start from.
fn anchors(trusted: &[TrustedDevice], trust: &PeerTrust) -> Vec<TrustedDevice> {
    let first_key = !trust.alone && trust.generation().is_none_or(|g| g == FIRST_GENERATION);
    let mut anchors: BTreeMap<String, Option<[u8; 32]>> = trusted
        .iter()
        .filter(|t| first_key && !trust.warned.contains(&t.device_id))
        .map(|t| (t.device_id.clone(), t.hybrid_pin))
        .collect();
    for (device_id, hybrid) in &trust.members {
        anchors
            .entry(device_id.clone())
            .or_default()
            .get_or_insert(*hybrid);
    }
    anchors
        .into_iter()
        .map(|(device_id, hybrid_pin)| TrustedDevice {
            device_id,
            hybrid_pin,
        })
        .collect()
}

/// [`device_certificate::judge`] where believing nobody means nobody is believed, not that the
/// account is new.
pub(super) fn by_chain(
    anchors: &[TrustedDevice],
    devices: &[OfferedDevice<'_>],
) -> Vec<DeviceVerdict> {
    let mut verdicts = device_certificate::judge(anchors, devices);
    for verdict in &mut verdicts {
        if *verdict == DeviceVerdict::FirstOfAccount {
            *verdict = DeviceVerdict::Unvouched;
        }
    }
    verdicts
}

/// What a device the server lists for our own account is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnDevice {
    /// Our key signed it.
    Signed,
    /// Ours by a code or by the chain, and not signed yet: sign it now.
    ToSign,
    /// Nothing says it is ours. It gets no copy, and the person is told.
    Unknown,
    /// Its keys do not hold together, or are not the ones we knew it by.
    Invalid,
}

impl OwnDevice {
    /// Whether our copies go to it. The server's word that a device is ours is not enough: what we
    /// send is in every copy.
    pub fn gets_copies(self) -> bool {
        matches!(self, Self::Signed | Self::ToSign)
    }
}

/// Judge the devices the server lists for our account, one answer each, in order. Only for a device
/// that holds the key: without it none of the others can be checked.
///
/// `trusted` are this device and those a code named to it. After the key was replaced a code from
/// before says nothing: the stolen device was named by one too.
pub fn judge_own(
    key: &AccountKey,
    account_id: &str,
    trusted: &[TrustedDevice],
    offered: &[OfferedMember<'_>],
) -> Vec<OwnDevice> {
    let mut trust = PeerTrust {
        key: Some((key.generation, key.fingerprint())),
        ..PeerTrust::default()
    };
    for member in signed_members(account_id, key.generation, &key.public, offered) {
        let pin = hybrid_pin(member.device.keys.hybrid_public);
        trust.members.insert(member.device.device_id.into(), pin);
    }
    let devices: Vec<OfferedDevice<'_>> = offered.iter().map(|m| m.device).collect();
    by_chain(&anchors(trusted, &trust), &devices)
        .into_iter()
        .zip(&devices)
        .map(|(verdict, device)| match verdict {
            DeviceVerdict::Pinned if trust.members.contains_key(device.device_id) => {
                OwnDevice::Signed
            }
            DeviceVerdict::Pinned | DeviceVerdict::Vouched { .. } => OwnDevice::ToSign,
            DeviceVerdict::Unvouched | DeviceVerdict::FirstOfAccount => OwnDevice::Unknown,
            DeviceVerdict::KeyChanged | DeviceVerdict::Invalid => OwnDevice::Invalid,
        })
        .collect()
}
