//! The account key on a device of the account: made, asked for, handed over, replaced.
//!
//! Everything here is an answer to what the server lists for our account now ([`OwnAccount`]). There
//! is no timer and no retry budget: a step that was lost is made again from the next listing.
//!
//! - **Made** by a device that believes every other one. The server takes the first generation once;
//!   until its listing shows our key, the key is *pending* and nothing is signed with it but itself.
//! - **Asked for** by a device that has none, and only then handed over. It cannot be sent unasked: an
//!   app from before this module drops the message without a word, and after its update would wait
//!   for a key that had come already. The request names the key it means.
//! - **Handed** to a device we believe, with our address; a linked device never saw the words, and
//!   without the address it could not check a replacement. **Taken** from a device we believe, or
//!   from anybody when the phrase of our address signed the key. A key in place of one we hold is
//!   taken by the phrase only: a stolen device was named by a code too.
//! - **Replaced** by the twelve words only, naming the devices that stay.
//!
//! What a caller keeps ([`Keyring::export_cfe`]) it keeps before it sends: a key the server took and
//! no device holds could be replaced only by the words.

use super::trust::{OfferedKey, OfferedMember, OwnDevice, by_chain, judge_own, root_holds};
use super::{
    AccountKey, FIRST_GENERATION, Fingerprint, fingerprint, membership_message, sign_root,
};
use crate::cfe::{
    self, CfeAccountKeyHandedV1, CfeAccountKeyV1, CfeAccountKeyringV1, CfeError, CfeMessageType,
};
use crate::crypto::device_certificate::{DeviceVerdict, OfferedDevice, TrustedDevice};
use crate::crypto::recovery::{self, RecoverySigned};
use crate::crypto::{Error, Result, SecretBytes, hybrid_signature};

const ADDRESS_LEN: usize = 32;

/// Our account as the server lists it now, and what this device knows of it by itself.
#[derive(Clone, Copy, Debug)]
pub struct OwnAccount<'a> {
    pub account_id: &'a str,
    /// Our address: the Ed25519 half of the recovery key, from the words or from a device of ours.
    /// `None` when neither brought it. Never what the server says it is: every "by the phrase" here
    /// rests on it.
    pub address: Option<&'a [u8]>,
    pub key: Option<OfferedKey<'a>>,
    pub devices: &'a [OfferedMember<'a>],
    /// This device, and those a code named to it.
    pub trusted: &'a [TrustedDevice],
}

/// This device, to sign with its hybrid key.
#[derive(Clone, Copy)]
pub struct ThisDevice<'a> {
    pub id: &'a str,
    pub hybrid: &'a SecretBytes,
}

/// Where this device stands with the account's key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// It holds the key the server lists.
    Held,
    /// It made one; the server does not list it yet.
    Made,
    /// The account has a key this device does not hold.
    Waiting,
    /// The account has no key, and this device cannot make one: it does not believe every device
    /// listed ([`Step::unknown`]). A code from each, or the words, settle it.
    NeedsCheck,
    /// The server lists no key, or another one, where this device holds the account's, and no
    /// phrase speaks for the change. The person is told.
    Disputed,
    /// The server does not list this device with its keys yet: nothing can be said.
    NotListed,
}

/// What the server is given. It adds to what is there; nothing in it is secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Upload {
    pub generation: u32,
    pub public: Vec<u8>,
    /// The phrase over the key: `(recovery public key, signature)`.
    pub root: Option<(Vec<u8>, Vec<u8>)>,
    /// The key over each device: `(device id, signature)`. With a replaced key, exactly the devices
    /// that stay.
    pub devices: Vec<(String, Vec<u8>)>,
    /// This device over the key.
    pub membership: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    pub standing: Standing,
    /// To send, once the keyring is kept.
    pub upload: Option<Upload>,
    /// The devices to ask for the key, and the body to ask with.
    pub ask: Vec<String>,
    pub wanted: Option<Fingerprint>,
    /// Listed for our account, and nothing says they are ours.
    pub unknown: Vec<String>,
    /// Listed with no hybrid key: the app there is from before it. The device can neither be signed
    /// nor compared by a code, so nothing is said of it but that its app is to be updated.
    pub outdated: Vec<String>,
}

impl Step {
    fn at(standing: Standing) -> Self {
        Self {
            standing,
            upload: None,
            ask: Vec::new(),
            wanted: None,
            unknown: Vec::new(),
            outdated: Vec::new(),
        }
    }
}

/// Why a key somebody handed was not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NotTaken {
    #[error("not an account key")]
    Malformed,
    /// Not the one the server lists for the account.
    #[error("not the key the account has now")]
    NotTheAccounts,
    /// Neither a device we believe nor the phrase speaks for it.
    #[error("nobody this device believes speaks for the key")]
    Unproven,
}

/// The account key as this device keeps it.
#[derive(Clone, Debug, Default)]
pub struct Keyring {
    /// The server listed it as the account's.
    held: Option<AccountKey>,
    /// Made here and not listed yet: the server may have it already.
    pending: Option<AccountKey>,
}

impl Keyring {
    pub fn held(&self) -> Option<&AccountKey> {
        self.held.as_ref()
    }

    pub fn export_cfe(&self) -> std::result::Result<Vec<u8>, CfeError> {
        let record = |key: &Option<AccountKey>| {
            key.as_ref().map(|key| CfeAccountKeyV1 {
                generation: key.generation,
                seeds: key.seeds.clone(),
            })
        };
        cfe::encode(
            CfeMessageType::AccountKeyring,
            &CfeAccountKeyringV1 {
                held: record(&self.held),
                pending: record(&self.pending),
            },
        )
    }

    /// What [`Self::export_cfe`] wrote.
    pub fn import_cfe(data: &[u8]) -> Result<Self> {
        let record: CfeAccountKeyringV1 = cfe::decode_as(data, CfeMessageType::AccountKeyring)
            .map_err(|e| Error::Serialization(e.to_string()))?;
        let key = |record: Option<CfeAccountKeyV1>| {
            record
                .map(|key| AccountKey::from_seeds(key.generation, key.seeds))
                .transpose()
        };
        Ok(Self {
            held: key(record.held)?,
            pending: key(record.pending)?,
        })
    }

    /// What this device does about the account key now. Changes the keyring when it makes a key or
    /// the server confirms one.
    pub fn step(&mut self, account: &OwnAccount<'_>, me: &ThisDevice<'_>) -> Result<Step> {
        // The rest of the account does not wait for an old app.
        let (current, old): (Vec<_>, Vec<_>) = account
            .devices
            .iter()
            .partition(|m| !m.device.keys.hybrid_public.is_empty());
        let account = OwnAccount {
            devices: &current,
            ..*account
        };
        let mut step = self.step_of(&account, me)?;
        if step.standing != Standing::NotListed {
            step.outdated = old.iter().map(|m| m.device.device_id.into()).collect();
        }
        Ok(step)
    }

    fn step_of(&mut self, account: &OwnAccount<'_>, me: &ThisDevice<'_>) -> Result<Step> {
        let believed = believed(account);
        if !believed.contains(&me.id) {
            return Ok(Step::at(Standing::NotListed));
        }
        self.confirm(account.key.as_ref());
        let Some(offered) = &account.key else {
            return match self.held {
                Some(_) => Ok(Step::at(Standing::Disputed)),
                None => self.make(account, me, &believed),
            };
        };
        if let Some(held) = &self.held
            && held.is(offered)
        {
            return tend(held, account, me);
        }
        Ok(match self.evidence(account, offered) {
            Evidence::None => Step::at(Standing::Disputed),
            evidence => ask(account, me, offered, evidence),
        })
    }

    /// What would make a key we do not hold ours.
    fn evidence(&self, account: &OwnAccount<'_>, offered: &OfferedKey<'_>) -> Evidence {
        let newer = |held: &AccountKey| offered.generation > held.generation;
        // Our address is known, and another phrase signed.
        let against = account.address.is_some() && offered.root.is_some();
        match &self.held {
            Some(held) if !newer(held) => Evidence::None,
            _ if by_phrase(account, offered) => Evidence::Phrase,
            None if !against => Evidence::Sender,
            _ => Evidence::None,
        }
    }

    /// The server lists the key made here: it is the account's. One it did not take before a newer
    /// key came is not: the listing could otherwise lead us back to it.
    fn confirm(&mut self, offered: Option<&OfferedKey<'_>>) {
        let held = self.held.as_ref().map_or(0, |key| key.generation);
        self.pending.take_if(|key| key.generation <= held);
        if let (Some(pending), Some(offered)) = (&self.pending, offered)
            && pending.is(offered)
        {
            self.held = self.pending.take();
        }
    }

    /// The first key of the account. Made once: the same one goes out until the server lists it or
    /// another device's.
    fn make(
        &mut self,
        account: &OwnAccount<'_>,
        me: &ThisDevice<'_>,
        believed: &[&str],
    ) -> Result<Step> {
        let unknown: Vec<String> = account
            .devices
            .iter()
            .map(|m| m.device.device_id)
            .filter(|id| !believed.contains(id))
            .map(Into::into)
            .collect();
        if !unknown.is_empty() {
            return Ok(Step {
                unknown,
                ..Step::at(Standing::NeedsCheck)
            });
        }
        self.pending
            .take_if(|key| key.generation != FIRST_GENERATION);
        let key = match &self.pending {
            Some(key) => key,
            None => self.pending.insert(AccountKey::generate(FIRST_GENERATION)?),
        };
        Ok(Step {
            upload: Some(whole(key, account, me, believed, None)?),
            ..Step::at(Standing::Made)
        })
    }

    /// Take the key a device of ours handed over (`body`), in answer to [`Step::ask`]. Returns our
    /// address when it came along from a device we believe.
    pub fn take(
        &mut self,
        account: &OwnAccount<'_>,
        from: &str,
        body: &[u8],
    ) -> std::result::Result<Option<Vec<u8>>, NotTaken> {
        let handed: CfeAccountKeyHandedV1 =
            cfe::decode_as(body, CfeMessageType::AccountKey).map_err(|_| NotTaken::Malformed)?;
        let key = AccountKey::from_seeds(handed.generation, handed.seeds)
            .map_err(|_| NotTaken::Malformed)?;
        let offered = account.key.as_ref().filter(|offered| key.is(offered));
        let Some(offered) = offered else {
            return Err(NotTaken::NotTheAccounts);
        };
        let sender_believed = believed(account).contains(&from);
        if !self.held.as_ref().is_some_and(|held| held.is(offered)) {
            let proven = match self.evidence(account, offered) {
                Evidence::Phrase => true,
                Evidence::Sender => sender_believed,
                Evidence::None => false,
            };
            if !proven {
                return Err(NotTaken::Unproven);
            }
            self.held = Some(key);
        }
        Ok(handed
            .address
            .map(|address| address.into_vec())
            .filter(|address| sender_believed && address.len() == ADDRESS_LEN))
    }

    /// The body that hands the key to `to`, which asked for `wanted`. `None`: it is not ours as far
    /// as we know, or it means another key than the one we hold and the server lists.
    pub fn answer(&self, account: &OwnAccount<'_>, to: &str, wanted: &[u8]) -> Option<Vec<u8>> {
        let held = self.held.as_ref()?;
        let current = account.key.as_ref().is_some_and(|key| held.is(key));
        if !current || wanted != held.fingerprint() {
            return None;
        }
        let at = account
            .devices
            .iter()
            .position(|m| m.device.device_id == to)?;
        let verdicts = judge_own(held, account.account_id, account.trusted, account.devices);
        if !verdicts[at].gets_copies() {
            return None;
        }
        let handed = CfeAccountKeyHandedV1 {
            generation: held.generation,
            seeds: held.seeds.clone(),
            address: account.address.map(|address| address.to_vec().into()),
        };
        cfe::encode(CfeMessageType::AccountKey, &handed).ok()
    }

    /// A new key in place of the one there is, by the twelve words: a device was lost or stolen, or
    /// all of them were. The devices in `stay` and this one are the account's from then on; the
    /// server takes the rest off with the same request.
    ///
    /// A device stays only if we believe it: the words say whose the account is, not whose the keys
    /// are that the server lists for a device.
    ///
    /// The one we hold stays held until the server lists the new one.
    pub fn replace(
        &mut self,
        mnemonic: &str,
        account: &OwnAccount<'_>,
        stay: &[&str],
        me: &ThisDevice<'_>,
    ) -> Result<Upload> {
        require_our_phrase(mnemonic, account)?;
        // The number is taken from the server only where something vouches for it: it could otherwise
        // name the last one there is, and no key could ever follow.
        let listed = account
            .key
            .as_ref()
            .filter(|key| key.generation == FIRST_GENERATION || by_phrase(account, key))
            .map_or(0, |key| key.generation);
        let held = self.held.as_ref().map_or(0, |key| key.generation);
        let generation = listed
            .max(held)
            .checked_add(1)
            .ok_or_else(|| Error::InvalidInput("no account key generation left".into()))?;
        let mut staying = vec![me.id];
        staying.extend(stay.iter().filter(|id| **id != me.id));
        let ours = self.ours(account);
        if staying.iter().any(|id| !ours.contains(id)) {
            return Err(Error::InvalidInput(
                "a device nothing says is ours cannot stay".into(),
            ));
        }
        let key = AccountKey::generate(generation)?;
        let root = sign_root(mnemonic, account.account_id, generation, &key.public)?;
        let upload = whole(&key, account, me, &staying, Some(root))?;
        self.pending = Some(key);
        Ok(upload)
    }

    /// The devices that are ours by the key we hold, or without one by a code and the chain.
    fn ours<'a>(&self, account: &OwnAccount<'a>) -> Vec<&'a str> {
        let mut ours = believed(account);
        if let Some(held) = &self.held {
            let verdicts = judge_own(held, account.account_id, account.trusted, account.devices);
            let signed = account
                .devices
                .iter()
                .zip(verdicts)
                .filter(|(_, verdict)| verdict.gets_copies());
            ours.extend(signed.map(|(member, _)| member.device.device_id));
        }
        ours
    }

    /// The phrase over the key we hold, for a moment when the words are at hand anyway. `None`: the
    /// server has it already, or lists another key than ours.
    pub fn root(&self, mnemonic: &str, account: &OwnAccount<'_>) -> Result<Option<Upload>> {
        require_our_phrase(mnemonic, account)?;
        let (Some(held), Some(offered)) = (&self.held, &account.key) else {
            return Ok(None);
        };
        if !held.is(offered) || by_phrase(account, offered) {
            return Ok(None);
        }
        let root = sign_root(mnemonic, account.account_id, held.generation, &held.public)?;
        Ok(Some(Upload {
            root: Some((root.public_key, root.signature)),
            ..nothing_about(held)
        }))
    }
}

impl AccountKey {
    fn is(&self, offered: &OfferedKey<'_>) -> bool {
        self.generation == offered.generation && self.public == offered.public
    }
}

/// The devices this one believes by a code or by the chain that starts from one, itself included.
fn believed<'a>(account: &OwnAccount<'a>) -> Vec<&'a str> {
    let devices: Vec<OfferedDevice<'a>> = account.devices.iter().map(|m| m.device).collect();
    by_chain(account.trusted, &devices)
        .into_iter()
        .zip(devices)
        .filter(|(verdict, _)| {
            matches!(
                verdict,
                DeviceVerdict::Pinned | DeviceVerdict::Vouched { .. }
            )
        })
        .map(|(_, device)| device.device_id)
        .collect()
}

/// Whether the phrase of our address signed the key.
fn by_phrase(account: &OwnAccount<'_>, key: &OfferedKey<'_>) -> bool {
    account
        .address
        .zip(key.root)
        .is_some_and(|(address, root)| root_holds(account.account_id, key, &root, address))
}

/// What a key we do not hold may be taken by.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Evidence {
    /// The phrase of our address signed it: whoever hands it over.
    Phrase,
    /// Only the device that hands it over: one we believe.
    Sender,
    None,
}

/// Ask every device whose answer would be taken. With none of them, a code from any of the rest
/// makes it one.
fn ask(
    account: &OwnAccount<'_>,
    me: &ThisDevice<'_>,
    offered: &OfferedKey<'_>,
    evidence: Evidence,
) -> Step {
    let believed = believed(account);
    let (ask, rest): (Vec<_>, Vec<_>) = account
        .devices
        .iter()
        .map(|m| m.device.device_id)
        .filter(|id| *id != me.id)
        .partition(|id| evidence == Evidence::Phrase || believed.contains(id));
    let named = |ids: Vec<&str>| ids.into_iter().map(Into::into).collect();
    Step {
        wanted: Some(fingerprint(offered.public)),
        unknown: if ask.is_empty() { named(rest) } else { vec![] },
        ask: named(ask),
        ..Step::at(Standing::Waiting)
    }
}

/// What a holder of the account's key has left to sign.
fn tend(held: &AccountKey, account: &OwnAccount<'_>, me: &ThisDevice<'_>) -> Result<Step> {
    let verdicts = judge_own(held, account.account_id, account.trusted, account.devices);
    let mut step = Step::at(Standing::Held);
    let mut upload = nothing_about(held);
    for (member, verdict) in account.devices.iter().zip(verdicts) {
        let id = member.device.device_id;
        match verdict {
            OwnDevice::Signed => {}
            OwnDevice::ToSign => upload.devices.push((
                id.into(),
                held.sign_device(account.account_id, &member.device.keys)?,
            )),
            OwnDevice::Unknown | OwnDevice::Invalid => step.unknown.push(id.into()),
        }
        if id == me.id {
            let message = my_message(held, account, me)?;
            let said = member.signs_account.is_some_and(|signature| {
                hybrid_signature::verify(member.device.keys.hybrid_public, &message, signature)
                    .is_ok()
            });
            if !said {
                upload.membership = Some(hybrid_signature::sign(me.hybrid, &message)?);
            }
        }
    }
    if !upload.devices.is_empty() || upload.membership.is_some() {
        step.upload = Some(upload);
    }
    Ok(step)
}

/// A new key with everything that goes with it: a signature over each of `staying`, and this
/// device's over the key.
fn whole(
    key: &AccountKey,
    account: &OwnAccount<'_>,
    me: &ThisDevice<'_>,
    staying: &[&str],
    root: Option<RecoverySigned>,
) -> Result<Upload> {
    let devices = staying
        .iter()
        .map(|id| {
            let member = account
                .devices
                .iter()
                .find(|m| m.device.device_id == *id)
                .ok_or_else(|| Error::InvalidInput("a device the account does not list".into()))?;
            let signature = key.sign_device(account.account_id, &member.device.keys)?;
            Ok(((*id).to_owned(), signature))
        })
        .collect::<Result<_>>()?;
    Ok(Upload {
        root: root.map(|root| (root.public_key, root.signature)),
        devices,
        membership: Some(hybrid_signature::sign(
            me.hybrid,
            &my_message(key, account, me)?,
        )?),
        ..nothing_about(key)
    })
}

fn nothing_about(key: &AccountKey) -> Upload {
    Upload {
        generation: key.generation,
        public: key.public.clone(),
        root: None,
        devices: Vec::new(),
        membership: None,
    }
}

fn my_message(key: &AccountKey, account: &OwnAccount<'_>, me: &ThisDevice<'_>) -> Result<Vec<u8>> {
    let id = hex::decode(me.id)
        .ok()
        .and_then(|id| <[u8; 16]>::try_from(id).ok())
        .ok_or_else(|| Error::InvalidInput("not a device id".into()))?;
    membership_message(account.account_id, key.generation, &key.public, &id)
}

/// The words must be those of our address: signed with others, the key would be nobody's.
fn require_our_phrase(mnemonic: &str, account: &OwnAccount<'_>) -> Result<()> {
    let public = recovery::recovery_public_key(mnemonic)?;
    if account.address.is_some() && account.address == public.get(..32) {
        Ok(())
    } else {
        Err(Error::InvalidInput(
            "the phrase is not this account's".into(),
        ))
    }
}
