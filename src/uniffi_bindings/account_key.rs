//! The account's key as it crosses the FFI: what the server lists, and what comes of it.

use super::device::{OfferedPeerDevice, PeerDeviceVerdict};
use super::error::{CryptoError, operation_failed, serialization_failed};
use crate::crypto::account_key::code::account_code;
use crate::crypto::account_key::held::{self, NotTaken, Step, Upload};
use crate::crypto::account_key::trust::{
    self, Judgement, OfferedKey, OfferedMember, PeerTrust, Root,
};

/// The phrase over an account key. UDL `dictionary AccountKeyRoot`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountKeyRoot {
    pub recovery_public: Vec<u8>,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfferedAccountKey {
    pub generation: u32,
    pub public_key: Vec<u8>,
    pub root: Option<AccountKeyRoot>,
}

impl OfferedAccountKey {
    pub(super) fn view(&self) -> OfferedKey<'_> {
        OfferedKey {
            generation: self.generation,
            public: &self.public_key,
            root: self.root.as_ref().map(|root| Root {
                recovery_public: &root.recovery_public,
                signature: &root.signature,
            }),
        }
    }
}

pub struct OfferedAccountDevice {
    pub device: OfferedPeerDevice,
    pub signed_by_account: Option<Vec<u8>>,
    pub signs_account: Option<Vec<u8>>,
}

impl OfferedAccountDevice {
    pub(super) fn view(&self) -> OfferedMember<'_> {
        OfferedMember {
            device: self.device.view(),
            signed_by_account: self.signed_by_account.as_deref(),
            signs_account: self.signs_account.as_deref(),
        }
    }
}

pub struct OwnAccountListing {
    pub account_id: String,
    pub address: Option<Vec<u8>>,
    pub key: Option<OfferedAccountKey>,
    pub devices: Vec<OfferedAccountDevice>,
    pub pins: Option<Vec<u8>>,
}

pub struct ContactAccountListing {
    pub account_id: String,
    pub address: Option<Vec<u8>>,
    pub key: Option<OfferedAccountKey>,
    pub devices: Vec<OfferedAccountDevice>,
    pub trusted_device_ids: Vec<String>,
    pub known: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountKeyStanding {
    Held,
    Made,
    Waiting,
    NeedsCheck,
    Disputed,
    NotListed,
}

impl From<held::Standing> for AccountKeyStanding {
    fn from(standing: held::Standing) -> Self {
        use held::Standing as S;
        match standing {
            S::Held => Self::Held,
            S::Made => Self::Made,
            S::Waiting => Self::Waiting,
            S::NeedsCheck => Self::NeedsCheck,
            S::Disputed => Self::Disputed,
            S::NotListed => Self::NotListed,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountKeySignature {
    pub device_id: String,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountKeyUpload {
    pub generation: u32,
    pub public_key: Vec<u8>,
    pub root: Option<AccountKeyRoot>,
    pub devices: Vec<AccountKeySignature>,
    pub membership: Option<Vec<u8>>,
}

impl From<Upload> for AccountKeyUpload {
    fn from(upload: Upload) -> Self {
        Self {
            generation: upload.generation,
            public_key: upload.public,
            root: upload
                .root
                .map(|(recovery_public, signature)| AccountKeyRoot {
                    recovery_public,
                    signature,
                }),
            devices: upload
                .devices
                .into_iter()
                .map(|(device_id, signature)| AccountKeySignature {
                    device_id,
                    signature,
                })
                .collect(),
            membership: upload.membership,
        }
    }
}

pub struct AccountKeyStep {
    pub standing: AccountKeyStanding,
    pub keyring: Vec<u8>,
    pub upload: Option<AccountKeyUpload>,
    pub ask: Vec<String>,
    pub request: Option<Vec<u8>>,
    pub unknown: Vec<String>,
    pub outdated: Vec<String>,
}

impl AccountKeyStep {
    pub(super) fn new(step: Step, keyring: Vec<u8>) -> Self {
        Self {
            standing: step.standing.into(),
            keyring,
            upload: step.upload.map(Into::into),
            ask: step.ask,
            request: step.wanted.map(Into::into),
            unknown: step.unknown,
            outdated: step.outdated,
        }
    }
}

pub struct AccountKeyTaken {
    pub keyring: Vec<u8>,
    pub address: Option<Vec<u8>>,
}

pub struct AccountKeyReplacement {
    pub keyring: Vec<u8>,
    pub upload: AccountKeyUpload,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AccountKeyRefused {
    #[error("malformed")]
    Malformed,
    #[error("not_the_accounts")]
    NotTheAccounts,
    #[error("unproven")]
    Unproven,
    #[error("not_kept")]
    NotKept,
}

impl From<NotTaken> for AccountKeyRefused {
    fn from(why: NotTaken) -> Self {
        match why {
            NotTaken::Malformed => Self::Malformed,
            NotTaken::NotTheAccounts => Self::NotTheAccounts,
            NotTaken::Unproven => Self::Unproven,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountKeyVerdict {
    Held,
    FirstOfAccount,
    VouchedByDevice { by: String },
    VouchedByPhrase,
    Restored,
    Unproven,
    Replaced,
    Outdated,
    Malformed,
}

impl From<trust::KeyVerdict> for AccountKeyVerdict {
    fn from(verdict: trust::KeyVerdict) -> Self {
        use trust::KeyVerdict as V;
        match verdict {
            V::Held => Self::Held,
            V::FirstOfAccount => Self::FirstOfAccount,
            V::VouchedByDevice { by } => Self::VouchedByDevice { by },
            V::VouchedByPhrase => Self::VouchedByPhrase,
            V::Restored => Self::Restored,
            V::Unproven => Self::Unproven,
            V::Replaced => Self::Replaced,
            V::Outdated => Self::Outdated,
            V::Malformed => Self::Malformed,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContactAlarm {
    Device { device_id: String },
    AccountKey,
}

pub struct ContactJudgement {
    pub key: Option<AccountKeyVerdict>,
    pub devices: Vec<PeerDeviceVerdict>,
    pub alarms: Vec<ContactAlarm>,
    pub known: Vec<u8>,
}

impl ContactJudgement {
    pub(super) fn new(judgement: Judgement, known: Vec<u8>) -> Self {
        Self {
            key: judgement.key.map(Into::into),
            devices: judgement.devices.into_iter().map(Into::into).collect(),
            alarms: judgement
                .alarms
                .into_iter()
                .map(|alarm| match alarm {
                    trust::Alarm::Device { device_id } => ContactAlarm::Device { device_id },
                    trust::Alarm::AccountKey => ContactAlarm::AccountKey,
                })
                .collect(),
            known,
        }
    }
}

pub(super) fn read_known(kept: Option<&[u8]>) -> Result<PeerTrust, CryptoError> {
    kept.map_or(Ok(PeerTrust::default()), PeerTrust::import_cfe)
        .map_err(|e| serialization_failed("contact account trust", e))
}

pub(super) fn keep_known(trust: &PeerTrust) -> Result<Vec<u8>, CryptoError> {
    trust
        .export_cfe()
        .map_err(|e| serialization_failed("contact account trust", e))
}

pub fn contact_account_code(account_id: String, key: OfferedAccountKey) -> Option<String> {
    account_code(&account_id, &key.view())
}

pub fn take_checked_contact_key(
    known: Option<Vec<u8>>,
    account_id: String,
    key: OfferedAccountKey,
    code: String,
) -> Result<Vec<u8>, CryptoError> {
    let checked = read_known(known.as_deref())?
        .check(&account_id, &key.view(), &code)
        .ok_or_else(|| operation_failed("the code is of another key"))?;
    keep_known(&checked)
}
