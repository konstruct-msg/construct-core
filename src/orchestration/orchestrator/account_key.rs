//! The account's key on this device, and what a contact's key says about their devices.
//!
//! The platform hands over what the server lists for the account; which of its devices this one
//! believes to begin with is answered here, from the pins it keeps.

use super::Orchestrator;
use crate::cfe::CfeError;
use crate::crypto::account_key::held::{NotTaken, OwnAccount, Step, Upload};
use crate::crypto::account_key::trust::{
    Contact, Judgement, OfferedKey, OfferedMember, PeerTrust, judge_contact,
};
use crate::crypto::device_certificate::{OfferedDevice, TrustedDevice};
use crate::crypto::{Error, Result};
use crate::history::pins::Pins;
use crate::history::trust;

/// Our account as the server lists it now, and what the platform keeps about it.
#[derive(Clone, Copy, Debug)]
pub struct OwnListing<'a> {
    pub account_id: &'a str,
    /// See `OwnAccount::address`.
    pub address: Option<&'a [u8]>,
    pub key: Option<OfferedKey<'a>>,
    pub devices: &'a [OfferedMember<'a>],
    pub pins: &'a Pins,
}

/// What the server gives for a contact's account, and what the platform keeps about them.
#[derive(Clone, Copy, Debug)]
pub struct ContactListing<'a> {
    pub account_id: &'a str,
    /// See `Contact::address`.
    pub address: Option<&'a [u8]>,
    pub key: Option<OfferedKey<'a>>,
    pub devices: &'a [OfferedMember<'a>],
    /// The devices of the account the platform has a verdict for.
    pub trusted: &'a [String],
    pub known: &'a PeerTrust,
}

impl<'a> OwnListing<'a> {
    fn account<'b>(&self, trusted: &'b [TrustedDevice]) -> OwnAccount<'b>
    where
        'a: 'b,
    {
        OwnAccount {
            account_id: self.account_id,
            address: self.address,
            key: self.key,
            devices: self.devices,
            trusted,
        }
    }
}

impl Orchestrator {
    fn trusted_own(&self, listing: &OwnListing<'_>) -> Result<Vec<TrustedDevice>> {
        let devices: Vec<OfferedDevice<'_>> = listing.devices.iter().map(|m| m.device).collect();
        trust::named(self, &devices, listing.pins)
            .map_err(|_| Error::KeyNotHeld("hybrid signature key".into()))
    }

    /// The keyring to save. Before anything a step or a replacement gave is sent.
    pub fn export_account_keyring_cfe(&self) -> std::result::Result<Vec<u8>, CfeError> {
        self.lifecycle.keys().export_account_keyring_cfe()
    }

    pub fn import_account_keyring_cfe(&mut self, data: &[u8]) -> Result<()> {
        self.lifecycle.keys_mut().import_account_keyring_cfe(data)
    }

    /// See `Keyring::step`.
    pub fn account_key_step(&mut self, listing: &OwnListing<'_>) -> Result<Step> {
        let trusted = self.trusted_own(listing)?;
        self.lifecycle
            .keys_mut()
            .account_key_step(&listing.account(&trusted))
    }

    /// See `Keyring::take`.
    pub fn take_account_key(
        &mut self,
        listing: &OwnListing<'_>,
        from: &str,
        body: &[u8],
    ) -> std::result::Result<Option<Vec<u8>>, NotTaken> {
        let trusted = self.trusted_own(listing).map_err(|_| NotTaken::Unproven)?;
        self.lifecycle
            .keys_mut()
            .take_account_key(&listing.account(&trusted), from, body)
    }

    /// See `Keyring::answer`.
    pub fn answer_account_key_request(
        &self,
        listing: &OwnListing<'_>,
        to: &str,
        wanted: &[u8],
    ) -> Option<Vec<u8>> {
        let trusted = self.trusted_own(listing).ok()?;
        self.lifecycle
            .keys()
            .answer_account_key_request(&listing.account(&trusted), to, wanted)
    }

    /// See `Keyring::replace`.
    pub fn replace_account_key(
        &mut self,
        mnemonic: &str,
        listing: &OwnListing<'_>,
        stay: &[&str],
    ) -> Result<Upload> {
        let trusted = self.trusted_own(listing)?;
        self.lifecycle
            .keys_mut()
            .replace_account_key(mnemonic, &listing.account(&trusted), stay)
    }

    /// See `Keyring::root`.
    pub fn sign_account_key_with_phrase(
        &self,
        mnemonic: &str,
        listing: &OwnListing<'_>,
    ) -> Result<Option<Upload>> {
        self.lifecycle
            .keys()
            .sign_account_key_with_phrase(mnemonic, &listing.account(&[]))
    }

    /// The code of the key this device holds, never of what the server says it is.
    pub fn own_account_code(&self, account_id: &str) -> Option<String> {
        self.lifecycle.keys().account_code(account_id)
    }

    /// See `judge_contact`. Each device the platform trusts is held to the hybrid key pinned for it
    /// here, as in `judge_peer_devices`.
    pub fn judge_contact_account(&self, listing: &ContactListing<'_>) -> Judgement {
        judge_contact(
            &Contact {
                account_id: listing.account_id,
                address: listing.address,
                trusted: &self.trusted_devices(listing.trusted),
                known: listing.known,
            },
            listing.key.as_ref(),
            listing.devices,
        )
    }
}
