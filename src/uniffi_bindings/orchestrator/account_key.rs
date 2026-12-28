use super::super::account_key::{
    AccountKeyRefused, AccountKeyReplacement, AccountKeyStep, AccountKeyTaken, AccountKeyUpload,
    ContactAccountListing, ContactJudgement, OfferedAccountDevice, OfferedAccountKey,
    OwnAccountListing, keep_known, read_known,
};
use super::super::error::{CryptoError, operation_failed, serialization_failed};

use super::OrchestratorCore;
use crate::history::pins::Pins;
use crate::orchestration::Orchestrator;
use crate::orchestration::orchestrator::account_key::{ContactListing, OwnListing};

/// `f` with the listing as the core reads it.
fn read<T>(account: &OwnAccountListing, f: impl FnOnce(&OwnListing<'_>) -> T) -> T {
    let devices: Vec<_> = account
        .devices
        .iter()
        .map(OfferedAccountDevice::view)
        .collect();
    f(&OwnListing {
        account_id: &account.account_id,
        address: account.address.as_deref(),
        key: account.key.as_ref().map(OfferedAccountKey::view),
        devices: &devices,
        pins: &Pins::read(account.pins.as_deref()),
    })
}

fn keyring(orch: &Orchestrator) -> Result<Vec<u8>, CryptoError> {
    orch.export_account_keyring_cfe()
        .map_err(|e| serialization_failed("account keyring", e))
}

impl OrchestratorCore {
    pub fn import_account_keyring(&self, keyring: Vec<u8>) -> Result<(), CryptoError> {
        let mut orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.import_account_keyring_cfe(&keyring)
            .map_err(operation_failed)
    }

    pub fn account_key_step(
        &self,
        account: OwnAccountListing,
    ) -> Result<AccountKeyStep, CryptoError> {
        let mut orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let step =
            read(&account, |listing| orch.account_key_step(listing)).map_err(operation_failed)?;
        Ok(AccountKeyStep::new(step, keyring(&orch)?))
    }

    pub fn take_account_key(
        &self,
        account: OwnAccountListing,
        from_device_id: String,
        body: Vec<u8>,
    ) -> Result<AccountKeyTaken, AccountKeyRefused> {
        let mut orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let address = read(&account, |listing| {
            orch.take_account_key(listing, &from_device_id, &body)
        })?;
        Ok(AccountKeyTaken {
            keyring: keyring(&orch).map_err(|_| AccountKeyRefused::NotKept)?,
            address,
        })
    }

    pub fn answer_account_key_request(
        &self,
        account: OwnAccountListing,
        to_device_id: String,
        request: Vec<u8>,
    ) -> Option<Vec<u8>> {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        read(&account, |listing| {
            orch.answer_account_key_request(listing, &to_device_id, &request)
        })
    }

    pub fn replace_account_key(
        &self,
        account: OwnAccountListing,
        mnemonic: String,
        staying_device_ids: Vec<String>,
    ) -> Result<AccountKeyReplacement, CryptoError> {
        let mnemonic = zeroize::Zeroizing::new(mnemonic);
        let stay: Vec<&str> = staying_device_ids.iter().map(String::as_str).collect();
        let mut orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let upload = read(&account, |listing| {
            orch.replace_account_key(&mnemonic, listing, &stay)
        })
        .map_err(operation_failed)?;
        Ok(AccountKeyReplacement {
            keyring: keyring(&orch)?,
            upload: upload.into(),
        })
    }

    pub fn sign_account_key_with_phrase(
        &self,
        account: OwnAccountListing,
        mnemonic: String,
    ) -> Result<Option<AccountKeyUpload>, CryptoError> {
        let mnemonic = zeroize::Zeroizing::new(mnemonic);
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        read(&account, |listing| {
            orch.sign_account_key_with_phrase(&mnemonic, listing)
        })
        .map(|upload| upload.map(Into::into))
        .map_err(operation_failed)
    }

    pub fn own_account_code(&self, account_id: String) -> Option<String> {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.own_account_code(&account_id)
    }

    pub fn judge_contact_account(
        &self,
        contact: ContactAccountListing,
    ) -> Result<ContactJudgement, CryptoError> {
        let known = read_known(contact.known.as_deref())?;
        let devices: Vec<_> = contact
            .devices
            .iter()
            .map(OfferedAccountDevice::view)
            .collect();
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let judgement = orch.judge_contact_account(&ContactListing {
            account_id: &contact.account_id,
            address: contact.address.as_deref(),
            key: contact.key.as_ref().map(OfferedAccountKey::view),
            devices: &devices,
            trusted: &contact.trusted_device_ids,
            known: &known,
        });
        let known = keep_known(&judgement.trust)?;
        Ok(ContactJudgement::new(judgement, known))
    }
}
