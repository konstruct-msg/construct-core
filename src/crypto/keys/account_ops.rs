//! What this device does with the account's key: [`Keyring`], signed for with the hybrid key.

use super::KeyManager;
use crate::cfe::CfeError;
use crate::crypto::account_key::code::account_code;
use crate::crypto::account_key::held::{Keyring, NotTaken, OwnAccount, Step, ThisDevice, Upload};
use crate::crypto::{CryptoProvider, Error, Result, SecretBytes};

/// A device without a hybrid key takes no part: the account key could not sign it.
fn hybrid(private: &Option<SecretBytes>) -> Result<&SecretBytes> {
    private
        .as_ref()
        .ok_or_else(|| Error::KeyNotHeld("hybrid signature key".into()))
}

impl<P: CryptoProvider> KeyManager<P> {
    pub(crate) fn export_account_keyring_cfe(&self) -> std::result::Result<Vec<u8>, CfeError> {
        self.account_keyring.export_cfe()
    }

    pub(crate) fn import_account_keyring_cfe(&mut self, data: &[u8]) -> Result<()> {
        self.account_keyring = Keyring::import_cfe(data)?;
        Ok(())
    }

    pub(crate) fn account_key_step(&mut self, account: &OwnAccount<'_>) -> Result<Step> {
        let me = ThisDevice {
            id: &self.device_id(),
            hybrid: hybrid(&self.hybrid_sig_priv)?,
        };
        self.account_keyring.step(account, &me)
    }

    pub(crate) fn take_account_key(
        &mut self,
        account: &OwnAccount<'_>,
        from: &str,
        body: &[u8],
    ) -> std::result::Result<Option<Vec<u8>>, NotTaken> {
        self.account_keyring.take(account, from, body)
    }

    /// See `code::account_code`: of the key held here.
    pub(crate) fn account_code(&self, account_id: &str) -> Option<String> {
        account_code(account_id, &self.account_keyring.held()?.offered())
    }

    pub(crate) fn answer_account_key_request(
        &self,
        account: &OwnAccount<'_>,
        to: &str,
        wanted: &[u8],
    ) -> Option<Vec<u8>> {
        self.account_keyring.answer(account, to, wanted)
    }

    pub(crate) fn replace_account_key(
        &mut self,
        mnemonic: &str,
        account: &OwnAccount<'_>,
        stay: &[&str],
    ) -> Result<Upload> {
        let me = ThisDevice {
            id: &self.device_id(),
            hybrid: hybrid(&self.hybrid_sig_priv)?,
        };
        self.account_keyring.replace(mnemonic, account, stay, &me)
    }

    pub(crate) fn sign_account_key_with_phrase(
        &self,
        mnemonic: &str,
        account: &OwnAccount<'_>,
    ) -> Result<Option<Upload>> {
        self.account_keyring.root(mnemonic, account)
    }
}
