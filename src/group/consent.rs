//! A person's consent to be put into one group, on one invite.
//!
//! It is written twice, for two readers. The **members** find it in the KeyPackage, as an
//! extension the device's own key signs: an Add carries the KeyPackage, so every member checks it
//! without asking the server. The **server** never sees that KeyPackage (a commit travels
//! encrypted), so it gets a signature over the same two ids and the KeyPackage's hash.
//!
//! construct-docs/decisions/a-group-invite-travels-in-the-chat.md

use openmls::credentials::BasicCredential;
use openmls::prelude::{
    Capabilities, Credential, CredentialType, Extension, ExtensionType, Extensions, KeyPackage,
    UnknownExtension,
};
use sha2::{Digest, Sha256};

use crate::group::mls_error::MlsError;
use crate::group::mls_store::CIPHERSUITE;

/// In the range RFC 9420 (17.3) leaves for private use, 0xF000–0xFFFF. The content is fixed:
/// 16 bytes of group id, 16 bytes of invite id. Another content is another number.
pub(super) const CONSENT_EXTENSION: u16 = 0xF463;

const ID_LEN: usize = 16;

/// What a device answers an invite with. Both halves go to the inviter, in the private chat.
pub struct InviteAcceptance {
    pub key_package: Vec<u8>,
    /// For the server (`AddedDevice.consent_signature`).
    pub consent_signature: Vec<u8>,
}

/// A device that accepted, as the inviter hands it to `add_members`.
pub struct InvitedDevice {
    /// The invite this person was sent, from the inviter's own record and not from the answer.
    pub invite_id: Vec<u8>,
    pub key_package: Vec<u8>,
    pub consent_signature: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Consent {
    group_id: [u8; ID_LEN],
    invite_id: [u8; ID_LEN],
}

impl Consent {
    pub(super) fn new(group_id: &[u8], invite_id: &[u8]) -> Result<Self, MlsError> {
        Ok(Self {
            group_id: id(group_id, "group id")?,
            invite_id: id(invite_id, "invite id")?,
        })
    }

    /// The consent a KeyPackage carries. The caller has checked the KeyPackage's signature.
    pub(super) fn in_key_package(key_package: &KeyPackage) -> Result<Self, MlsError> {
        let content = key_package
            .extensions()
            .iter()
            .find_map(|e| match e {
                Extension::Unknown(CONSENT_EXTENSION, UnknownExtension(content)) => Some(content),
                _ => None,
            })
            .ok_or_else(|| MlsError::NoConsent("the key package names no group".into()))?;
        if content.len() != 2 * ID_LEN {
            return Err(MlsError::NoConsent("the consent is malformed".into()));
        }
        Self::new(&content[..ID_LEN], &content[ID_LEN..])
    }

    pub(super) fn is_for_group(&self, group_id: &[u8]) -> bool {
        self.group_id == group_id
    }

    pub(super) fn extensions(&self) -> Result<Extensions<KeyPackage>, MlsError> {
        let content = [self.group_id, self.invite_id].concat();
        Extensions::single(Extension::Unknown(
            CONSENT_EXTENSION,
            UnknownExtension(content),
        ))
        .map_err(|e| MlsError::CryptoError(format!("consent extension: {e}")))
    }

    /// What the device signs for the server, which rebuilds the same line
    /// (`construct-server`, `CONSTRUCT_GROUP_CONSENT`). No time in it: the KeyPackage it names is
    /// used once and expires by itself.
    pub(super) fn server_message(&self, key_package_ref: &[u8]) -> Vec<u8> {
        format!(
            "CONSTRUCT_GROUP_CONSENT:{}:{}:{}",
            crate::uuid::to_text(&self.group_id),
            crate::uuid::to_text(&self.invite_id),
            hex::encode(key_package_ref)
        )
        .into_bytes()
    }
}

/// A leaf that may carry the consent extension has to say it knows it (RFC 9420, 10.1), and with
/// it everything else it uses: since openmls 0.10 a list that is not given is empty.
pub(super) fn capabilities() -> Capabilities {
    Capabilities::new(
        None,
        Some(&[CIPHERSUITE]),
        Some(&[ExtensionType::Unknown(CONSENT_EXTENSION)]),
        None,
        Some(&[CredentialType::Basic]),
    )
}

/// The name the server knows a KeyPackage by: SHA-256 of its bytes as they are sent. Not the
/// `KeyPackageRef` of MLS.
pub(super) fn key_package_ref(key_package: &[u8]) -> Vec<u8> {
    Sha256::digest(key_package).to_vec()
}

/// A leaf's credential is the key it signs with. MLS leaves this check to the application
/// (RFC 9420, 5.3.1); without it a KeyPackage could show one device's name over another's key.
pub(super) fn check_credential(credential: &Credential, key: &[u8]) -> Result<(), MlsError> {
    let named = BasicCredential::try_from(credential.clone())
        .map_err(|e| MlsError::CryptoError(format!("credential: {e}")))?;
    if named.identity() == key {
        Ok(())
    } else {
        Err(MlsError::CryptoError(
            "the credential names another key".into(),
        ))
    }
}

fn id(bytes: &[u8], what: &str) -> Result<[u8; ID_LEN], MlsError> {
    bytes
        .try_into()
        .map_err(|_| MlsError::NoConsent(format!("the {what} is not 16 bytes")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The line construct-server's test checks against: both sides build it on their own.
    #[test]
    fn the_server_message_is_the_one_the_server_rebuilds() {
        let mut group = [0u8; 16];
        group[0] = 0x0a;
        group[6] = 0x40;
        group[8] = 0x80;
        group[15] = 1;
        let mut invite = group;
        invite[0] = 0x0b;
        invite[15] = 2;
        let consent = Consent::new(&group, &invite).expect("ids");
        assert_eq!(
            String::from_utf8(consent.server_message(&[0xAB, 0x01])).expect("text"),
            "CONSTRUCT_GROUP_CONSENT:0a000000-0000-4000-8000-000000000001:\
             0b000000-0000-4000-8000-000000000002:ab01"
        );
    }

    #[test]
    fn an_id_that_is_not_sixteen_bytes_is_refused() {
        assert!(Consent::new(&[1; 16], &[1; 15]).is_err());
        assert!(Consent::new(&[1; 17], &[1; 16]).is_err());
    }
}
