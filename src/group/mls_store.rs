//! Device-level MLS store: one long-lived OpenMLS storage per device.
//!
//! OpenMLS persists *everything* through the provider's `StorageProvider`
//! during every operation: group state, ratchet secrets, and — critically —
//! the private init/encryption keys of generated KeyPackages (keyed by the
//! package's hash reference, written by `KeyPackageBuilder::build`). A Welcome
//! can only be decrypted by the storage that generated the KeyPackage it
//! addresses, so per-group throwaway providers (the previous `MlsGroup`
//! wrapper) could create groups but never join one.
//!
//! `MlsStore` therefore owns ONE `OpenMlsRustCrypto` provider for the device:
//!   - `generate_key_package()` writes private material into it,
//!   - `join_from_welcome()` finds that material in it,
//!   - every group is loaded from it by group id (`MlsGroup::load`),
//!   - `export_cfe()` / `import_cfe()` snapshot the whole storage as a
//!     versioned CFE blob (`CfeMlsStoreV1`, msg_type 0x44) that the host app
//!     persists in its secure store, exactly like the other key-state blobs.
//!
//! The Ed25519 signer is NOT part of the blob — it is the device identity
//! key, owned by the platform key store, and is passed back in on import.

use std::collections::{BTreeMap, HashMap};

use openmls::credentials::BasicCredential;
use openmls::group::{StagedCommit, StagedWelcome};
use openmls::prelude::tls_codec::Deserialize;
use openmls::prelude::{
    Ciphersuite, CredentialWithKey, GroupId, KeyPackage, KeyPackageBuilder, KeyPackageBundle,
    MlsGroup as OpenMlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig, MlsMessageBodyIn,
    MlsMessageIn, MlsMessageOut, OpenMlsCrypto, OpenMlsProvider, ProtocolMessage, ProtocolVersion,
    Sender, Welcome,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::signatures::Signer;
use openmls_traits::storage::StorageProvider;
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha256};

use crate::cfe::{self, CfeMessageType, CfeMlsOwnCommitV1, CfeMlsStoreEntryV1, CfeMlsStoreV1};
use crate::group::consent::{self, Consent, InviteAcceptance, InvitedDevice};
use crate::group::mls_error::MlsError;

pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

/// What `SubmitCommit` takes to add members: one commit for those already in the group, one
/// Welcome for all the new ones.
pub struct MemberAddition {
    pub commit: Vec<u8>,
    pub welcome: Vec<u8>,
    /// `AddedDevice.key_package_ref`, in the order the devices were given.
    pub key_package_refs: Vec<Vec<u8>>,
}

pub struct MlsStore {
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    /// Working copies of loaded groups. OpenMLS writes every mutation through
    /// the provider storage, so these are caches, not the source of truth.
    groups: HashMap<Vec<u8>, OpenMlsGroup>,
    /// Hash of the commit each group waits for an answer on. An entry lives exactly as long as
    /// the group's pending commit.
    own_commits: BTreeMap<Vec<u8>, Vec<u8>>,
}

/// Load a group from storage into the working cache (no-op if cached).
/// Free-standing so callers can split-borrow `provider`/`signer` alongside.
fn load_group<'a>(
    provider: &OpenMlsRustCrypto,
    groups: &'a mut HashMap<Vec<u8>, OpenMlsGroup>,
    group_id: &[u8],
) -> Result<&'a mut OpenMlsGroup, MlsError> {
    if !groups.contains_key(group_id) {
        let gid = GroupId::from_slice(group_id);
        let group = OpenMlsGroup::load(provider.storage(), &gid)
            .map_err(|e| MlsError::SerializationError(format!("load group: {e:?}")))?
            .ok_or(MlsError::NotAMember)?;
        groups.insert(group_id.to_vec(), group);
    }
    Ok(groups.get_mut(group_id).expect("just inserted"))
}

/// The group whose own commit, made from `epoch`, waits for an answer.
fn pending_group<'a>(
    provider: &OpenMlsRustCrypto,
    groups: &'a mut HashMap<Vec<u8>, OpenMlsGroup>,
    group_id: &[u8],
    epoch: u64,
) -> Result<&'a mut OpenMlsGroup, MlsError> {
    let group = load_group(provider, groups, group_id)?;
    if group.pending_commit().is_none() || group.epoch().as_u64() != epoch {
        return Err(MlsError::CommitError(format!(
            "no commit of ours waits in epoch {epoch}"
        )));
    }
    Ok(group)
}

impl MlsStore {
    // ── Lifecycle ──────────────────────────────────────────────────────

    /// A fresh store bound to the device's Ed25519 identity keypair.
    pub fn new(signer_private_key: Vec<u8>, signer_public_key: Vec<u8>) -> Self {
        Self {
            provider: OpenMlsRustCrypto::default(),
            signer: SignatureKeyPair::from_raw(
                CIPHERSUITE.signature_algorithm(),
                signer_private_key,
                signer_public_key,
            ),
            groups: HashMap::new(),
            own_commits: BTreeMap::new(),
        }
    }

    fn credential(&self) -> CredentialWithKey {
        let pub_key = self.signer.to_public_vec();
        CredentialWithKey {
            credential: BasicCredential::new(pub_key.clone()).into(),
            signature_key: openmls::prelude::SignaturePublicKey::from(pub_key),
        }
    }

    // ── Key packages ───────────────────────────────────────────────────

    /// Generate a KeyPackage for publishing to the server (PublishKeyPackage).
    /// The private init/encryption keys are written into this store — the
    /// caller MUST persist the exported CFE blob before uploading the package,
    /// or an inviter's Welcome will reference keys we no longer hold.
    pub fn generate_key_package(&self) -> Result<Vec<u8>, MlsError> {
        self.build_key_package(KeyPackage::builder())
    }

    /// Accept an invite: a KeyPackage for this group and this invite only, and the signature the
    /// server asks for. Persist the exported blob before sending the answer.
    ///
    /// An invite has no term of its own; an answer has the KeyPackage's, 84 days. A later Add is
    /// refused and the person is asked again.
    pub fn accept_invite(
        &self,
        group_id: &[u8],
        invite_id: &[u8],
    ) -> Result<InviteAcceptance, MlsError> {
        let consent = Consent::new(group_id, invite_id)?;
        let key_package = self.build_key_package(
            KeyPackage::builder()
                .leaf_node_capabilities(consent::capabilities())
                .key_package_extensions(consent.extensions()?),
        )?;
        let consent_signature = self
            .signer
            .sign(&consent.server_message(&consent::key_package_ref(&key_package)))
            .map_err(|e| MlsError::CryptoError(format!("consent signature: {e:?}")))?;
        Ok(InviteAcceptance {
            key_package,
            consent_signature,
        })
    }

    fn build_key_package(&self, builder: KeyPackageBuilder) -> Result<Vec<u8>, MlsError> {
        let bundle = builder
            .build(CIPHERSUITE, &self.provider, &self.signer, self.credential())
            .map_err(|e| MlsError::CryptoError(format!("key package: {e}")))?;

        MlsMessageOut::from(bundle.key_package().clone())
            .to_bytes()
            .map_err(|e| MlsError::SerializationError(format!("key package encode: {e}")))
    }

    // ── Group lifecycle ────────────────────────────────────────────────

    /// Create a new group with this device as the sole member. Returns the
    /// group id (used as the handle for every other group operation): the 16 bytes of a UUID,
    /// which is what the server knows the group by.
    pub fn create_group(&mut self) -> Result<Vec<u8>, MlsError> {
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .build();

        let group_id = crate::uuid::random().to_vec();
        let group = OpenMlsGroup::new_with_group_id(
            &self.provider,
            &self.signer,
            &config,
            GroupId::from_slice(&group_id),
            self.credential(),
        )
        .map_err(|e| MlsError::CryptoError(format!("create group: {e}")))?;

        self.groups.insert(group_id.clone(), group);
        Ok(group_id)
    }

    /// Join a group from a Welcome message. The KeyPackage the Welcome addresses must have been
    /// made by THIS store, for an invite to the very group the Welcome leads into: whoever holds
    /// the KeyPackage can write a Welcome, and it must not open another door. Returns the joined
    /// group's id.
    pub fn join_from_welcome(&mut self, welcome_bytes: &[u8]) -> Result<Vec<u8>, MlsError> {
        let config = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .build();

        let message = MlsMessageIn::tls_deserialize_exact(welcome_bytes)
            .map_err(|e| MlsError::WelcomeError(format!("deserialize welcome: {e}")))?;

        let welcome = match message.extract() {
            openmls::prelude::MlsMessageBodyIn::Welcome(w) => w,
            _ => return Err(MlsError::WelcomeError("not a Welcome message".into())),
        };

        // Read before staging: staging spends the KeyPackage.
        let consent = self.consent_given_for(&welcome)?;

        // The tree's leaves are not checked for age (RFC 9420, 7.3 leaves it open for a received
        // tree): a member who has never committed keeps the leaf they joined with, and after its
        // 84 days nobody new could join the group they are in.
        //
        // A state of this group we still hold is replaced: a device removed while it was offline
        // is never shown the commit that removed it (the server gives nothing older than the one
        // that let it in), and it has just agreed to this group again.
        let staged = StagedWelcome::build_from_welcome(&self.provider, &config, welcome)
            .and_then(|join| join.skip_lifetime_validation().replace_old_group().build())
            .map_err(|e| MlsError::WelcomeError(format!("stage join: {e}")))?;

        if !consent.is_for_group(staged.group_context().group_id().as_slice()) {
            return Err(MlsError::NoConsent(
                "the welcome leads into another group".into(),
            ));
        }
        for member in staged.members() {
            consent::check_credential(&member.credential, &member.signature_key)?;
        }

        let group = staged
            .into_group(&self.provider)
            .map_err(|e| MlsError::WelcomeError(format!("join group: {e}")))?;

        let group_id = group.group_id().as_slice().to_vec();
        self.own_commits.remove(&group_id);
        self.groups.insert(group_id.clone(), group);
        Ok(group_id)
    }

    /// What this device agreed to when it made the KeyPackage a Welcome is addressed to.
    fn consent_given_for(&self, welcome: &Welcome) -> Result<Consent, MlsError> {
        for secret in welcome.secrets() {
            let ours: Option<KeyPackageBundle> = self
                .provider
                .storage()
                .key_package(&secret.new_member())
                .map_err(|e| MlsError::SerializationError(format!("load key package: {e:?}")))?;
            if let Some(bundle) = ours {
                return Consent::in_key_package(bundle.key_package());
            }
        }
        Err(MlsError::WelcomeError(
            "addressed to no key package of ours".into(),
        ))
    }

    // ── Messages ───────────────────────────────────────────────────────

    pub fn encrypt(&mut self, group_id: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, MlsError> {
        let group = load_group(&self.provider, &mut self.groups, group_id)?;
        group
            .create_message(&self.provider, &self.signer, plaintext)
            .map_err(|e| MlsError::EncryptionError(format!("encrypt: {e}")))?
            .to_bytes()
            .map_err(|e| MlsError::SerializationError(format!("message encode: {e}")))
    }

    pub fn decrypt(&mut self, group_id: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, MlsError> {
        let proto = parse_protocol_message(ciphertext)
            .map_err(|e| MlsError::EncryptionError(format!("deserialize: {e}")))?;

        let group = load_group(&self.provider, &mut self.groups, group_id)?;
        let processed = group
            .process_message(&self.provider, proto)
            .map_err(|e| MlsError::EncryptionError(format!("process: {e}")))?;

        match processed.into_content() {
            openmls::prelude::ProcessedMessageContent::ApplicationMessage(app_msg) => {
                Ok(app_msg.into_bytes())
            }
            _ => Err(MlsError::EncryptionError("unexpected message type".into())),
        }
    }

    // ── Members ────────────────────────────────────────────────────────

    /// Add the devices that accepted an invite, in one commit. Each KeyPackage has to name this
    /// group and the invite its person was sent.
    ///
    /// The commit is **not** applied: this device stays in the epoch it is in until the server
    /// has answered. Persist, submit it with `epoch()`, then `confirm_commit` or, on a refusal,
    /// `discard_commit`; after a refusal the same answers are added again, on the newer epoch.
    pub fn add_members(
        &mut self,
        group_id: &[u8],
        devices: &[InvitedDevice],
    ) -> Result<MemberAddition, MlsError> {
        let mut key_packages = Vec::with_capacity(devices.len());
        for device in devices {
            key_packages.push(self.accepted_key_package(group_id, device)?);
        }

        let group = load_group(&self.provider, &mut self.groups, group_id)?;
        if group.pending_commit().is_some() {
            return Err(MlsError::CommitPending);
        }
        let (commit, welcome, _group_info) = group
            .add_members(&self.provider, &self.signer, &key_packages)
            .map_err(|e| MlsError::CryptoError(format!("add members: {e}")))?;

        Ok(MemberAddition {
            commit: self.remember_own_commit(group_id, commit)?,
            welcome: welcome
                .to_bytes()
                .map_err(|e| MlsError::SerializationError(format!("welcome encode: {e}")))?,
            key_package_refs: devices
                .iter()
                .map(|d| consent::key_package_ref(&d.key_package))
                .collect(),
        })
    }

    /// The KeyPackage of an answer, once everything it claims is checked: it came through another
    /// person's client, so nothing in it is taken on trust.
    fn accepted_key_package(
        &self,
        group_id: &[u8],
        device: &InvitedDevice,
    ) -> Result<KeyPackage, MlsError> {
        let kp_msg = MlsMessageIn::tls_deserialize_exact(&device.key_package)
            .map_err(|e| MlsError::CryptoError(format!("kp deserialize: {e}")))?;
        let MlsMessageBodyIn::KeyPackage(key_package_in) = kp_msg.extract() else {
            return Err(MlsError::CryptoError("not a KeyPackage".into()));
        };
        // Validate instead of converting straight through: `MlsMessageIn::into_keypackage`
        // and the `From<KeyPackageIn> for KeyPackage` impl behind it are both
        // `#[cfg(test-utils)]` and skip every check — KeyPackage and LeafNode signatures,
        // protocol version, init-key ≠ encryption-key, extension support, lifetime.
        let key_package = key_package_in
            .validate(self.provider.crypto(), ProtocolVersion::Mls10)
            .map_err(|e| MlsError::CryptoError(format!("kp validate: {e}")))?;

        let asked = Consent::new(group_id, &device.invite_id)?;
        if Consent::in_key_package(&key_package)? != asked {
            return Err(MlsError::NoConsent(
                "the key package answers another invite".into(),
            ));
        }

        let leaf = key_package.leaf_node();
        let key = leaf.signature_key().as_slice();
        consent::check_credential(leaf.credential(), key)?;
        // The server refuses the whole commit over one bad signature; better to know here.
        let message = asked.server_message(&consent::key_package_ref(&device.key_package));
        self.provider
            .crypto()
            .verify_signature(
                CIPHERSUITE.signature_algorithm(),
                &message,
                key,
                &device.consent_signature,
            )
            .map_err(|_| MlsError::NoConsent("the consent signature does not match".into()))?;
        Ok(key_package)
    }

    /// Remove a member by leaf index. Not applied until the server has answered, as with
    /// `add_members`.
    pub fn remove_member(&mut self, group_id: &[u8], leaf_index: u32) -> Result<Vec<u8>, MlsError> {
        let leaf = openmls::prelude::LeafNodeIndex::new(leaf_index);
        let group = load_group(&self.provider, &mut self.groups, group_id)?;
        if group.pending_commit().is_some() {
            return Err(MlsError::CommitPending);
        }
        let (commit, _, _) = group
            .remove_members(&self.provider, &self.signer, &[leaf])
            .map_err(|e| MlsError::CryptoError(format!("remove: {e}")))?;
        self.remember_own_commit(group_id, commit)
    }

    // ── The server's answer to our commit ──────────────────────────────

    /// The server took the commit made from `epoch`: move to the next one.
    pub fn confirm_commit(&mut self, group_id: &[u8], epoch: u64) -> Result<(), MlsError> {
        pending_group(&self.provider, &mut self.groups, group_id, epoch)?
            .merge_pending_commit(&self.provider)
            .map_err(|e| MlsError::CommitError(format!("merge own: {e}")))?;
        self.own_commits.remove(group_id);
        Ok(())
    }

    /// The server refused the commit made from `epoch`: forget it, stay in `epoch`.
    ///
    /// Only on a refusal. With no answer, fetch the group's commits first: if ours is among them
    /// the server took it, and `process_commit` applies it.
    pub fn discard_commit(&mut self, group_id: &[u8], epoch: u64) -> Result<(), MlsError> {
        pending_group(&self.provider, &mut self.groups, group_id, epoch)?
            .clear_pending_commit(self.provider.storage())
            .map_err(|e| MlsError::CommitError(format!("discard own: {e}")))?;
        self.own_commits.remove(group_id);
        Ok(())
    }

    /// OpenMLS cannot open a commit of its own when the server hands it back, so its hash is kept
    /// to know it by.
    fn remember_own_commit(
        &mut self,
        group_id: &[u8],
        commit: MlsMessageOut,
    ) -> Result<Vec<u8>, MlsError> {
        let commit = commit
            .to_bytes()
            .map_err(|e| MlsError::SerializationError(format!("commit encode: {e}")))?;
        self.own_commits
            .insert(group_id.to_vec(), commit_hash(&commit));
        Ok(commit)
    }

    /// Propose leaving. The returned message must be broadcast; another
    /// member's commit actually removes us.
    pub fn leave_group(&mut self, group_id: &[u8]) -> Result<Vec<u8>, MlsError> {
        let group = load_group(&self.provider, &mut self.groups, group_id)?;
        group
            .leave_group(&self.provider, &self.signer)
            .map_err(|e| MlsError::CryptoError(format!("leave: {e}")))?
            .to_bytes()
            .map_err(|e| MlsError::SerializationError(format!("leave commit: {e}")))
    }

    pub fn member_count(&mut self, group_id: &[u8]) -> Result<u32, MlsError> {
        Ok(load_group(&self.provider, &mut self.groups, group_id)?
            .members()
            .count() as u32)
    }

    pub fn epoch(&mut self, group_id: &[u8]) -> Result<u64, MlsError> {
        Ok(load_group(&self.provider, &mut self.groups, group_id)?
            .epoch()
            .as_u64())
    }

    // ── Commits the server hands out ───────────────────────────────────

    /// Apply the next commit of the group, as the server ordered them.
    ///
    /// Another member's commit replaces ours if one was waiting: the server took theirs. Our own,
    /// handed back because its answer was lost, is applied as if confirmed. A commit that adds
    /// somebody who did not agree to this group is refused, and this device stays where it is.
    pub fn process_commit(&mut self, group_id: &[u8], commit_bytes: &[u8]) -> Result<(), MlsError> {
        let proto = parse_protocol_message(commit_bytes)
            .map_err(|e| MlsError::CommitError(format!("deserialize: {e}")))?;

        let group = load_group(&self.provider, &mut self.groups, group_id)?;
        if self.own_commits.get(group_id) == Some(&commit_hash(commit_bytes)) {
            group
                .merge_pending_commit(&self.provider)
                .map_err(|e| MlsError::CommitError(format!("merge own: {e}")))?;
            self.own_commits.remove(group_id);
            return Ok(());
        }
        let processed = group
            .process_message(&self.provider, proto)
            .map_err(|e| MlsError::CommitError(format!("process: {e}")))?;
        let sender = processed.sender().clone();

        match processed.into_content() {
            openmls::prelude::ProcessedMessageContent::StagedCommitMessage(staged) => {
                check_commit(group, &sender, &staged)?;
                group
                    .merge_staged_commit(&self.provider, *staged)
                    .map_err(|e| MlsError::CommitError(format!("merge: {e}")))?;
                self.own_commits.remove(group_id);
                Ok(())
            }
            _ => Err(MlsError::CommitError("not a commit".into())),
        }
    }

    // ── Persistence (CFE) ──────────────────────────────────────────────

    /// Snapshot the entire MLS storage (all groups + key package private
    /// material) as a CFE blob. Call after every mutating operation and
    /// persist in the platform secure store.
    pub fn export_cfe(&self) -> Result<Vec<u8>, MlsError> {
        let values = self
            .provider
            .storage()
            .values
            .read()
            .map_err(|_| MlsError::SerializationError("storage lock poisoned".into()))?;

        let mut entries: Vec<CfeMlsStoreEntryV1> = values
            .iter()
            .map(|(k, v)| CfeMlsStoreEntryV1 {
                key: ByteBuf::from(k.clone()),
                value: crate::crypto::SecretBytes::from(v.clone()),
            })
            .collect();
        entries.sort_by(|a, b| a.key.cmp(&b.key));

        let payload = CfeMlsStoreV1 {
            version: 1,
            entries,
            own_commits: self
                .own_commits
                .iter()
                .map(|(group_id, hash)| CfeMlsOwnCommitV1 {
                    group_id: ByteBuf::from(group_id.clone()),
                    commit_hash: ByteBuf::from(hash.clone()),
                })
                .collect(),
        };
        cfe::encode(CfeMessageType::MlsStore, &payload)
            .map_err(|e| MlsError::SerializationError(format!("cfe encode: {e}")))
    }

    /// Restore a store from a CFE blob + the device Ed25519 identity keypair
    /// (the signer is never part of the blob). Groups load lazily by id.
    pub fn import_cfe(
        data: &[u8],
        signer_private_key: Vec<u8>,
        signer_public_key: Vec<u8>,
    ) -> Result<Self, MlsError> {
        let payload: CfeMlsStoreV1 = cfe::decode_as(data, CfeMessageType::MlsStore)
            .map_err(|e| MlsError::SerializationError(format!("cfe decode: {e}")))?;
        if payload.version != 1 {
            return Err(MlsError::SerializationError(format!(
                "mls store version {} is not supported (this core reads 1)",
                payload.version
            )));
        }

        let mut store = Self::new(signer_private_key, signer_public_key);
        store.own_commits = payload
            .own_commits
            .into_iter()
            .map(|c| (c.group_id.into_vec(), c.commit_hash.into_vec()))
            .collect();
        {
            let mut values = store
                .provider
                .storage()
                .values
                .write()
                .map_err(|_| MlsError::SerializationError("storage lock poisoned".into()))?;
            for entry in payload.entries {
                values.insert(entry.key.into_vec(), entry.value.into_vec());
            }
        }
        Ok(store)
    }
}

fn commit_hash(commit: &[u8]) -> Vec<u8> {
    Sha256::digest(commit).to_vec()
}

/// What MLS leaves to the application in somebody else's commit: who comes in, and that nobody
/// changes into somebody else.
fn check_commit(
    group: &OpenMlsGroup,
    sender: &Sender,
    staged: &StagedCommit,
) -> Result<(), MlsError> {
    // An external commit brings its author in without an Add, so without an invite.
    let Sender::Member(author) = sender else {
        return Err(MlsError::NoConsent("a join without an invite".into()));
    };

    for add in staged.add_proposals() {
        let key_package = add.add_proposal().key_package();
        let leaf = key_package.leaf_node();
        consent::check_credential(leaf.credential(), leaf.signature_key().as_slice())?;
        if !Consent::in_key_package(key_package)?.is_for_group(group.group_id().as_slice()) {
            return Err(MlsError::NoConsent(
                "the added device agreed to another group".into(),
            ));
        }
    }

    // A commit renews its author's leaf. The key it signs with is the device: with another key
    // the seat would pass to a device nobody invited.
    if let Some(leaf) = staged.update_path_leaf_node() {
        let key = leaf.signature_key().as_slice();
        consent::check_credential(leaf.credential(), key)?;
        if group
            .member_at(*author)
            .is_none_or(|m| m.signature_key != key)
        {
            return Err(MlsError::NoConsent(
                "a member's seat passes to another key".into(),
            ));
        }
    }
    Ok(())
}

fn parse_protocol_message(bytes: &[u8]) -> Result<ProtocolMessage, String> {
    let message = MlsMessageIn::tls_deserialize_exact(bytes).map_err(|e| e.to_string())?;
    message
        .try_into_protocol_message()
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod server_order_tests;

#[cfg(test)]
mod tests {
    use super::*;

    const INVITE: [u8; 16] = [7; 16];

    /// Accepts an invite to `group_id`; the answer as the inviter hands it on.
    fn answer(store: &MlsStore, group_id: &[u8]) -> Vec<InvitedDevice> {
        let accepted = store.accept_invite(group_id, &INVITE).expect("accept");
        vec![InvitedDevice {
            invite_id: INVITE.to_vec(),
            key_package: accepted.key_package,
            consent_signature: accepted.consent_signature,
        }]
    }

    fn make_store() -> MlsStore {
        let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).expect("keygen");
        MlsStore::new(signer.private().to_vec(), signer.to_public_vec())
    }

    /// Full two-party flow: Alice creates a group, Bob accepts her invite,
    /// she adds Bob, Bob joins from the Welcome, messages flow both
    /// ways. This is the flow the old per-group-provider wrapper could not
    /// support (join always failed: fresh storage had no KP private keys).
    #[test]
    fn test_create_add_join_message_roundtrip() {
        let mut alice = make_store();
        let mut bob = make_store();

        let group_id = alice.create_group().expect("create");
        let bob_answer = answer(&bob, &group_id);
        assert_eq!(alice.member_count(&group_id).expect("count"), 1);
        assert_eq!(alice.epoch(&group_id).expect("epoch"), 0);

        let addition = alice.add_members(&group_id, &bob_answer).expect("add bob");
        // The commit waits for the server: the inviter's epoch must not advance.
        assert_eq!(alice.epoch(&group_id).expect("epoch"), 0);
        assert_eq!(alice.member_count(&group_id).expect("count"), 1);
        alice.confirm_commit(&group_id, 0).expect("confirm");
        assert_eq!(alice.epoch(&group_id).expect("epoch"), 1);
        assert_eq!(alice.member_count(&group_id).expect("count"), 2);

        let bob_group_id = bob.join_from_welcome(&addition.welcome).expect("join");
        assert_eq!(bob_group_id, group_id);
        assert_eq!(bob.member_count(&group_id).expect("count"), 2);
        assert_eq!(bob.epoch(&group_id).expect("epoch"), 1);

        let ct = alice.encrypt(&group_id, b"hello bob").expect("encrypt");
        assert_eq!(bob.decrypt(&group_id, &ct).expect("decrypt"), b"hello bob");

        let ct = bob.encrypt(&group_id, b"hello alice").expect("encrypt");
        assert_eq!(
            alice.decrypt(&group_id, &ct).expect("decrypt"),
            b"hello alice"
        );
    }

    /// The store must survive a CFE export/import round-trip mid-ratchet:
    /// restored stores decrypt new messages and keep committing.
    #[test]
    fn test_store_survives_cfe_roundtrip() {
        let alice_signer =
            SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).expect("keygen");
        let bob_signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).expect("keygen");
        let mut alice = MlsStore::new(
            alice_signer.private().to_vec(),
            alice_signer.to_public_vec(),
        );
        let bob = MlsStore::new(bob_signer.private().to_vec(), bob_signer.to_public_vec());

        let group_id = alice.create_group().expect("create");
        let bob_answer = answer(&bob, &group_id);

        // Bob persists after accepting (the private init key
        // must survive until the Welcome arrives — possibly days later).
        let bob_blob = bob.export_cfe().expect("bob export");
        let mut bob = MlsStore::import_cfe(
            &bob_blob,
            bob_signer.private().to_vec(),
            bob_signer.to_public_vec(),
        )
        .expect("bob import");

        let addition = alice.add_members(&group_id, &bob_answer).expect("add bob");
        alice.confirm_commit(&group_id, 0).expect("confirm");
        bob.join_from_welcome(&addition.welcome).expect("join");

        let ct = alice
            .encrypt(&group_id, b"before restart")
            .expect("encrypt");
        assert_eq!(
            bob.decrypt(&group_id, &ct).expect("decrypt"),
            b"before restart"
        );

        // Both sides "restart".
        let alice_blob = alice.export_cfe().expect("alice export");
        let bob_blob = bob.export_cfe().expect("bob export");
        let mut alice = MlsStore::import_cfe(
            &alice_blob,
            alice_signer.private().to_vec(),
            alice_signer.to_public_vec(),
        )
        .expect("alice import");
        let mut bob = MlsStore::import_cfe(
            &bob_blob,
            bob_signer.private().to_vec(),
            bob_signer.to_public_vec(),
        )
        .expect("bob import");

        assert_eq!(alice.member_count(&group_id).expect("count"), 2);
        assert_eq!(bob.member_count(&group_id).expect("count"), 2);
        assert_eq!(alice.epoch(&group_id).expect("epoch"), 1);

        // Ratchet continuity in both directions after restore.
        let ct = alice.encrypt(&group_id, b"after restart").expect("encrypt");
        assert_eq!(
            bob.decrypt(&group_id, &ct).expect("decrypt"),
            b"after restart"
        );
        let ct = bob.encrypt(&group_id, b"ack").expect("encrypt");
        assert_eq!(alice.decrypt(&group_id, &ct).expect("decrypt"), b"ack");

        // Restored stores can still commit: add a third member.
        let mut carol = make_store();
        let carol_answer = answer(&carol, &group_id);
        let addition = alice
            .add_members(&group_id, &carol_answer)
            .expect("add carol");
        alice.confirm_commit(&group_id, 1).expect("confirm");
        assert_eq!(alice.member_count(&group_id).expect("count"), 3);
        bob.process_commit(&group_id, &addition.commit)
            .expect("bob merges");
        carol.join_from_welcome(&addition.welcome).expect("join");

        let ct = carol.encrypt(&group_id, b"hi all").expect("encrypt");
        assert_eq!(alice.decrypt(&group_id, &ct).expect("decrypt"), b"hi all");
        assert_eq!(bob.decrypt(&group_id, &ct).expect("decrypt"), b"hi all");
    }

    #[test]
    fn a_store_written_by_a_later_layout_is_refused_not_misread() {
        let later = cfe::encode(
            CfeMessageType::MlsStore,
            &CfeMlsStoreV1 {
                version: 2,
                entries: vec![],
                own_commits: vec![],
            },
        )
        .expect("encode");
        assert!(MlsStore::import_cfe(&later, vec![0u8; 32], vec![0u8; 32]).is_err());
    }

    #[test]
    fn test_import_rejects_garbage_and_wrong_type() {
        assert!(MlsStore::import_cfe(b"not a cfe blob", vec![0u8; 32], vec![0u8; 32]).is_err());

        // A valid CFE envelope of a different msg_type must be rejected.
        let other = cfe::encode(
            CfeMessageType::Generic,
            &CfeMlsStoreV1 {
                version: 1,
                entries: vec![],
                own_commits: vec![],
            },
        )
        .expect("encode");
        assert!(MlsStore::import_cfe(&other, vec![0u8; 32], vec![0u8; 32]).is_err());
    }

    #[test]
    fn test_unknown_group_id_is_not_a_member() {
        let mut store = make_store();
        let err = store.epoch(b"no-such-group").expect_err("must fail");
        assert!(matches!(err, MlsError::NotAMember));
    }
}
