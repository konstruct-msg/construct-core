//! OpenMLS's state as records of `construct-store`
//! (`decisions/mls-state-is-kept-by-record.md`).
//!
//! What an operation changes is gathered here and written when the operation succeeds, in one
//! transaction. Until then a read sees the change and the disk does not: an operation that fails
//! leaves nothing behind.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use construct_store::MlsRecordKey;
use openmls::prelude::{GroupId as OpenMlsGroupId, OpenMlsProvider};
use openmls_rust_crypto::RustCrypto;
use openmls_traits::storage::{CURRENT_VERSION, StorageProvider, traits};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_bytes::ByteBuf;
use zeroize::Zeroizing;

use crate::cfe::{self, CfeMessageType};
use crate::group::mls_error::MlsError;
use crate::store_handle::StoreHandle;

/// What a record is. The number is on disk: a kind is never renumbered, a number never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Kind {
    KeyPackage = 1,
    Psk = 2,
    EncryptionKeyPair = 3,
    SignatureKeyPair = 4,
    /// Part: epoch and leaf.
    EpochKeyPairs = 5,
    Tree = 6,
    GroupContext = 7,
    InterimTranscriptHash = 8,
    ConfirmationTag = 9,
    JoinConfig = 10,
    /// A list.
    OwnLeafNodes = 11,
    GroupState = 12,
    /// Part: the proposal's reference.
    Proposal = 13,
    /// The references of the waiting proposals, in the order they came.
    ProposalOrder = 14,
    OwnLeafIndex = 15,
    EpochSecrets = 16,
    ResumptionPsks = 17,
    MessageSecrets = 18,
    /// Ours and not OpenMLS's: SHA-256 of the commit this device sent and has no answer on.
    OwnCommit = 19,
}

#[derive(Debug, thiserror::Error)]
pub(super) enum RecordError {
    #[error("store: {0}")]
    Store(String),
    #[error("record: {0}")]
    Codec(String),
}

impl From<cfe::CfeError> for RecordError {
    fn from(e: cfe::CfeError) -> Self {
        Self::Codec(e.to_string())
    }
}

type Result<T> = std::result::Result<T, RecordError>;
type Value = Zeroizing<Vec<u8>>;

pub(super) struct Records {
    store: Arc<StoreHandle>,
    /// `None`: deleted.
    changed: Mutex<BTreeMap<MlsRecordKey, Option<Value>>>,
}

/// OpenMLS's three dependencies, for one device.
pub(super) struct Provider {
    crypto: RustCrypto,
    records: Records,
}

impl Provider {
    pub(super) fn new(store: Arc<StoreHandle>) -> Self {
        Self {
            crypto: RustCrypto::default(),
            records: Records {
                store,
                changed: Mutex::default(),
            },
        }
    }

    /// Run one operation and write what it changed: when this returns `Ok` it is on the disk, when
    /// it returns an error nothing of it is.
    pub(super) fn keep<T>(
        &self,
        operation: impl FnOnce(&Self) -> std::result::Result<T, MlsError>,
    ) -> std::result::Result<T, MlsError> {
        // Not only after a failure: a panic, caught at the FFI, comes back here too.
        self.records.changed().clear();
        let done = operation(self);
        let changed = std::mem::take(&mut *self.records.changed());
        let done = done?;
        self.records
            .write(changed.into_iter().collect())
            .map_err(|e| MlsError::StoreUnavailable(e.to_string()))?;
        Ok(done)
    }
}

impl OpenMlsProvider for Provider {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = Records;

    fn storage(&self) -> &Records {
        &self.records
    }
    fn crypto(&self) -> &RustCrypto {
        &self.crypto
    }
    fn rand(&self) -> &RustCrypto {
        &self.crypto
    }
}

impl Records {
    fn changed(&self) -> MutexGuard<'_, BTreeMap<MlsRecordKey, Option<Value>>> {
        self.changed.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[cfg(test)]
    pub(super) fn kept_in(&self) -> Arc<StoreHandle> {
        self.store.clone()
    }

    /// Every record the disk has for these groups.
    #[cfg(test)]
    pub(super) fn all(&self, groups: &[&[u8]]) -> Vec<(MlsRecordKey, Value)> {
        let mut all = vec![];
        for (group_id, kind) in groups
            .iter()
            .flat_map(|g| (1..=u8::MAX).map(move |k| (g, k)))
        {
            let parts = self.store.with(|s| s.mls_record_parts(group_id, kind));
            for part in parts.expect("parts") {
                let key = MlsRecordKey {
                    group_id: group_id.to_vec(),
                    kind,
                    part,
                };
                let value = self.store.with(|s| s.mls_record(&key)).expect("read");
                all.push((key, value.expect("just listed")));
            }
        }
        all
    }

    fn write(&self, changes: Vec<(MlsRecordKey, Option<Value>)>) -> Result<()> {
        #[cfg(test)]
        if !changes.is_empty() && crate::store_handle::DISK_IS_FULL.get() {
            return Err(RecordError::Store("full".into()));
        }
        let changes: Vec<_> = changes
            .into_iter()
            .map(|(k, v)| (k, v.map(Bytes)))
            .collect();
        self.store
            .with(|s| s.write_mls_records(&changes))
            .map_err(RecordError::Store)
    }

    fn put<T: Serialize + ?Sized>(&self, key: MlsRecordKey, value: &T) -> Result<()> {
        let value = Zeroizing::new(cfe::encode_foreign(CfeMessageType::MlsRecord, value)?);
        self.changed().insert(key, Some(value));
        Ok(())
    }

    fn get<T: DeserializeOwned>(&self, key: &MlsRecordKey) -> Result<Option<T>> {
        let decode = |value: &Value| cfe::decode_as(value, CfeMessageType::MlsRecord);
        if let Some(changed) = self.changed().get(key) {
            return Ok(changed.as_ref().map(decode).transpose()?);
        }
        let kept = self
            .store
            .with(|s| s.mls_record(key))
            .map_err(RecordError::Store)?;
        Ok(kept.as_ref().map(decode).transpose()?)
    }

    fn delete(&self, key: MlsRecordKey) -> Result<()> {
        self.changed().insert(key, None);
        Ok(())
    }

    // ── The commit of ours that waits ──────────────────────────────────

    pub(super) fn own_commit(&self, group_id: &[u8]) -> Result<Option<Vec<u8>>> {
        let hash: Option<ByteBuf> = self.get(&own_commit(group_id))?;
        Ok(hash.map(ByteBuf::into_vec))
    }

    pub(super) fn put_own_commit(&self, group_id: &[u8], hash: &[u8]) -> Result<()> {
        self.put(own_commit(group_id), serde_bytes::Bytes::new(hash))
    }

    pub(super) fn delete_own_commit(&self, group_id: &[u8]) -> Result<()> {
        self.delete(own_commit(group_id))
    }
}

/// Lets the store borrow the bytes of a value that is wiped when dropped.
struct Bytes(Value);

impl AsRef<[u8]> for Bytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

fn own_commit(group_id: &[u8]) -> MlsRecordKey {
    MlsRecordKey {
        group_id: group_id.to_vec(),
        kind: Kind::OwnCommit as u8,
        part: vec![],
    }
}

/// A name as OpenMLS gives it, as bytes.
fn name(name: &impl Serialize) -> Result<Vec<u8>> {
    cfe::foreign_bytes(name).map_err(RecordError::from)
}

/// The group's own 16 bytes, out of the type the trait hides them in.
fn group(group_id: &impl Serialize) -> Result<Vec<u8>> {
    let id: OpenMlsGroupId = rmp_serde::from_slice(&name(group_id)?)
        .map_err(|e| RecordError::Codec(format!("group id: {e}")))?;
    Ok(id.as_slice().to_vec())
}

fn of_group(group_id: &impl Serialize, kind: Kind) -> Result<MlsRecordKey> {
    Ok(MlsRecordKey {
        group_id: group(group_id)?,
        kind: kind as u8,
        part: vec![],
    })
}

fn part_of_group(
    group_id: &impl Serialize,
    kind: Kind,
    part: &impl Serialize,
) -> Result<MlsRecordKey> {
    Ok(MlsRecordKey {
        part: name(part)?,
        ..of_group(group_id, kind)?
    })
}

fn of_no_group(kind: Kind, part: &impl Serialize) -> Result<MlsRecordKey> {
    Ok(MlsRecordKey {
        group_id: vec![],
        kind: kind as u8,
        part: name(part)?,
    })
}

/// A record a group has one of: written, read, deleted.
macro_rules! one_a_group {
    ($($kind:ident: $entity:ident, $write:ident, $read:ident, $delete:ident;)*) => {$(
        fn $write<G: traits::GroupId<CURRENT_VERSION>, V: traits::$entity<CURRENT_VERSION>>(
            &self,
            group_id: &G,
            value: &V,
        ) -> Result<()> {
            self.put(of_group(group_id, Kind::$kind)?, value)
        }

        fn $read<G: traits::GroupId<CURRENT_VERSION>, V: traits::$entity<CURRENT_VERSION>>(
            &self,
            group_id: &G,
        ) -> Result<Option<V>> {
            self.get(&of_group(group_id, Kind::$kind)?)
        }

        fn $delete<G: traits::GroupId<CURRENT_VERSION>>(&self, group_id: &G) -> Result<()> {
            self.delete(of_group(group_id, Kind::$kind)?)
        }
    )*};
}

/// A record of no group, under a name of its own.
macro_rules! one_a_name {
    ($($kind:ident: $key:ident, $entity:ident, $write:ident, $delete:ident;)*) => {$(
        fn $write<K: traits::$key<CURRENT_VERSION>, V: traits::$entity<CURRENT_VERSION>>(
            &self,
            key: &K,
            value: &V,
        ) -> Result<()> {
            self.put(of_no_group(Kind::$kind, key)?, value)
        }

        fn $delete<K: traits::$key<CURRENT_VERSION>>(&self, key: &K) -> Result<()> {
            self.delete(of_no_group(Kind::$kind, key)?)
        }
    )*};
}

impl StorageProvider<CURRENT_VERSION> for Records {
    type Error = RecordError;

    one_a_group! {
        Tree: TreeSync, write_tree, tree, delete_tree;
        GroupContext: GroupContext, write_context, group_context, delete_context;
        InterimTranscriptHash: InterimTranscriptHash,
            write_interim_transcript_hash, interim_transcript_hash, delete_interim_transcript_hash;
        ConfirmationTag: ConfirmationTag,
            write_confirmation_tag, confirmation_tag, delete_confirmation_tag;
        JoinConfig: MlsGroupJoinConfig,
            write_mls_join_config, mls_group_join_config, delete_group_config;
        OwnLeafIndex: LeafNodeIndex,
            write_own_leaf_index, own_leaf_index, delete_own_leaf_index;
        EpochSecrets: GroupEpochSecrets,
            write_group_epoch_secrets, group_epoch_secrets, delete_group_epoch_secrets;
        ResumptionPsks: ResumptionPskStore,
            write_resumption_psk_store, resumption_psk_store, delete_all_resumption_psk_secrets;
        MessageSecrets: MessageSecrets,
            write_message_secrets, message_secrets, delete_message_secrets;
    }

    one_a_name! {
        KeyPackage: HashReference, KeyPackage, write_key_package, delete_key_package;
        Psk: PskId, PskBundle, write_psk, delete_psk;
        EncryptionKeyPair: EncryptionKey, HpkeKeyPair,
            write_encryption_key_pair, delete_encryption_key_pair;
        SignatureKeyPair: SignaturePublicKey, SignatureKeyPair,
            write_signature_key_pair, delete_signature_key_pair;
    }

    fn key_package<
        K: traits::HashReference<CURRENT_VERSION>,
        V: traits::KeyPackage<CURRENT_VERSION>,
    >(
        &self,
        hash_ref: &K,
    ) -> Result<Option<V>> {
        self.get(&of_no_group(Kind::KeyPackage, hash_ref)?)
    }

    fn psk<V: traits::PskBundle<CURRENT_VERSION>, K: traits::PskId<CURRENT_VERSION>>(
        &self,
        psk_id: &K,
    ) -> Result<Option<V>> {
        self.get(&of_no_group(Kind::Psk, psk_id)?)
    }

    fn encryption_key_pair<
        V: traits::HpkeKeyPair<CURRENT_VERSION>,
        K: traits::EncryptionKey<CURRENT_VERSION>,
    >(
        &self,
        public_key: &K,
    ) -> Result<Option<V>> {
        self.get(&of_no_group(Kind::EncryptionKeyPair, public_key)?)
    }

    fn signature_key_pair<
        K: traits::SignaturePublicKey<CURRENT_VERSION>,
        V: traits::SignatureKeyPair<CURRENT_VERSION>,
    >(
        &self,
        public_key: &K,
    ) -> Result<Option<V>> {
        self.get(&of_no_group(Kind::SignatureKeyPair, public_key)?)
    }

    // The trait names the state first here, unlike everywhere else.
    fn group_state<S: traits::GroupState<CURRENT_VERSION>, G: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &G,
    ) -> Result<Option<S>> {
        self.get(&of_group(group_id, Kind::GroupState)?)
    }

    fn write_group_state<
        S: traits::GroupState<CURRENT_VERSION>,
        G: traits::GroupId<CURRENT_VERSION>,
    >(
        &self,
        group_id: &G,
        group_state: &S,
    ) -> Result<()> {
        self.put(of_group(group_id, Kind::GroupState)?, group_state)
    }

    fn delete_group_state<G: traits::GroupId<CURRENT_VERSION>>(&self, group_id: &G) -> Result<()> {
        self.delete(of_group(group_id, Kind::GroupState)?)
    }

    // ── The key pairs of an epoch ──────────────────────────────────────

    fn write_encryption_epoch_key_pairs<
        G: traits::GroupId<CURRENT_VERSION>,
        E: traits::EpochKey<CURRENT_VERSION>,
        P: traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        group_id: &G,
        epoch: &E,
        leaf_index: u32,
        key_pairs: &[P],
    ) -> Result<()> {
        let key = part_of_group(group_id, Kind::EpochKeyPairs, &(epoch, leaf_index))?;
        self.put(key, key_pairs)
    }

    fn encryption_epoch_key_pairs<
        G: traits::GroupId<CURRENT_VERSION>,
        E: traits::EpochKey<CURRENT_VERSION>,
        P: traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        group_id: &G,
        epoch: &E,
        leaf_index: u32,
    ) -> Result<Vec<P>> {
        let key = part_of_group(group_id, Kind::EpochKeyPairs, &(epoch, leaf_index))?;
        Ok(self.get(&key)?.unwrap_or_default())
    }

    fn delete_encryption_epoch_key_pairs<
        G: traits::GroupId<CURRENT_VERSION>,
        E: traits::EpochKey<CURRENT_VERSION>,
    >(
        &self,
        group_id: &G,
        epoch: &E,
        leaf_index: u32,
    ) -> Result<()> {
        self.delete(part_of_group(
            group_id,
            Kind::EpochKeyPairs,
            &(epoch, leaf_index),
        )?)
    }

    fn delete_all_encryption_epoch_key_pairs<G: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &G,
    ) -> Result<()> {
        let of = of_group(group_id, Kind::EpochKeyPairs)?;
        let kept = self
            .store
            .with(|s| s.mls_record_parts(&of.group_id, of.kind))
            .map_err(RecordError::Store)?;
        let mut changed = self.changed();
        for (key, value) in changed.iter_mut() {
            if key.group_id == of.group_id && key.kind == of.kind {
                *value = None;
            }
        }
        for part in kept {
            changed.insert(MlsRecordKey { part, ..of.clone() }, None);
        }
        Ok(())
    }

    // ── Waiting proposals ──────────────────────────────────────────────

    fn queue_proposal<
        G: traits::GroupId<CURRENT_VERSION>,
        R: traits::ProposalRef<CURRENT_VERSION>,
        P: traits::QueuedProposal<CURRENT_VERSION>,
    >(
        &self,
        group_id: &G,
        proposal_ref: &R,
        proposal: &P,
    ) -> Result<()> {
        let key = part_of_group(group_id, Kind::Proposal, proposal_ref)?;
        let order = of_group(group_id, Kind::ProposalOrder)?;
        let mut refs: Vec<ByteBuf> = self.get(&order)?.unwrap_or_default();
        refs.push(ByteBuf::from(key.part.clone()));
        self.put(key, proposal)?;
        self.put(order, &refs)
    }

    fn queued_proposal_refs<
        G: traits::GroupId<CURRENT_VERSION>,
        R: traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &G,
    ) -> Result<Vec<R>> {
        let refs: Vec<ByteBuf> = self
            .get(&of_group(group_id, Kind::ProposalOrder)?)?
            .unwrap_or_default();
        refs.iter()
            .map(|r| {
                rmp_serde::from_slice(r)
                    .map_err(|e| RecordError::Codec(format!("proposal reference: {e}")))
            })
            .collect()
    }

    fn queued_proposals<
        G: traits::GroupId<CURRENT_VERSION>,
        R: traits::ProposalRef<CURRENT_VERSION>,
        P: traits::QueuedProposal<CURRENT_VERSION>,
    >(
        &self,
        group_id: &G,
    ) -> Result<Vec<(R, P)>> {
        let refs: Vec<R> = self.queued_proposal_refs(group_id)?;
        refs.into_iter()
            .map(|r| {
                let proposal = self
                    .get(&part_of_group(group_id, Kind::Proposal, &r)?)?
                    .ok_or_else(|| RecordError::Codec("a proposal is missing".into()))?;
                Ok((r, proposal))
            })
            .collect()
    }

    fn remove_proposal<
        G: traits::GroupId<CURRENT_VERSION>,
        R: traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &G,
        proposal_ref: &R,
    ) -> Result<()> {
        let key = part_of_group(group_id, Kind::Proposal, proposal_ref)?;
        let order = of_group(group_id, Kind::ProposalOrder)?;
        let mut refs: Vec<ByteBuf> = self.get(&order)?.unwrap_or_default();
        refs.retain(|r| r.as_slice() != key.part);
        self.delete(key)?;
        self.put(order, &refs)
    }

    fn clear_proposal_queue<
        G: traits::GroupId<CURRENT_VERSION>,
        R: traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &G,
    ) -> Result<()> {
        let order = of_group(group_id, Kind::ProposalOrder)?;
        let refs: Vec<ByteBuf> = self.get(&order)?.unwrap_or_default();
        for r in refs {
            self.delete(MlsRecordKey {
                kind: Kind::Proposal as u8,
                part: r.into_vec(),
                ..order.clone()
            })?;
        }
        self.delete(order)
    }

    // ── Leaves of ours that were proposed ──────────────────────────────

    fn own_leaf_nodes<G: traits::GroupId<CURRENT_VERSION>, L: traits::LeafNode<CURRENT_VERSION>>(
        &self,
        group_id: &G,
    ) -> Result<Vec<L>> {
        let leaves: Vec<ByteBuf> = self
            .get(&of_group(group_id, Kind::OwnLeafNodes)?)?
            .unwrap_or_default();
        leaves
            .iter()
            .map(|l| {
                rmp_serde::from_slice(l).map_err(|e| RecordError::Codec(format!("own leaf: {e}")))
            })
            .collect()
    }

    fn append_own_leaf_node<
        G: traits::GroupId<CURRENT_VERSION>,
        L: traits::LeafNode<CURRENT_VERSION>,
    >(
        &self,
        group_id: &G,
        leaf_node: &L,
    ) -> Result<()> {
        let key = of_group(group_id, Kind::OwnLeafNodes)?;
        let mut leaves: Vec<ByteBuf> = self.get(&key)?.unwrap_or_default();
        leaves.push(ByteBuf::from(name(leaf_node)?));
        self.put(key, &leaves)
    }

    fn delete_own_leaf_nodes<G: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &G,
    ) -> Result<()> {
        self.delete(of_group(group_id, Kind::OwnLeafNodes)?)
    }
}
