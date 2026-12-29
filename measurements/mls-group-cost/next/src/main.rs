//! The same steps on openmls 0.10, classical or post-quantum.

#[path = "../../shared/engine.rs"]
mod engine;
#[path = "../../shared/run.rs"]
mod run;

use std::collections::HashMap;

use construct_core::cfe::{self, CfeMessageType, CfeMlsStoreEntryV1, CfeMlsStoreV1};
use construct_core::crypto::SecretBytes;
use engine::{Answer, Engine, key_pair};
use openmls::prelude::tls_codec::Deserialize;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use serde_bytes::ByteBuf;

fn main() {
    match std::env::var("SUITE").as_deref() {
        Ok("hybrid") => run::main::<Next<HYBRID>>("next-0.10-hybrid"),
        Ok("classical") => run::main::<Next<CLASSICAL>>("next-0.10-classical"),
        other => panic!("SUITE is classical or hybrid, not {other:?}"),
    }
}

pub const CLASSICAL: u16 = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519 as u16;
pub const HYBRID: u16 = Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519 as u16;

pub struct Next<const SUITE: u16> {
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    key: ed25519_dalek::SigningKey,
    groups: HashMap<Vec<u8>, MlsGroup>,
}

impl<const SUITE: u16> Next<SUITE> {
    fn suite() -> Ciphersuite {
        match SUITE {
            HYBRID => Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519,
            _ => Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
        }
    }
    fn with_key(key: ed25519_dalek::SigningKey) -> Self {
        let (private, public) = key_pair(&key);
        Self {
            provider: OpenMlsRustCrypto::default(),
            signer: SignatureKeyPair::from_raw(SignatureScheme::ED25519, private, public),
            key,
            groups: HashMap::new(),
        }
    }
    fn credential(&self) -> CredentialWithKey {
        let public = self.signer.to_public_vec();
        CredentialWithKey {
            credential: BasicCredential::new(public.clone()).into(),
            signature_key: public.into(),
        }
    }
    fn load(&mut self, group: &[u8]) {
        if !self.groups.contains_key(group) {
            let loaded = MlsGroup::load(self.provider.storage(), &GroupId::from_slice(group))
                .expect("load")
                .expect("a member");
            self.groups.insert(group.to_vec(), loaded);
        }
    }
    fn receive(&mut self, group: &[u8], bytes: &[u8]) -> ProcessedMessageContent {
        self.load(group);
        let message = MlsMessageIn::tls_deserialize_exact(bytes)
            .expect("decode")
            .try_into_protocol_message()
            .expect("protocol message");
        self.groups
            .get_mut(group)
            .expect("loaded")
            .process_message(&self.provider, message)
            .expect("process")
            .into_content()
    }
}

macro_rules! group {
    ($self:ident, $id:expr) => {{
        $self.load($id);
        $self.groups.get_mut($id).expect("loaded")
    }};
}

impl<const SUITE: u16> Engine for Next<SUITE> {
    fn new() -> Self {
        Self::with_key(ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng))
    }
    fn create(&mut self) -> Vec<u8> {
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(Self::suite())
            .use_ratchet_tree_extension(true)
            .build();
        let id: [u8; 16] = rand::random();
        let group = MlsGroup::new_with_group_id(
            &self.provider,
            &self.signer,
            &config,
            GroupId::from_slice(&id),
            self.credential(),
        )
        .expect("create");
        self.groups.insert(id.to_vec(), group);
        id.to_vec()
    }
    fn answer(&self, _: &[u8]) -> Answer {
        let bundle = KeyPackage::builder()
            .build(
                Self::suite(),
                &self.provider,
                &self.signer,
                self.credential(),
            )
            .expect("key package");
        Answer {
            key_package: MlsMessageOut::from(bundle.key_package().clone())
                .to_bytes()
                .expect("encode"),
            signature: Vec::new(),
        }
    }
    fn spare_key_package(&self) {
        self.answer(&[]);
    }
    fn add(&mut self, id: &[u8], who: &[Answer]) -> (Vec<u8>, Vec<u8>) {
        let packages: Vec<KeyPackage> = who
            .iter()
            .map(|a| {
                let message = MlsMessageIn::tls_deserialize_exact(&a.key_package).expect("decode");
                let MlsMessageBodyIn::KeyPackage(package) = message.extract() else {
                    panic!("not a key package")
                };
                package
                    .validate(self.provider.crypto(), ProtocolVersion::Mls10)
                    .expect("valid")
            })
            .collect();
        let (commit, welcome, _) = group!(self, id)
            .add_members(&self.provider, &self.signer, &packages)
            .expect("add");
        (
            commit.to_bytes().expect("encode"),
            welcome.to_bytes().expect("encode"),
        )
    }
    fn remove(&mut self, id: &[u8], leaf: u32) -> Vec<u8> {
        let (commit, _, _) = group!(self, id)
            .remove_members(&self.provider, &self.signer, &[LeafNodeIndex::new(leaf)])
            .expect("remove");
        commit.to_bytes().expect("encode")
    }
    fn update(&mut self, id: &[u8]) -> Option<Vec<u8>> {
        let bundle = group!(self, id)
            .self_update(&self.provider, &self.signer, LeafNodeParameters::default())
            .expect("update");
        Some(bundle.into_commit().to_bytes().expect("encode"))
    }
    fn confirm(&mut self, id: &[u8]) {
        group!(self, id)
            .merge_pending_commit(&self.provider)
            .expect("merge");
    }
    fn process(&mut self, id: &[u8], commit: &[u8]) {
        let ProcessedMessageContent::StagedCommitMessage(staged) = self.receive(id, commit) else {
            panic!("not a commit")
        };
        group!(self, id)
            .merge_staged_commit(&self.provider, *staged)
            .expect("merge");
    }
    fn join(&mut self, welcome: &[u8]) -> Vec<u8> {
        let config = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .build();
        let message = MlsMessageIn::tls_deserialize_exact(welcome).expect("decode");
        let MlsMessageBodyIn::Welcome(welcome) = message.extract() else {
            panic!("not a welcome")
        };
        let group = StagedWelcome::build_from_welcome(&self.provider, &config, welcome)
            .and_then(|join| join.skip_lifetime_validation().build())
            .and_then(|staged| staged.into_group(&self.provider))
            .expect("join");
        let id = group.group_id().as_slice().to_vec();
        self.groups.insert(id.clone(), group);
        id
    }
    fn encrypt(&mut self, id: &[u8], text: &[u8]) -> Vec<u8> {
        group!(self, id)
            .create_message(&self.provider, &self.signer, text)
            .expect("encrypt")
            .to_bytes()
            .expect("encode")
    }
    fn decrypt(&mut self, id: &[u8], message: &[u8]) -> Vec<u8> {
        let ProcessedMessageContent::ApplicationMessage(text) = self.receive(id, message) else {
            panic!("not a message")
        };
        text.into_bytes()
    }
    fn members(&mut self, id: &[u8]) -> usize {
        group!(self, id).members().count()
    }
    fn export(&self) -> Vec<u8> {
        let values = self.provider.storage().values.read().expect("lock");
        let mut entries: Vec<CfeMlsStoreEntryV1> = values
            .iter()
            .map(|(k, v)| CfeMlsStoreEntryV1 {
                key: ByteBuf::from(k.clone()),
                value: SecretBytes::from(v.clone()),
            })
            .collect();
        entries.sort_by(|a, b| a.key.cmp(&b.key));
        cfe::encode(
            CfeMessageType::MlsStore,
            &CfeMlsStoreV1 {
                version: 1,
                entries,
                own_commits: Vec::new(),
            },
        )
        .expect("cfe")
    }
    fn import(&self, blob: &[u8]) -> Self {
        let new = Self::with_key(self.key.clone());
        let store: CfeMlsStoreV1 = cfe::decode_as(blob, CfeMessageType::MlsStore).expect("cfe");
        {
            let mut values = new.provider.storage().values.write().expect("lock");
            for e in store.entries {
                values.insert(e.key.into_vec(), e.value.into_vec());
            }
        }
        new
    }
}
