//! The core as it is: `MlsStore` on openmls 0.8.1.

#[path = "../../shared/engine.rs"]
mod engine;
#[path = "../../shared/run.rs"]
mod run;

use construct_core::group::{InvitedDevice, MlsStore};
use engine::{Answer, Engine, key_pair};

fn main() {
    run::main::<Core>("core-0.8.1");
}

pub struct Core {
    store: MlsStore,
    key: ed25519_dalek::SigningKey,
}

const INVITE: [u8; 16] = [7; 16];

impl Engine for Core {
    fn new() -> Self {
        let key = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
        let (private, public) = key_pair(&key);
        Self {
            store: MlsStore::new(private, public),
            key,
        }
    }
    fn create(&mut self) -> Vec<u8> {
        self.store.create_group().expect("create")
    }
    fn answer(&self, group: &[u8]) -> Answer {
        let a = self.store.accept_invite(group, &INVITE).expect("accept");
        Answer {
            key_package: a.key_package,
            signature: a.consent_signature,
        }
    }
    fn spare_key_package(&self) {
        self.store.generate_key_package().expect("key package");
    }
    fn add(&mut self, group: &[u8], who: &[Answer]) -> (Vec<u8>, Vec<u8>) {
        let who: Vec<InvitedDevice> = who
            .iter()
            .map(|a| InvitedDevice {
                invite_id: INVITE.to_vec(),
                key_package: a.key_package.clone(),
                consent_signature: a.signature.clone(),
            })
            .collect();
        let added = self.store.add_members(group, &who).expect("add");
        (added.commit, added.welcome)
    }
    fn remove(&mut self, group: &[u8], leaf: u32) -> Vec<u8> {
        self.store.remove_member(group, leaf).expect("remove")
    }
    fn update(&mut self, _: &[u8]) -> Option<Vec<u8>> {
        None
    }
    fn confirm(&mut self, group: &[u8]) {
        let epoch = self.store.epoch(group).expect("epoch");
        self.store.confirm_commit(group, epoch).expect("confirm");
    }
    fn process(&mut self, group: &[u8], commit: &[u8]) {
        self.store.process_commit(group, commit).expect("process");
    }
    fn join(&mut self, welcome: &[u8]) -> Vec<u8> {
        self.store.join_from_welcome(welcome).expect("join")
    }
    fn encrypt(&mut self, group: &[u8], text: &[u8]) -> Vec<u8> {
        self.store.encrypt(group, text).expect("encrypt")
    }
    fn decrypt(&mut self, group: &[u8], message: &[u8]) -> Vec<u8> {
        self.store.decrypt(group, message).expect("decrypt")
    }
    fn members(&mut self, group: &[u8]) -> usize {
        self.store.member_count(group).expect("count") as usize
    }
    fn export(&self) -> Vec<u8> {
        self.store.export_cfe().expect("export")
    }
    fn import(&self, blob: &[u8]) -> Self {
        let (private, public) = key_pair(&self.key);
        Self {
            store: MlsStore::import_cfe(blob, private, public).expect("import"),
            key: self.key.clone(),
        }
    }
}
