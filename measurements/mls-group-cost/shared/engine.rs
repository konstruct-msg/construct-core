//! One device of a group. `core` is the core's own `MlsStore` (openmls 0.8.1, as shipped), `next`
//! the same steps on openmls 0.10, where the suite can be chosen. Two programs and not one: with
//! the post-quantum suites openmls 0.10 asks for a SQLite the core's store cannot link beside.

use std::collections::BTreeMap;

use construct_core::cfe::{self, CfeMessageType, CfeMlsStoreV1};

pub type Records = BTreeMap<Vec<u8>, Vec<u8>>;

pub struct Answer {
    pub key_package: Vec<u8>,
    /// For the server; only the core makes and checks it.
    #[allow(dead_code)]
    pub signature: Vec<u8>,
}

pub trait Engine: Sized + Send {
    fn new() -> Self;
    fn create(&mut self) -> Vec<u8>;
    fn answer(&self, group: &[u8]) -> Answer;
    fn spare_key_package(&self);
    /// Commit and Welcome; not applied until `confirm`.
    fn add(&mut self, group: &[u8], who: &[Answer]) -> (Vec<u8>, Vec<u8>);
    fn remove(&mut self, group: &[u8], leaf: u32) -> Vec<u8>;
    /// A commit that only renews this device's own leaf and path. The core has no such call.
    fn update(&mut self, group: &[u8]) -> Option<Vec<u8>>;
    fn confirm(&mut self, group: &[u8]);
    fn process(&mut self, group: &[u8], commit: &[u8]);
    fn join(&mut self, welcome: &[u8]) -> Vec<u8>;
    fn encrypt(&mut self, group: &[u8], text: &[u8]) -> Vec<u8>;
    fn decrypt(&mut self, group: &[u8], message: &[u8]) -> Vec<u8>;
    fn members(&mut self, group: &[u8]) -> usize;
    fn export(&self) -> Vec<u8>;
    /// The same device after a restart.
    fn import(&self, blob: &[u8]) -> Self;
    fn records(&self) -> Records {
        let store: CfeMlsStoreV1 =
            cfe::decode_as(&self.export(), CfeMessageType::MlsStore).expect("cfe");
        store
            .entries
            .into_iter()
            .map(|e| (e.key.into_vec(), e.value.into_vec()))
            .collect()
    }
}

pub fn key_pair(key: &ed25519_dalek::SigningKey) -> (Vec<u8>, Vec<u8>) {
    (
        key.to_bytes().to_vec(),
        key.verifying_key().to_bytes().to_vec(),
    )
}
