//! Messaging after the handshake: the Double Ratchet with the sparse ML-KEM ratchet beside it.

pub mod double_ratchet;

pub use double_ratchet::{DoubleRatchetSession, EncryptedRatchetMessage};
