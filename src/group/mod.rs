//! MLS (Messaging Layer Security) group chat protocol — RFC 9420.
//!
//! This module wraps the `openmls` crate and exposes a simplified API
//! for creating, joining, and managing MLS groups.
//!
//! Architecture:
//!   `MlsStore` — ONE long-lived OpenMLS storage per device, holding all
//!   group states plus key-package private material (a Welcome can only be
//!   decrypted by the storage that generated the KeyPackage it addresses).
//!   State persistence: by record in `construct-store` (`records`), a transaction an operation;
//!   the Ed25519 signer stays outside it.
//!
//! Ciphersuite: MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519 (0x0010), of every group
//! Consent:     an Add carries the added device's agreement to this very group (`consent`)
//! Credential:  BasicCredential with Ed25519 device identity key

mod consent;
pub mod mls_error;
pub mod mls_store;
mod records;

pub use consent::{InviteAcceptance, InvitedDevice};
pub use mls_error::MlsError;
pub use mls_store::{MemberAddition, MlsStore};
