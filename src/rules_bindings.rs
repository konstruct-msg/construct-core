//! `construct-rules` over UniFFI, in this library's one component (as `local_store_bindings`).
//! Field-for-field conversions only; the rule decides everything (`rule_state`,
//! `construct-docs/decisions/client-rules-shared-in-rust.md`).

use crate::uniffi_bindings::CryptoError;

mod account;
mod calls;
mod chat;
mod contacts;
mod media;
mod network;
mod receiving;
mod sending;

pub use account::*;
pub use calls::*;
pub use chat::*;
pub use contacts::*;
pub use media::*;
pub use network::*;
pub use receiving::*;
pub use sending::*;

fn rule_bytes<E: std::fmt::Debug>(
    what: &str,
    r: Result<Vec<u8>, E>,
) -> Result<Vec<u8>, CryptoError> {
    r.map_err(|e| CryptoError::SerializationFailed {
        detail: format!("{what}: {e:?}"),
    })
}

#[cfg(test)]
mod tests;
