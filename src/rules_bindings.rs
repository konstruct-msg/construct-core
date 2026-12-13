//! `construct-rules` over UniFFI, in this library's one component (as `local_store_bindings`).
//! Field-for-field conversions only; the rule decides everything (`rule_state`,
//! `construct-docs/decisions/client-rules-shared-in-rust.md`).

use crate::uniffi_bindings::CryptoError;

mod access_renewal;
mod call_machine;
mod calls;
mod delivery;
mod devices;
mod intake;
mod media_retry;
mod message_order;
mod names;
mod reactions;
mod transport_route;
mod veil_fronts;

pub use access_renewal::*;
pub use call_machine::*;
pub use calls::*;
pub use delivery::*;
pub use devices::*;
pub use intake::*;
pub use media_retry::*;
pub use message_order::*;
pub use names::*;
pub use reactions::*;
pub use transport_route::*;
pub use veil_fronts::*;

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
