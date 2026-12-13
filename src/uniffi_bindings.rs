//! UniFFI facade. Definitions live with their domain; the UDL resolves them at the crate root.

mod classic;
mod device;
mod error;
mod history;
mod intake;
mod keys;
mod media;
mod mls;
mod orchestrator;
mod pq;
mod protocol;
mod recovery;
mod sealed;

pub use classic::*;
pub use device::*;
pub use error::*;
pub use history::*;
pub use intake::*;
pub use keys::*;
pub use media::*;
pub use mls::*;
pub use orchestrator::*;
pub use pq::*;
pub use protocol::*;
pub use recovery::*;
pub use sealed::*;

#[cfg(test)]
mod tests;
