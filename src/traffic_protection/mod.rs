//! Traffic protection: every ratchet plaintext is padded to 255-byte blocks before encryption, so
//! the ciphertext length hides the message length within a block.
//!
//! Cover traffic went in 0.55.0 and the random delay before a send in 0.99.0
//! (`construct-docs/decisions/cover-traffic-retired.md`).

pub mod padding;

pub use padding::{
    DEFAULT_BLOCK_SIZE, PaddingError, pad_message, pad_message_default, unpad_message,
};
