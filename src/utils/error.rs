//! The error of the key, recovery and session-lifecycle operations.

use crate::error::CryptoError;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum ConstructError {
    #[error("Cryptography error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("Serialization error: {0}")]
    SerializationError(String),
    #[error("Invalid input: {0}")]
    InvalidInput(String),
    #[error("Internal error: {0}")]
    InternalError(String),
}

pub type Result<T> = std::result::Result<T, ConstructError>;
