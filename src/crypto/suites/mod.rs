//! Implementations of `CryptoProvider`, the primitives an X25519 session is built from.
//!
//! One so far. Post-quantum parts are not providers: ML-KEM-1024 is in the PQXDH v2 handshake,
//! ML-KEM-768 in the ratchet, ML-DSA-65 in `crypto::hybrid_signature`
//! (construct-docs `decisions/crypto-suite-extensibility.md`).

pub mod classic;
