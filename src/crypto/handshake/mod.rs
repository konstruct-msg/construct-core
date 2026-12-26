//! Key agreement: PQXDH — X3DH on X25519 and ML-KEM-1024 together, never one without the other.

/// The ML-KEM part of the handshake, as both sides hold it once the KEM has run. How it enters the
/// root key: [`x3dh`]; construct-docs `cryptocore/PQXDH_V2_DESIGN.md` §5.1.
#[derive(Clone, Copy)]
pub struct PqxdhInput<'a> {
    /// The 32-byte ML-KEM-1024 shared secret.
    pub shared_secret: &'a [u8],
    /// The Kyber prekey the initiator encapsulated to (1568 bytes).
    pub kyber_public: &'a [u8],
    /// The ciphertext the first message carries (1568 bytes).
    pub kem_ciphertext: &'a [u8],
    /// The initiator's ML-KEM-1024 identity key the first message carries (1568 bytes): the key
    /// the responder answers to (`KeyManager::kem_identity_public`). Bound into the root key so
    /// that one substituted in transit fails the first message instead of being pinned.
    pub initiator_kem_identity: &'a [u8],
}

#[cfg(test)]
impl PqxdhInput<'static> {
    /// For a test that needs a root key both sides share and is not about where it comes from.
    pub(crate) const FIXED: Self = PqxdhInput {
        shared_secret: &[2; 32],
        kyber_public: &[3; 1568],
        kem_ciphertext: &[4; 1568],
        initiator_kem_identity: &[5; 1568],
    };
}

impl std::fmt::Debug for PqxdhInput<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqxdhInput").finish_non_exhaustive()
    }
}

pub(crate) mod signing;
pub mod x3dh;

pub use x3dh::X3DHPublicKeyBundle;
