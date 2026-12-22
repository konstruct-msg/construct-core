//! Key agreement: X3DH, with the ML-KEM part of PQXDH v2 when it has run ([`PqxdhInput`]).
//!
//! The initiator's ephemeral key is used twice: in the DH outputs here and as the first ratchet
//! key ([`InitiatorState`]). The responder therefore reads it from the first message's header.

use crate::crypto::provider::CryptoProvider;

/// Состояние инициатора после key agreement
///
/// Содержит ephemeral private key, который будет использован
/// как первый DH ratchet key в Double Ratchet протоколе.
///
/// ⚠️ КРИТИЧЕСКИ ВАЖНО: Ephemeral key НЕ генерируется заново в Double Ratchet!
/// Он используется дважды:
/// 1. В X3DH для DH2 и DH3
/// 2. Как первый DH key в Double Ratchet
#[derive(Debug, Clone)]
pub struct InitiatorState<P: CryptoProvider> {
    /// Ephemeral private key, сгенерированный в perform_as_initiator()
    pub ephemeral_private: P::KemPrivateKey,
}

/// The ML-KEM part of a PQXDH v2 handshake, as both sides hold it once the KEM has run.
///
/// With it, the root key is `HKDF(0xFF×32, DH1‖DH2‖DH3[‖DH4]‖SS, "Construct-PQXDH-RootKey-v2" ‖
/// SHA-256(kyber_public) ‖ SHA-256(kem_ciphertext))`: every key of the session, the first message's
/// included, depends on X25519 *and* ML-KEM. Without it (`None`) the derivation is classical X3DH —
/// the responder's path for a pre-v2 first message only; no build initiates one.
/// construct-docs `cryptocore/PQXDH_V2_DESIGN.md` §5.1.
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

impl std::fmt::Debug for PqxdhInput<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqxdhInput").finish_non_exhaustive()
    }
}

pub(crate) mod signing;
pub mod x3dh;

pub use x3dh::{X3DHProtocol, X3DHPublicKeyBundle, derive_root_key};
