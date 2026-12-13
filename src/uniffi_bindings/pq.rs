use super::error::CryptoError;

// Post-quantum KEM types (exported via UDL)
#[derive(Clone)]
pub struct MLKEMEncapsulation {
    pub ciphertext: Vec<u8>,    // ML-KEM-1024: 1568 bytes
    pub shared_secret: Vec<u8>, // 32 bytes
}

/// Encapsulate to an ML-KEM-1024 public key — history transfer to a peer's Kyber SPK. The
/// handshake never needs this: the core runs its own ML-KEM (PQXDH v2).
pub fn mlkem1024_encapsulate(public_key: Vec<u8>) -> Result<MLKEMEncapsulation, CryptoError> {
    crate::crypto::pq_x3dh::mlkem1024_encapsulate(&public_key)
        .map(|enc| MLKEMEncapsulation {
            ciphertext: enc.ciphertext,
            shared_secret: enc.shared_secret.into_vec(),
        })
        .map_err(|e| CryptoError::EncryptionFailed { detail: e })
}

// ── Post-Quantum Signatures (ML-DSA-65 + Hybrid) ────────────────────────────

/// ML-DSA-65 keypair exposed across the FFI boundary.
#[derive(Clone)]
pub struct MLDSAKeyPair {
    /// Secret key: 32-byte signing seed (RustCrypto ml-dsa; expanded key re-derived on sign)
    pub secret_key: Vec<u8>,
    /// Public key: 1952 bytes
    pub public_key: Vec<u8>,
}

/// Hybrid (Ed25519 + ML-DSA-65) signature keypair.
#[derive(Clone)]
pub struct HybridSignatureKeyPair {
    /// Hybrid private key: 2016 bytes
    /// [ed25519_seed (32)] [mldsa65_seed (32)] [mldsa65_pk (1952)]
    pub private_key: Vec<u8>,
    /// Hybrid public key: 1984 bytes
    pub public_key: Vec<u8>,
}

/// Generate an ML-DSA-65 keypair (RustCrypto ml-dsa, seed-based).
pub fn mldsa65_keygen() -> Result<MLDSAKeyPair, CryptoError> {
    use ml_dsa::{B32, Keypair as _, MlDsa65, SigningKey as MlDsaSigningKey};
    use rand_core::RngCore;
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&B32::from(seed));
    let pk_enc = sk.verifying_key().encode(); // 1952 bytes
    Ok(MLDSAKeyPair {
        // Store the 32-byte signing seed (the expanded 4032-byte key is re-derived
        // on demand at sign time). Matches the hybrid suite + construct-server.
        secret_key: seed.to_vec(),
        public_key: pk_enc.as_slice().to_vec(),
    })
}

/// Sign a message with an ML-DSA-65 signing seed (detached signature).
pub fn mldsa65_sign(secret_key: Vec<u8>, message: Vec<u8>) -> Result<Vec<u8>, CryptoError> {
    use ml_dsa::{B32, MlDsa65, Signer as _, SigningKey as MlDsaSigningKey};
    let seed: [u8; 32] = secret_key
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyData)?;
    let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&B32::from(seed));
    let sig = sk
        .try_sign(&message)
        .map_err(|_| CryptoError::InvalidKeyData)?;
    Ok(sig.encode().as_slice().to_vec())
}

/// Verify an ML-DSA-65 detached signature.
pub fn mldsa65_verify(
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
) -> Result<bool, CryptoError> {
    use ml_dsa::{
        EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature as MlDsaSignature, Verifier as _,
        VerifyingKey as MlDsaVerifyingKey,
    };
    let pk_enc = EncodedVerifyingKey::<MlDsa65>::try_from(public_key.as_slice())
        .map_err(|_| CryptoError::InvalidKeyData)?;
    let pk = MlDsaVerifyingKey::<MlDsa65>::decode(&pk_enc);
    let sig_enc = EncodedSignature::<MlDsa65>::try_from(signature.as_slice())
        .map_err(|_| CryptoError::InvalidKeyData)?;
    let Some(sig) = MlDsaSignature::<MlDsa65>::decode(&sig_enc) else {
        return Ok(false);
    };
    Ok(pk.verify(&message, &sig).is_ok())
}

/// Generate a hybrid (Ed25519 + ML-DSA-65) signature keypair.
pub fn hybrid_signature_keygen() -> Result<HybridSignatureKeyPair, CryptoError> {
    use crate::crypto::provider::CryptoProvider;
    use crate::crypto::suites::hybrid::HybridSuiteProvider;
    let (sk, pk) = HybridSuiteProvider::generate_signature_keys()
        .map_err(|_| CryptoError::InitializationFailed)?;
    Ok(HybridSignatureKeyPair {
        private_key: sk.into_vec(),
        public_key: pk,
    })
}

/// Sign a message with a hybrid private key (Ed25519 + ML-DSA-65).
pub fn hybrid_sign(private_key: Vec<u8>, message: Vec<u8>) -> Result<Vec<u8>, CryptoError> {
    use crate::crypto::provider::CryptoProvider;
    use crate::crypto::suites::hybrid::HybridSuiteProvider;
    HybridSuiteProvider::sign(&crate::crypto::SecretBytes::new(private_key), &message).map_err(
        |e| CryptoError::EncryptionFailed {
            detail: format!("Hybrid sign failed: {e}"),
        },
    )
}

/// Verify a hybrid signature (both Ed25519 and ML-DSA-65 must be valid).
pub fn hybrid_verify(
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
) -> Result<bool, CryptoError> {
    use crate::crypto::provider::CryptoProvider;
    use crate::crypto::suites::hybrid::HybridSuiteProvider;
    match HybridSuiteProvider::verify(&public_key, &message, &signature) {
        Ok(()) => Ok(true),
        Err(_) => Ok(false),
    }
}

/// Derive the hybrid public key from a hybrid private key.
pub fn hybrid_public_key_from_private(private_key: Vec<u8>) -> Result<Vec<u8>, CryptoError> {
    use crate::crypto::provider::CryptoProvider;
    use crate::crypto::suites::hybrid::HybridSuiteProvider;
    HybridSuiteProvider::from_signature_private_to_public(&crate::crypto::SecretBytes::new(
        private_key,
    ))
    .map_err(|_e| CryptoError::InvalidKeyData)
}
