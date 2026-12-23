//! Bytes sealed to an X25519 public key by nobody in particular: the anonymous box.
//!
//! ```text
//! box = ephemeral_pub (32) ‖ nonce (12) ‖ ChaCha20-Poly1305(key, nonce, plaintext)
//! key = HKDF-SHA256(ikm = X25519(ephemeral, recipient), salt, info, 32)
//! ```
//!
//! The recipient is not authenticated and the sender is not identified: an ephemeral key is
//! generated per box, so nothing links two boxes to one sender. Anything that needs to know *who*
//! sealed it carries that inside the plaintext, as the sender certificate does.
//!
//! One implementation for every such box: a sender certificate to a recipient, a device's metadata
//! to its siblings, a DECRYPTION_ERROR to a message's writer, a spent token to the server. What the
//! box is for is its [`Domain`].

use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::crypto::{aead_box, as_key32};
use crate::error::CryptoError;

const EPH_LEN: usize = 32;

/// What a box is for. One sealed in one domain does not open in another, so a box meant as one
/// thing cannot be replayed as another. An empty `salt` is HKDF's "no salt".
pub(crate) struct Domain {
    pub(crate) salt: &'static [u8],
    pub(crate) info: &'static [u8],
}

/// Sender certificates and device metadata. Bit-compatible with CryptoKit in the iOS app.
const SEALED: Domain = Domain {
    salt: b"ConstructSEALED-v1",
    info: b"",
};

impl Domain {
    fn key(&self, shared: &[u8; 32]) -> Zeroizing<[u8; 32]> {
        let mut key = Zeroizing::new([0; 32]);
        Hkdf::<Sha256>::new(Some(self.salt), shared)
            .expand(self.info, key.as_mut())
            .expect("HKDF-SHA256 with 32-byte output always succeeds");
        key
    }
}

/// Seal bytes to an X25519 public key, anonymously.
pub fn seal_to_x25519_public(
    plaintext: &[u8],
    recipient_public: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    seal_in_domain(plaintext, recipient_public, &SEALED)
}

pub(crate) fn seal_in_domain(
    plaintext: &[u8],
    recipient_public: &[u8],
    domain: &Domain,
) -> Result<Vec<u8>, CryptoError> {
    let recipient = PublicKey::from(as_key32(recipient_public, "recipient public key")?);
    let mut seed = Zeroizing::new([0; 32]);
    OsRng.fill_bytes(seed.as_mut());
    let ephemeral = StaticSecret::from(*seed);
    let key = domain.key(ephemeral.diffie_hellman(&recipient).as_bytes());

    let sealed = aead_box::seal(&key, b"", plaintext)
        .map_err(|_| CryptoError::AeadEncryptionError("sealed box seal failed".into()))?;
    Ok([PublicKey::from(&ephemeral).as_bytes(), sealed.as_slice()].concat())
}

/// Open a sealed box with our X25519 private key. Returns the plaintext.
///
/// A box that was not sealed to this key fails the AEAD tag and returns an error — which is
/// also how a caller holding several boxes finds the one that is its own, by trying each.
/// That is a supported use: an X25519 and a ChaCha20-Poly1305 open per box, over units of
/// devices.
pub fn open_with_x25519_secret(
    sealed_box: &[u8],
    our_secret: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    open_in_domain(sealed_box, our_secret, &SEALED)
}

pub(crate) fn open_in_domain(
    sealed_box: &[u8],
    our_secret: &[u8],
    domain: &Domain,
) -> Result<Vec<u8>, CryptoError> {
    let (ephemeral, sealed) = sealed_box
        .split_first_chunk::<EPH_LEN>()
        .filter(|(_, sealed)| sealed.len() >= aead_box::OVERHEAD)
        .ok_or_else(|| {
            CryptoError::InvalidInputError(format!(
                "sealed box too short: {} bytes",
                sealed_box.len()
            ))
        })?;
    let ours = StaticSecret::from(as_key32(our_secret, "private key")?);
    let shared = ours.diffie_hellman(&PublicKey::from(*ephemeral));
    aead_box::open(&domain.key(shared.as_bytes()), b"", sealed)
        .map_err(|_| CryptoError::AeadDecryptionError("sealed box open failed".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const OVERHEAD: usize = EPH_LEN + aead_box::OVERHEAD;

    fn keypair() -> ([u8; 32], PublicKey) {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let secret = StaticSecret::from(seed);
        let public = PublicKey::from(&secret);
        (seed, public)
    }

    #[test]
    fn seal_unseal_round_trip() {
        let (recipient_priv, recipient_pub) = keypair();
        let cert = b"serialized sender certificate stand-in";

        let boxed = seal_to_x25519_public(cert, recipient_pub.as_bytes()).unwrap();
        assert!(boxed.len() >= OVERHEAD);

        let opened = open_with_x25519_secret(&boxed, &recipient_priv).unwrap();
        assert_eq!(opened, cert);
    }

    #[test]
    fn unseal_rejects_wrong_recipient() {
        let (_, recipient_pub) = keypair();
        let (other_priv, _) = keypair();

        let boxed = seal_to_x25519_public(b"cert", recipient_pub.as_bytes()).unwrap();
        assert!(open_with_x25519_secret(&boxed, &other_priv).is_err());
    }

    #[test]
    fn unseal_rejects_tampered_box() {
        let (recipient_priv, recipient_pub) = keypair();
        let mut boxed = seal_to_x25519_public(b"cert", recipient_pub.as_bytes()).unwrap();
        let last = boxed.len() - 1;
        boxed[last] ^= 0x01;
        assert!(open_with_x25519_secret(&boxed, &recipient_priv).is_err());
    }

    #[test]
    fn unseal_rejects_truncated_box() {
        let (recipient_priv, _) = keypair();
        assert!(open_with_x25519_secret(&[0u8; OVERHEAD - 1], &recipient_priv).is_err());
    }

    /// Every length below the smallest box is refused as too short, before any key is read; the
    /// smallest box — an empty plaintext — opens.
    ///
    /// Mutation: `>=` → `>` or drop the filter in `open_in_domain` — this
    /// reddens (the AEAD answers instead of the length check, or the empty box is refused).
    #[test]
    fn a_box_is_at_least_its_overhead_and_an_empty_one_opens() {
        let (recipient_priv, recipient_pub) = keypair();
        for len in 0..OVERHEAD {
            assert!(
                matches!(
                    open_with_x25519_secret(&vec![0u8; len], &recipient_priv),
                    Err(CryptoError::InvalidInputError(_))
                ),
                "{len} bytes were not refused as too short"
            );
        }
        let empty = seal_to_x25519_public(b"", recipient_pub.as_bytes()).unwrap();
        assert_eq!(empty.len(), OVERHEAD);
        assert_eq!(
            open_with_x25519_secret(&empty, &recipient_priv).unwrap(),
            b""
        );
    }

    /// Cross-implementation vector generated by an independent Python
    /// (`cryptography`) implementation of the same construction — mirrors the
    /// iOS CryptoKit seal byte-for-byte (X25519 → HKDF-SHA256(salt
    /// "ConstructSEALED-v1") → ChaChaPoly, eph_pub‖nonce‖ct‖tag).
    #[test]
    fn unseal_cross_implementation_vector() {
        let recipient_priv: [u8; 32] = (1..=32).collect::<Vec<u8>>().try_into().unwrap();
        let boxed = hex::decode(
            "5714769d116bf76436ae74bc793d2c30ad1903c59ac5273805c7e2698b410c36\
             000102030405060708090a0b\
             4fc2d403950d2573faee2d79e64c820578b8997c99e555a130c6ad01bc7e0d37\
             292a6cd859f41f36598cd0a54dba6a4166e338d42a0f8718a37a6d85f199c5de\
             72b3475d1a9738db80c8772dd5ad864f",
        )
        .unwrap();

        let opened = open_with_x25519_secret(&boxed, &recipient_priv).unwrap();
        assert_eq!(
            opened,
            b"ConstructSEALED cross-impl test vector: serialized cert stand-in"
        );
    }

    // ── Sealing a device's metadata to its account's devices ──────────────────

    /// **The property the per-device design was chosen for.** Every device of the account
    /// opens its own copy, and only its own; a fourth key opens none of them. A shared
    /// directory key would give the same reading to a device that had been revoked, until
    /// someone rotated it — this design revokes by leaving a device out of the next re-seal.
    #[test]
    fn each_device_opens_its_own_copy_and_no_other() {
        let devices: Vec<_> = (0..3).map(|_| keypair()).collect();
        let (stranger_priv, _) = keypair();
        let metadata = b"name=MacBook;platform=desktop";

        let copies: Vec<Vec<u8>> = devices
            .iter()
            .map(|(_, pubk)| seal_to_x25519_public(metadata, pubk.as_bytes()).unwrap())
            .collect();

        for (i, (secret, _)) in devices.iter().enumerate() {
            let opened: Vec<_> = copies
                .iter()
                .filter_map(|c| open_with_x25519_secret(c, secret).ok())
                .collect();
            assert_eq!(
                opened.len(),
                1,
                "device {i} must open exactly one copy — it opened {}",
                opened.len()
            );
            assert_eq!(opened[0], metadata);
        }

        assert!(
            copies
                .iter()
                .all(|c| open_with_x25519_secret(c, &stranger_priv).is_err()),
            "a key outside the account opened a copy"
        );
    }

    /// Trying every copy is the intended way to find your own, so a failure to open must be
    /// an ordinary error and never a panic — the caller runs this over every copy in the blob.
    #[test]
    fn a_copy_for_someone_else_fails_without_panicking() {
        let (_, theirs) = keypair();
        let (our_priv, _) = keypair();
        let boxed = seal_to_x25519_public(b"not for us", theirs.as_bytes()).unwrap();
        assert!(open_with_x25519_secret(&boxed, &our_priv).is_err());
    }

    /// Two seals of the same bytes to the same device must differ: the ephemeral key and the
    /// nonce are fresh per box. Equal boxes would let the server see that a device's metadata
    /// had not changed between two re-seals, which is exactly the kind of thing a blob it
    /// promised not to parse should not tell it. A repeated ephemeral key alone would do it too: it
    /// would tie every box to the device that sealed it.
    ///
    /// Mutation: a fixed ephemeral seed, or a fixed nonce.
    #[test]
    fn two_seals_of_one_value_share_neither_key_nor_nonce() {
        let (_, pubk) = keypair();
        let a = seal_to_x25519_public(b"name=iPhone", pubk.as_bytes()).unwrap();
        let b = seal_to_x25519_public(b"name=iPhone", pubk.as_bytes()).unwrap();
        let nonce = EPH_LEN..EPH_LEN + aead_box::NONCE_LEN;
        assert_ne!(a[..EPH_LEN], b[..EPH_LEN]);
        assert_ne!(a[nonce.clone()], b[nonce]);
    }
}
