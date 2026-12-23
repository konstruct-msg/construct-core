//! ChaCha20-Poly1305 as the core seals with it, and the box most of its formats are made of:
//!
//! ```text
//! box = nonce (12, random) ‖ ChaCha20-Poly1305(key, nonce, message, ad)      28 bytes over the message
//! ```
//!
//! The lengths are in the types, so a nonce or a key of another length does not compile where the
//! cipher's own `from_slice` would panic. A random nonce is safe for a key that seals few
//! messages: every caller derives one per box, per session direction or per vault.

use chacha20poly1305::aead::{Aead, Error, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use rand_core::{OsRng, RngCore};

pub(crate) const NONCE_LEN: usize = 12;
pub(crate) const TAG_LEN: usize = 16;
/// What a box adds to the message it carries.
pub(crate) const OVERHEAD: usize = NONCE_LEN + TAG_LEN;

pub(crate) fn random_nonce() -> [u8; NONCE_LEN] {
    let mut nonce = [0; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

/// `ciphertext ‖ tag`, for a format that places the nonce itself.
pub(crate) fn encrypt(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    ad: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, Error> {
    let payload = Payload {
        msg: message,
        aad: ad,
    };
    ChaCha20Poly1305::new(key.into()).encrypt(nonce.into(), payload)
}

/// The message `encrypt` was given, or an error if any of the four is not what it was.
pub(crate) fn decrypt(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    ad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, Error> {
    let payload = Payload {
        msg: ciphertext,
        aad: ad,
    };
    ChaCha20Poly1305::new(key.into()).decrypt(nonce.into(), payload)
}

pub(crate) fn seal(key: &[u8; 32], ad: &[u8], message: &[u8]) -> Result<Vec<u8>, Error> {
    seal_with_nonce(key, &random_nonce(), ad, message)
}

/// `seal` with its nonce given, for the known-answer vectors.
pub(crate) fn seal_with_nonce(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    ad: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, Error> {
    Ok([nonce.as_slice(), &encrypt(key, nonce, ad, message)?].concat())
}

/// Open a box. One too short to be a box is refused like any other that does not verify.
pub(crate) fn open(key: &[u8; 32], ad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, Error> {
    let (nonce, ciphertext) = sealed.split_first_chunk().ok_or(Error)?;
    decrypt(key, nonce, ad, ciphertext)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7; 32];

    /// The box holds the nonce first and costs `OVERHEAD`; it opens only whole and under the same
    /// key and associated data.
    ///
    /// Mutation: leave `ad` out of either side, or a fixed nonce in `seal`.
    #[test]
    fn a_box_opens_only_as_it_was_sealed() {
        let sealed = seal(&KEY, b"ad", b"message").unwrap();
        assert_eq!(sealed.len(), OVERHEAD + b"message".len());
        assert_eq!(open(&KEY, b"ad", &sealed).unwrap(), b"message");
        assert_ne!(sealed, seal(&KEY, b"ad", b"message").unwrap());

        assert!(open(&[8; 32], b"ad", &sealed).is_err());
        assert!(open(&KEY, b"", &sealed).is_err());
        for i in 0..sealed.len() {
            let mut changed = sealed.clone();
            changed[i] ^= 1;
            assert!(open(&KEY, b"ad", &changed).is_err(), "byte {i}");
            assert!(open(&KEY, b"ad", &sealed[..i]).is_err(), "cut to {i}");
        }
    }

    /// RFC 8439, 2.8.2: the box is the standard construction, not merely one that opens itself.
    #[test]
    fn the_box_is_rfc_8439() {
        let key: [u8; 32] = std::array::from_fn(|i| 0x80 + i as u8);
        let nonce = [7, 0, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47];
        let ad = hex::decode("50515253c0c1c2c3c4c5c6c7").unwrap();
        let message = b"Ladies and Gentlemen of the class of '99: If I could offer you \
only one tip for the future, sunscreen would be it.";
        let sealed = seal_with_nonce(&key, &nonce, &ad, message).unwrap();
        assert_eq!(sealed[..NONCE_LEN], nonce);
        assert_eq!(
            hex::encode(&sealed[NONCE_LEN..NONCE_LEN + 16]),
            "d31a8d34648e60db7b86afbc53ef7ec2"
        );
        assert_eq!(
            hex::encode(&sealed[sealed.len() - TAG_LEN..]),
            "1ae10b594f09e26a7e902ecbd0600691"
        );
    }
}
