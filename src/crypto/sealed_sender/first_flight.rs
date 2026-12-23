//! The first-flight box: a session's first messages sealed whole, under a hybrid key
//! (construct-docs `decisions/first-flight-sealed-whole.md`, `FF-1`, the rest of `PQC-1`).
//!
//! Until the peer answers, every message an initiator writes carries the PQXDH v2 handshake in
//! its wire header — and with it the initiator's ML-KEM-1024 identity key, the same on every first
//! flight that device writes. Left in the clear beside an X25519-sealed certificate, that key named
//! the sender to the server: an own-device copy travels identified, and a multi-device account's
//! first copy to a sibling carries it. So the box covers everything but what the recipient needs to
//! derive its key — the id of its own Kyber prekey and the ML-KEM ciphertext to it:
//!
//! ```text
//! first_flight = BE32(kyber_prekey_id) ‖ kem_ciphertext (1568) ‖ eph (32) ‖ nonce (12)
//!                ‖ ChaCha20-Poly1305(k_first, nonce, body, ad = everything before nonce)
//! body         = BE16(len certificate) ‖ certificate ‖ wire payload without kem_ciphertext
//!
//! ff_key  = HKDF-SHA256(salt = ∅, ikm = ML-KEM shared secret, info = "construct-first-flight-v1", 32)
//! k_first = HKDF-SHA256(salt = "ConstructSEALED-first-v1",
//!                       ikm  = X25519(eph, IK_recipient) ‖ ff_key,
//!                       info = eph ‖ SHA-256(kem_ciphertext), 32)
//! ```
//!
//! The encapsulation that keys this box also keys the session root, under another label: neither
//! key derives from the other. The ciphertext moves out of the wire payload rather than being
//! copied, so the box costs six bytes over the payload and certificate it carries.
//!
//! `ff_key` is kept beside the session's envelope pair (`book::BookEntry::first_flight`): the
//! initiator seals every message up to the peer's answer with it, and the responder opens the
//! second and later ones with it — the one-time Kyber prekey they name was burned by the first.

use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::byte_reader::ByteReader;
use crate::crypto::aead_box::{self, NONCE_LEN};
use crate::crypto::as_key32;
use crate::error::CryptoError;
use crate::wire_payload::{HEADER_SIZE, KEM_LEN_OFFSET, KYBER_PREKEY_ID_OFFSET};

const FF_KEY_INFO: &[u8] = b"construct-first-flight-v1";
const SALT: &[u8] = b"ConstructSEALED-first-v1";
/// ML-KEM-1024 ciphertext.
pub const KEM_CIPHERTEXT_LEN: usize = 1568;
const ID_LEN: usize = 4;
const EPH_LEN: usize = 32;
const AD_LEN: usize = ID_LEN + KEM_CIPHERTEXT_LEN + EPH_LEN;
/// What the box adds to the certificate and the wire payload it carries.
pub const FIRST_FLIGHT_OVERHEAD: usize = ID_LEN + EPH_LEN + aead_box::OVERHEAD + 2;

/// The handshake's contribution to the box key: the ML-KEM shared secret under this box's label.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct FirstFlightKey([u8; 32]);

impl std::fmt::Debug for FirstFlightKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FirstFlightKey(<redacted>)")
    }
}

impl FirstFlightKey {
    pub fn from_kem_secret(shared_secret: &[u8]) -> Self {
        let hk = Hkdf::<Sha256>::new(None, shared_secret);
        let mut key = [0u8; 32];
        hk.expand(FF_KEY_INFO, &mut key)
            .expect("HKDF-SHA256 with 32-byte output always succeeds");
        Self(key)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let key: [u8; 32] = bytes.try_into().map_err(|_| {
            CryptoError::InvalidInputError(format!(
                "first-flight key must be 32 bytes, got {}",
                bytes.len()
            ))
        })?;
        Ok(Self(key))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_vec()
    }
}

/// A handshake's first-flight key, filed under the hash of its ML-KEM ciphertext, with when the
/// handshake was made (`keys::MAX_UNANSWERED_HANDSHAKE_AGE_SECS`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FiledFirstFlightKey {
    pub ciphertext_hash: [u8; 32],
    pub key: FirstFlightKey,
    pub handshake_at: u64,
}

/// What a recipient reads before it can open the box: which of its Kyber prekeys the handshake
/// was made to, and the ciphertext to decapsulate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeRef<'a> {
    pub kyber_prekey_id: u32,
    pub kem_ciphertext: &'a [u8],
}

impl HandshakeRef<'_> {
    /// The handshake's name in the book: a first flight is matched to the key its first message
    /// filed by this.
    pub fn ciphertext_hash(&self) -> [u8; 32] {
        ciphertext_hash(self.kem_ciphertext)
    }
}

pub fn ciphertext_hash(kem_ciphertext: &[u8]) -> [u8; 32] {
    Sha256::digest(kem_ciphertext).into()
}

/// The Kyber prekey a wire header names and the length of the ML-KEM ciphertext that follows it.
fn handshake_in_header(header: &[u8]) -> Option<(u32, usize)> {
    let prekey_id = header.get(KYBER_PREKEY_ID_OFFSET..)?.first_chunk()?;
    let kem_len = header.get(KEM_LEN_OFFSET..)?.first_chunk()?;
    Some((
        u32::from_le_bytes(*prekey_id),
        u16::from_le_bytes(*kem_len).into(),
    ))
}

/// The handshake a wire payload carries; `None` when it carries none (not a first flight).
pub fn handshake_of_wire(wire_payload: &[u8]) -> Option<HandshakeRef<'_>> {
    let mut fields = ByteReader::new(wire_payload);
    let (kyber_prekey_id, kem_len) = handshake_in_header(fields.take(HEADER_SIZE).ok()?)?;
    let kem_ciphertext = fields.take(kem_len).ok()?;
    if kem_len != KEM_CIPHERTEXT_LEN || fields.rest().is_empty() {
        return None;
    }
    Some(HandshakeRef {
        kyber_prekey_id,
        kem_ciphertext,
    })
}

/// A sealed first flight taken apart, before anything of it is opened.
struct Parts<'a> {
    handshake: HandshakeRef<'a>,
    eph: [u8; EPH_LEN],
    /// Everything before the nonce: the box's associated data.
    ad: &'a [u8],
    sealed: &'a [u8],
}

impl<'a> Parts<'a> {
    fn of(first_flight: &'a [u8]) -> Option<Self> {
        let (ad, sealed) = first_flight.split_at_checked(AD_LEN)?;
        if sealed.len() < aead_box::OVERHEAD {
            return None;
        }
        let mut fields = ByteReader::new(ad);
        Some(Self {
            handshake: HandshakeRef {
                kyber_prekey_id: u32::from_be_bytes(fields.array().ok()?),
                kem_ciphertext: fields.take(KEM_CIPHERTEXT_LEN).ok()?,
            },
            eph: fields.array().ok()?,
            ad,
            sealed,
        })
    }

    fn read(first_flight: &'a [u8]) -> Result<Self, CryptoError> {
        Self::of(first_flight).ok_or_else(|| {
            CryptoError::InvalidInputError(format!(
                "first flight too short: {} bytes",
                first_flight.len()
            ))
        })
    }
}

/// The handshake a sealed first flight was made with, read before opening it.
pub fn handshake_of_box(first_flight: &[u8]) -> Result<HandshakeRef<'_>, CryptoError> {
    Ok(Parts::read(first_flight)?.handshake)
}

fn box_key(
    dh: &[u8; 32],
    ff_key: &FirstFlightKey,
    eph: &[u8; EPH_LEN],
    kem_ciphertext: &[u8],
) -> Zeroizing<[u8; 32]> {
    let ikm = Zeroizing::new([*dh, ff_key.0].concat());
    let info = [*eph, ciphertext_hash(kem_ciphertext)].concat();
    let mut key = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(Some(SALT), &ikm)
        .expand(&info, key.as_mut())
        .expect("HKDF-SHA256 with 32-byte output always succeeds");
    key
}

/// Seal a first-flight `wire_payload` and the sender `certificate` to `recipient_identity`.
/// Refuses a wire payload that carries no ML-KEM handshake: there is nothing to key the box with,
/// and PQXDH v2 is mandatory.
pub fn seal(
    ff_key: &FirstFlightKey,
    recipient_identity: &[u8],
    wire_payload: &[u8],
    certificate: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut eph_seed = Zeroizing::new([0; 32]);
    OsRng.fill_bytes(eph_seed.as_mut());
    seal_with(
        ff_key,
        recipient_identity,
        wire_payload,
        certificate,
        &eph_seed,
        &aead_box::random_nonce(),
    )
}

/// `seal` with its randomness given — for the known-answer vector.
fn seal_with(
    ff_key: &FirstFlightKey,
    recipient_identity: &[u8],
    wire_payload: &[u8],
    certificate: &[u8],
    eph_seed: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, CryptoError> {
    let handshake = handshake_of_wire(wire_payload).ok_or_else(|| {
        CryptoError::InvalidInputError("not a first flight: no ML-KEM handshake".into())
    })?;
    let cert_len = u16::try_from(certificate.len()).map_err(|_| {
        CryptoError::InvalidInputError(format!("certificate too large: {}", certificate.len()))
    })?;
    let recipient = PublicKey::from(as_key32(recipient_identity, "recipient identity key")?);

    let ephemeral = StaticSecret::from(*eph_seed);
    let eph = PublicKey::from(&ephemeral);
    let dh = ephemeral.diffie_hellman(&recipient);
    let key = box_key(
        dh.as_bytes(),
        ff_key,
        eph.as_bytes(),
        handshake.kem_ciphertext,
    );

    let mut out =
        Vec::with_capacity(FIRST_FLIGHT_OVERHEAD + certificate.len() + wire_payload.len());
    out.extend_from_slice(&handshake.kyber_prekey_id.to_be_bytes());
    out.extend_from_slice(handshake.kem_ciphertext);
    out.extend_from_slice(eph.as_bytes());

    let (header, rest) = wire_payload.split_at(HEADER_SIZE);
    let after_kem = &rest[KEM_CIPHERTEXT_LEN..];
    let body = Zeroizing::new([&cert_len.to_be_bytes(), certificate, header, after_kem].concat());
    let sealed = aead_box::seal_with_nonce(&key, nonce, &out, &body)
        .map_err(|_| CryptoError::AeadEncryptionError("first-flight seal failed".into()))?;
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// A first flight opened: the sender certificate and the wire payload, made whole again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedFirstFlight {
    pub certificate: Vec<u8>,
    pub wire_payload: Vec<u8>,
}

/// Open a first flight with our X25519 identity secret and the handshake's `ff_key` (from the
/// book, or from decapsulating `handshake_of_box`).
pub fn open(
    ff_key: &FirstFlightKey,
    our_identity_secret: &[u8],
    first_flight: &[u8],
) -> Result<OpenedFirstFlight, CryptoError> {
    let Parts {
        handshake,
        eph,
        ad,
        sealed,
    } = Parts::read(first_flight)?;
    let ours = StaticSecret::from(as_key32(our_identity_secret, "identity secret")?);
    let dh = ours.diffie_hellman(&PublicKey::from(eph));
    let key = box_key(dh.as_bytes(), ff_key, &eph, handshake.kem_ciphertext);
    let body = aead_box::open(&key, ad, sealed)
        .map_err(|_| CryptoError::AeadDecryptionError("first flight does not open".into()))?;

    let malformed = |what: &str| CryptoError::InvalidInputError(format!("first flight: {what}"));
    let too_short = |_| malformed("body too short");
    let mut fields = ByteReader::new(&body);
    let cert_len = fields
        .array()
        .map_err(|_| malformed("no certificate length"))?;
    let certificate = fields
        .take(u16::from_be_bytes(cert_len).into())
        .map_err(too_short)?;
    let header = fields.take(HEADER_SIZE).map_err(too_short)?;
    // The header inside must name the handshake outside: the ciphertext is put back where it says.
    if handshake_in_header(header) != Some((handshake.kyber_prekey_id, KEM_CIPHERTEXT_LEN)) {
        return Err(malformed("inner header names another handshake"));
    }
    Ok(OpenedFirstFlight {
        certificate: certificate.to_vec(),
        wire_payload: [header, handshake.kem_ciphertext, fields.rest()].concat(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A wire payload with a handshake: the fixed header, a ciphertext, then the rest.
    fn wire(kyber_id: u32, ct_byte: u8) -> Vec<u8> {
        let mut w = vec![0u8; HEADER_SIZE];
        w[KYBER_PREKEY_ID_OFFSET..KYBER_PREKEY_ID_OFFSET + 4]
            .copy_from_slice(&kyber_id.to_le_bytes());
        w[KEM_LEN_OFFSET..KEM_LEN_OFFSET + 2]
            .copy_from_slice(&(KEM_CIPHERTEXT_LEN as u16).to_le_bytes());
        w.extend(std::iter::repeat_n(ct_byte, KEM_CIPHERTEXT_LEN));
        // kem_identity (len + key) and the sealed message: what must not be readable outside.
        w.extend_from_slice(&(1568u16).to_le_bytes());
        w.extend(std::iter::repeat_n(0x1d, 1568));
        w.extend_from_slice(b"ratchet body");
        w
    }

    fn recipient() -> (StaticSecret, Vec<u8>) {
        let secret = StaticSecret::from([7u8; 32]);
        let public = PublicKey::from(&secret).as_bytes().to_vec();
        (secret, public)
    }

    #[test]
    fn a_first_flight_round_trips_and_costs_six_bytes() {
        let (secret, public) = recipient();
        let key = FirstFlightKey::from_kem_secret(&[3; 32]);
        let w = wire(1_000_007, 0xcc);
        let cert = b"certificate".to_vec();
        let sealed = seal(&key, &public, &w, &cert).unwrap();
        // Today's box: eph + nonce + tag around the certificate, beside the whole wire payload.
        let before = 32 + 12 + 16 + cert.len() + w.len();
        assert_eq!(sealed.len(), before + 6);
        assert_eq!(sealed.len(), FIRST_FLIGHT_OVERHEAD + cert.len() + w.len());
        let h = handshake_of_box(&sealed).unwrap();
        assert_eq!(h.kyber_prekey_id, 1_000_007);
        let opened = open(&key, secret.as_bytes(), &sealed).unwrap();
        assert_eq!(opened.certificate, cert);
        assert_eq!(opened.wire_payload, w);
    }

    /// Two boxes around one message share the handshake and nothing after it.
    ///
    /// Mutation: a fixed ephemeral seed, or a fixed nonce.
    #[test]
    fn two_first_flights_share_neither_key_nor_nonce() {
        let (_, public) = recipient();
        let key = FirstFlightKey::from_kem_secret(&[3; 32]);
        let sealed = || seal(&key, &public, &wire(5, 0xcc), b"c").unwrap();
        let (a, b) = (sealed(), sealed());
        let eph = AD_LEN - EPH_LEN..AD_LEN;
        let nonce = AD_LEN..AD_LEN + NONCE_LEN;
        assert_eq!(a[..eph.start], b[..eph.start]);
        assert_ne!(a[eph.clone()], b[eph]);
        assert_ne!(a[nonce.clone()], b[nonce]);
    }

    /// FF-1: the initiator's KEM identity key, the ratchet header and the certificate are not
    /// readable outside the box. Mutation: copy the wire payload after the ciphertext unsealed —
    /// this reddens.
    #[test]
    fn nothing_but_the_handshake_is_in_the_clear() {
        let (_, public) = recipient();
        let key = FirstFlightKey::from_kem_secret(&[3; 32]);
        let w = wire(5, 0xcc);
        let sealed = seal(&key, &public, &w, b"cert-cert-cert").unwrap();
        let kem_identity = vec![0x1d; 64];
        assert!(!sealed.windows(64).any(|win| win == kem_identity.as_slice()));
        assert!(!sealed.windows(12).any(|win| win == b"ratchet body"));
        assert!(!sealed.windows(14).any(|win| win == b"cert-cert-cert"));
    }

    #[test]
    fn the_box_needs_both_the_x25519_and_the_ml_kem_halves() {
        let (secret, public) = recipient();
        let key = FirstFlightKey::from_kem_secret(&[3; 32]);
        let sealed = seal(&key, &public, &wire(5, 0xcc), b"c").unwrap();
        let other_kem = FirstFlightKey::from_kem_secret(&[4; 32]);
        assert!(open(&other_kem, secret.as_bytes(), &sealed).is_err());
        assert!(open(&key, &[8u8; 32], &sealed).is_err());
    }

    #[test]
    fn a_swapped_ciphertext_does_not_open() {
        let (secret, public) = recipient();
        let key = FirstFlightKey::from_kem_secret(&[3; 32]);
        let mut sealed = seal(&key, &public, &wire(5, 0xcc), b"c").unwrap();
        sealed[ID_LEN + 10] ^= 1;
        assert!(open(&key, secret.as_bytes(), &sealed).is_err());
        let mut sealed = seal(&key, &public, &wire(5, 0xcc), b"c").unwrap();
        sealed[0] ^= 1;
        assert!(open(&key, secret.as_bytes(), &sealed).is_err());
    }

    /// Known answer, checked against an independent implementation (Python `cryptography`,
    /// 2026-10-01): ff_key from a 32-byte 0x03 secret, recipient secret 0x07…, eph seed 0x11…,
    /// nonce 0x22…, wire = `wire(5, 0xcc)`, certificate "c". SHA-256 of the whole box.
    #[test]
    fn the_box_matches_its_known_answer() {
        let (secret, public) = recipient();
        let key = FirstFlightKey::from_kem_secret(&[3; 32]);
        let sealed = seal_with(
            &key,
            &public,
            &wire(5, 0xcc),
            b"c",
            &[0x11; 32],
            &[0x22; 12],
        )
        .unwrap();
        assert_eq!(hex::encode(Sha256::digest(&sealed)), KAT_SHA256);
        assert_eq!(
            open(&key, secret.as_bytes(), &sealed).unwrap().wire_payload,
            wire(5, 0xcc)
        );
    }
    const KAT_SHA256: &str = "052358e65c8ad3b9a36f78477627e8bb85f8fcb5dc037e959405bda30155f446";

    #[test]
    fn a_payload_without_a_handshake_is_not_sealed() {
        let (_, public) = recipient();
        let key = FirstFlightKey::from_kem_secret(&[3; 32]);
        let mut w = vec![0u8; HEADER_SIZE];
        w.extend_from_slice(b"mid-ratchet");
        assert!(seal(&key, &public, &w, b"c").is_err());
    }

    /// A box around any `body`, framed and keyed as `seal_with` frames and keys one — for the
    /// bodies `seal` never writes. Pinned to `seal_with` below, so it cannot drift from it.
    fn box_around(
        key: &FirstFlightKey,
        recipient_public: &[u8],
        kyber_id: u32,
        body: &[u8],
    ) -> Vec<u8> {
        let kem = vec![0xcc; KEM_CIPHERTEXT_LEN];
        let ephemeral = StaticSecret::from([0x11; 32]);
        let eph = PublicKey::from(&ephemeral);
        let dh =
            ephemeral.diffie_hellman(&PublicKey::from(as_key32(recipient_public, "r").unwrap()));
        let box_key = box_key(dh.as_bytes(), key, eph.as_bytes(), &kem);
        let mut out = Vec::new();
        out.extend_from_slice(&kyber_id.to_be_bytes());
        out.extend_from_slice(&kem);
        out.extend_from_slice(eph.as_bytes());
        let sealed = aead_box::seal_with_nonce(&box_key, &[0x22; NONCE_LEN], &out, body).unwrap();
        out.extend_from_slice(&sealed);
        out
    }

    fn opened_body(body: &[u8]) -> Result<OpenedFirstFlight, CryptoError> {
        let (secret, public) = recipient();
        let key = FirstFlightKey::from_kem_secret(&[3; 32]);
        open(&key, secret.as_bytes(), &box_around(&key, &public, 5, body))
    }

    fn refused_as(result: Result<OpenedFirstFlight, CryptoError>, what: &str) -> bool {
        matches!(result, Err(CryptoError::InvalidInputError(m)) if m.contains(what))
    }

    #[test]
    fn the_test_box_is_the_box_seal_makes() {
        let (_, public) = recipient();
        let key = FirstFlightKey::from_kem_secret(&[3; 32]);
        let w = wire(5, 0xcc);
        let mut body = vec![0, 1, b'c'];
        body.extend_from_slice(&w[..HEADER_SIZE]);
        body.extend_from_slice(&w[HEADER_SIZE + KEM_CIPHERTEXT_LEN..]);
        assert_eq!(
            box_around(&key, &public, 5, &body),
            seal_with(&key, &public, &w, b"c", &[0x11; 32], &[0x22; 12]).unwrap()
        );
    }

    /// A payload shorter than the fixed header carries no handshake, and is read no further.
    ///
    /// Mutation: `<` → `==` in `handshake_of_wire` — a short payload is sliced past its end;
    /// this reddens.
    #[test]
    fn a_payload_shorter_than_its_header_carries_no_handshake() {
        for len in 0..HEADER_SIZE {
            assert!(handshake_of_wire(&vec![0u8; len]).is_none(), "{len} bytes");
        }
    }

    /// The handshake is read before the box opens, so the length that holds it is checked first:
    /// every shorter input is refused, and the shortest that holds it is read.
    ///
    /// Mutation: `<` → `==` or `<=` in `handshake_of_box`, or any `+` in its bound → `-`/`*` —
    /// this reddens.
    #[test]
    fn the_handshake_is_read_from_exactly_the_bytes_that_hold_it() {
        let min = AD_LEN + aead_box::OVERHEAD;
        for len in 0..min {
            assert!(
                handshake_of_box(&vec![0u8; len]).is_err(),
                "{len} bytes read"
            );
        }
        let mut shortest = vec![0u8; min];
        shortest[..ID_LEN].copy_from_slice(&9u32.to_be_bytes());
        assert_eq!(handshake_of_box(&shortest).unwrap().kyber_prekey_id, 9);
    }

    /// A body that opens is still the sender's to shape. One too short for its own length
    /// fields is refused by name, never read past its end.
    ///
    /// Mutation: `<` → `==` in either length check of `open` — a short body is sliced past its
    /// end and panics; `<` → `<=` in the first — a two-byte body is called lengthless. Both
    /// redden.
    #[test]
    fn a_body_shorter_than_its_own_lengths_is_refused() {
        assert!(refused_as(opened_body(&[]), "no certificate length"));
        assert!(refused_as(opened_body(&[0]), "no certificate length"));
        assert!(refused_as(opened_body(&[0, 0]), "body too short"));
        assert!(refused_as(
            opened_body(&[0xff, 0xff, 1, 2, 3]),
            "body too short"
        ));
        let mut short_header = vec![0, 0];
        short_header.extend_from_slice(&wire(5, 0xcc)[..HEADER_SIZE - 1]);
        assert!(refused_as(opened_body(&short_header), "body too short"));
    }

    /// The header inside must name the handshake outside on both counts: its prekey id and its
    /// ciphertext length, each refused alone.
    ///
    /// Mutation: `||` → `&&` in `open` — this reddens.
    #[test]
    fn an_inner_header_naming_another_handshake_is_refused_on_either_field() {
        let body_with = |header: &[u8]| {
            let mut body = vec![0, 0];
            body.extend_from_slice(header);
            body.extend_from_slice(b"ratchet body");
            body
        };
        let right = wire(5, 0xcc)[..HEADER_SIZE].to_vec();
        assert!(opened_body(&body_with(&right)).is_ok());

        let other_id = wire(6, 0xcc)[..HEADER_SIZE].to_vec();
        assert!(refused_as(
            opened_body(&body_with(&other_id)),
            "another handshake"
        ));

        let mut other_len = right.clone();
        other_len[KEM_LEN_OFFSET..KEM_LEN_OFFSET + 2]
            .copy_from_slice(&((KEM_CIPHERTEXT_LEN - 1) as u16).to_le_bytes());
        assert!(refused_as(
            opened_body(&body_with(&other_len)),
            "another handshake"
        ));
    }
}
