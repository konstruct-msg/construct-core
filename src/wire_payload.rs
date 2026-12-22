//! Wire payload format for encrypted messages sent over gRPC.
//!
//! This module implements the binary framing used by both iOS and Android clients.
//! Centralising it in the Rust core ensures byte-perfect interop and avoids
//! duplicating the format in each platform SDK.
//!
//! # Layout (little-endian)
//! ```text
//! [4 bytes]  message_number        (u32 LE)
//! [32 bytes] dh_public_key         (X25519 ephemeral public key)
//! [4 bytes]  one_time_prekey_id    (u32 LE; 0 = no OTPK used)
//! [4 bytes]  kyber_otpk_id         (u32 LE; 0 = Kyber SPK used; >0 = Kyber OTPK ID)
//! [2 bytes]  kem_ciphertext_len    (u16 LE; 0 = no PQC)
//! [4 bytes]  previous_chain_length (u32 LE; DR PN field for out-of-order recovery)
//! [2 bytes]  suite_id              (u16 LE; crypto-suite identifier; bit 0x0100 = PQXDH v2)
//! [N bytes]  kem_ciphertext        (present only when kem_ciphertext_len > 0)
//! [2+N]      kem_identity          (u16 LE len + key; only with KEM_IDENTITY_FLAG)
//! [2+N]      identity_proof_ct     (u16 LE len + ciphertext; only with IDENTITY_PROOF_FLAG)
//! [..]       PQ-ratchet section    (suite 4 only; see `pack`)
//! [rest]     sealed_box            (nonce || ciphertext || auth_tag)
//! ```
//!
//! The server stores and forwards the payload opaquely without inspecting its contents.

use crate::byte_reader::{ByteReader, CutShort};
use crate::suite_id::SuiteID;
use ratchet::{AD_VERSION_HEADER, AD_VERSION_LEGACY, PqRatchetWireField};

/// Set in the wire `suite_id` of every message that carries a PQXDH v2 handshake (a KEM
/// ciphertext): the initiator's first flight. The low byte stays the ratchet suite; `unpack`
/// strips the bit, so everything past the wire sees the suite the AEAD authenticated.
///
/// Why a bit when there is no compatibility to keep: an older core would otherwise derive a
/// classical key, fail the AEAD and read the result as corruption (heal). `0x0101`/`0x0103` is a
/// suite id it rejects outright.
pub const PQXDH_V2_FLAG: u16 = 0x0100;
/// Set with `PQXDH_V2_FLAG` on every first-flight message: the initiator's ML-KEM-1024 identity
/// key follows the KEM ciphertext. Mandatory — a first flight without it is refused by the
/// responder (decisions/responder-authenticates-initiator-by-kem.md).
pub const KEM_IDENTITY_FLAG: u16 = 0x0200;
/// Set on a responder's messages until the initiator proves itself: the ML-KEM-1024 answer to the
/// initiator's identity key follows.
pub const IDENTITY_PROOF_FLAG: u16 = 0x0400;
/// The sealed box was authenticated with AD v4. The receiver rebuilds that version of the
/// associated data; an older core sees an unknown suite and refuses (TODO 192).
pub const AD_V4_FLAG: u16 = 0x0800;

/// Every bit the wire uses above the ratchet suite; stripped by `unpack`.
const WIRE_FLAGS: u16 = PQXDH_V2_FLAG | KEM_IDENTITY_FLAG | IDENTITY_PROOF_FLAG | AD_V4_FLAG;
/// Size of the KEM identity key and of the answer to it (ML-KEM-1024).
const KEM_IDENTITY_OBJECT_SIZE: usize = 1568;

/// Fixed header size: everything before the KEM ciphertext.
pub const HEADER_SIZE: usize = 4 + DH_KEY_SIZE + 4 + 4 + 2 + 4 + 2;

/// Where the Kyber prekey id and the KEM ciphertext length sit in the fixed header — read by the
/// first-flight box (`crypto::sealed_sender::first_flight`), which lifts the ciphertext out.
pub(crate) const KYBER_PREKEY_ID_OFFSET: usize = 4 + DH_KEY_SIZE + 4;
pub(crate) const KEM_LEN_OFFSET: usize = KYBER_PREKEY_ID_OFFSET + 4;
const DH_KEY_SIZE: usize = 32;

/// The PQ-ratchet suite, as the wire carries it.
const PQ_RATCHET_SUITE: u16 = SuiteID::PQ_RATCHET.as_u16();

/// Wire declarations shared with the ratchet. The existing public paths are re-exported there.
pub(crate) mod ratchet {
    use serde::{Deserialize, Serialize};

    /// Legacy associated data, version 3 (session ID derived with the sorted device IDs).
    /// The version is the first byte of the associated data, which is never sent directly.
    pub const AD_VERSION_LEGACY: u8 = 3;
    /// Associated data version 4: v3 plus the previous chain length (BE32), suite ID (BE16),
    /// sparse PQ-ratchet field and identity-proof ciphertext. These header fields were not
    /// authenticated in v3 (TODO 192).
    pub const AD_VERSION_HEADER: u8 = 4;

    /// The optional sparse PQ-ratchet field carried alongside the `pq_message_epoch` tag.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub enum PqRatchetWireField {
        /// Initiator's fresh ML-KEM-768 public key (1184 bytes) proposing epoch `epoch`.
        PublicKey { epoch: u32, key: Vec<u8> },
        /// Responder's ML-KEM-768 ciphertext (1088 bytes) completing epoch `epoch`.
        /// `ek_hash` identifies which encapsulation key it was built against.
        Ciphertext {
            epoch: u32,
            ek_hash: [u8; 8],
            ct: Vec<u8>,
        },
    }
}

/// One ratchet message as the wire carries it: what `pack` writes and `unpack` reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WireMessage {
    /// The number of this message in the sending chain.
    pub message_number: u32,
    /// The sender's X25519 ratchet key.
    pub dh_public_key: [u8; DH_KEY_SIZE],
    /// The one-time prekey the handshake used; 0 = none.
    pub one_time_prekey_id: u32,
    /// The Kyber prekey `kem_ciphertext` is for; 0 = none.
    pub kyber_otpk_id: u32,
    /// Double Ratchet PN: how many messages the previous sending chain had. Recovers the messages
    /// that arrive out of order.
    pub previous_chain_length: u32,
    /// The ratchet suite, without the wire's own flags.
    pub suite_id: u16,
    /// ML-KEM-1024 ciphertext (1568 bytes): the handshake, on the initiator's first flight only.
    pub kem_ciphertext: Option<Vec<u8>>,
    /// The initiator's ML-KEM-1024 identity key (1568 bytes), with `kem_ciphertext` only.
    pub kem_identity: Option<Vec<u8>>,
    /// The responder's ML-KEM-1024 answer to that key (1568 bytes), until the initiator has proved
    /// itself.
    pub identity_proof_ciphertext: Option<Vec<u8>>,
    /// Suite 4 only: the PQ epoch whose chain keyed this message (0 = the DR key alone).
    pub pq_message_epoch: u32,
    /// Suite 4 only: the index of this message's key in the sender's chain of that epoch.
    pub pq_key_index: u32,
    /// Suite 4 only: the sparse ratchet's public key or ciphertext, when the message carries one.
    pub pq_ratchet_field: Option<PqRatchetWireField>,
    /// The version of the associated data the sealed box was authenticated with: 4 sets
    /// `AD_V4_FLAG`, anything lower is the legacy 3.
    pub ad_version: u8,
    /// `nonce || ciphertext || auth_tag`.
    pub sealed_box: Vec<u8>,
}

/// Write one message. The flags are the wire's business: they follow from what is present, and a
/// flag bit in `suite_id` is dropped.
///
/// The PQ-ratchet section (suite 4; before the sealed box):
/// ```text
/// [4 bytes] pq_message_epoch (u32 LE)
/// [1–5 B]   pq_key_index (LEB128, minimal)
/// [1 byte]  field type: 0 = none, 1 = EK, 2 = CT
/// type 1:   [4B field epoch][2B len][len bytes EK]
/// type 2:   [4B field epoch][8B ek_hash][2B len][len bytes CT]
/// ```
pub fn pack(m: &WireMessage) -> Result<Vec<u8>, WirePayloadError> {
    let kem = m.kem_ciphertext.as_deref().unwrap_or_default();
    let kem_len = u16::try_from(kem.len()).map_err(|_| WirePayloadError::KemTooLarge(kem.len()))?;
    if m.kem_identity.is_some() && kem.is_empty() {
        return Err(WirePayloadError::KemIdentityWithoutHandshake);
    }

    let suite_id = m.suite_id & !WIRE_FLAGS;
    let mut wire_suite_id = suite_id;
    for (present, flag) in [
        (m.ad_version >= AD_VERSION_HEADER, AD_V4_FLAG),
        (!kem.is_empty(), PQXDH_V2_FLAG),
        (m.kem_identity.is_some(), KEM_IDENTITY_FLAG),
        (m.identity_proof_ciphertext.is_some(), IDENTITY_PROOF_FLAG),
    ] {
        if present {
            wire_suite_id |= flag;
        }
    }

    let mut out = Vec::with_capacity(HEADER_SIZE + kem.len() + 10 + m.sealed_box.len());
    out.extend_from_slice(&m.message_number.to_le_bytes());
    out.extend_from_slice(&m.dh_public_key);
    out.extend_from_slice(&m.one_time_prekey_id.to_le_bytes());
    out.extend_from_slice(&m.kyber_otpk_id.to_le_bytes());
    out.extend_from_slice(&kem_len.to_le_bytes());
    out.extend_from_slice(&m.previous_chain_length.to_le_bytes());
    out.extend_from_slice(&wire_suite_id.to_le_bytes());
    out.extend_from_slice(kem);
    for object in [&m.kem_identity, &m.identity_proof_ciphertext] {
        let Some(object) = object else { continue };
        if object.len() != KEM_IDENTITY_OBJECT_SIZE {
            return Err(WirePayloadError::KemIdentityObjectSize(object.len()));
        }
        write_sized(&mut out, object)?;
    }
    if suite_id == PQ_RATCHET_SUITE {
        out.extend_from_slice(&m.pq_message_epoch.to_le_bytes());
        write_leb128(&mut out, m.pq_key_index);
        match &m.pq_ratchet_field {
            None => out.push(0),
            Some(PqRatchetWireField::PublicKey { epoch, key }) => {
                out.push(1);
                out.extend_from_slice(&epoch.to_le_bytes());
                write_sized(&mut out, key)?;
            }
            Some(PqRatchetWireField::Ciphertext { epoch, ek_hash, ct }) => {
                out.push(2);
                out.extend_from_slice(&epoch.to_le_bytes());
                out.extend_from_slice(ek_hash);
                write_sized(&mut out, ct)?;
            }
        }
    }
    out.extend_from_slice(&m.sealed_box);
    Ok(out)
}

/// Read one message. Everything is strict: the payload comes from the network, and only `pack`
/// writes it.
pub fn unpack(data: &[u8]) -> Result<WireMessage, WirePayloadError> {
    let mut r = ByteReader::new(data);
    let message_number = r.u32_le()?;
    let dh_public_key = r.array()?;
    let one_time_prekey_id = r.u32_le()?;
    let kyber_otpk_id = r.u32_le()?;
    let kem_len = usize::from(r.u16_le()?);
    let previous_chain_length = r.u32_le()?;
    let wire_suite_id = r.u16_le()?;

    let flag = |flag: u16| wire_suite_id & flag != 0;
    let suite_id = wire_suite_id & !WIRE_FLAGS;
    if flag(PQXDH_V2_FLAG) != (kem_len > 0) {
        return Err(WirePayloadError::PqxdhFlagMismatch);
    }
    if flag(KEM_IDENTITY_FLAG) && kem_len == 0 {
        return Err(WirePayloadError::KemIdentityWithoutHandshake);
    }
    // Suite 3 had no key index: read as suite 4 its section would shift every later byte.
    if suite_id == SuiteID::RETIRED_PQ_RATCHET_V1 {
        return Err(WirePayloadError::RetiredSuite(suite_id));
    }

    let kem_ciphertext = match kem_len {
        0 => None,
        n => Some(r.take(n)?.to_vec()),
    };
    let kem_identity = r.kem_identity_object(flag(KEM_IDENTITY_FLAG))?;
    let identity_proof_ciphertext = r.kem_identity_object(flag(IDENTITY_PROOF_FLAG))?;

    let (mut pq_message_epoch, mut pq_key_index, mut pq_ratchet_field) = (0, 0, None);
    if suite_id == PQ_RATCHET_SUITE {
        pq_message_epoch = r.u32_le()?;
        pq_key_index = r.leb128()?;
        if pq_message_epoch == 0 && pq_key_index != 0 {
            return Err(WirePayloadError::PqKeyIndexWithoutEpoch(pq_key_index));
        }
        let field_type = r.u8()?;
        pq_ratchet_field = match field_type {
            0 => None,
            1 => Some(PqRatchetWireField::PublicKey {
                epoch: r.u32_le()?,
                key: r.sized()?.to_vec(),
            }),
            2 => Some(PqRatchetWireField::Ciphertext {
                epoch: r.u32_le()?,
                ek_hash: r.array()?,
                ct: r.sized()?.to_vec(),
            }),
            other => return Err(WirePayloadError::InvalidPqFieldType(other)),
        };
    }

    let sealed_box = r.rest().to_vec();
    if sealed_box.is_empty() {
        return Err(WirePayloadError::TooShort(data.len()));
    }
    Ok(WireMessage {
        message_number,
        dh_public_key,
        one_time_prekey_id,
        kyber_otpk_id,
        previous_chain_length,
        suite_id,
        kem_ciphertext,
        kem_identity,
        identity_proof_ciphertext,
        pq_message_epoch,
        pq_key_index,
        pq_ratchet_field,
        ad_version: if flag(AD_V4_FLAG) {
            AD_VERSION_HEADER
        } else {
            AD_VERSION_LEGACY
        },
        sealed_box,
    })
}

impl From<CutShort> for WirePayloadError {
    fn from(CutShort(len): CutShort) -> Self {
        Self::TooShort(len)
    }
}

/// The fields only this format has.
impl<'a> ByteReader<'a> {
    fn u16_le(&mut self) -> Result<u16, CutShort> {
        self.array().map(u16::from_le_bytes)
    }

    fn u32_le(&mut self) -> Result<u32, CutShort> {
        self.array().map(u32::from_le_bytes)
    }

    /// Bytes behind their u16 length (`write_sized`).
    fn sized(&mut self) -> Result<&'a [u8], CutShort> {
        let len = self.u16_le()?;
        self.take(usize::from(len))
    }

    fn kem_identity_object(&mut self, present: bool) -> Result<Option<Vec<u8>>, WirePayloadError> {
        if !present {
            return Ok(None);
        }
        let len = usize::from(self.u16_le()?);
        if len != KEM_IDENTITY_OBJECT_SIZE {
            return Err(WirePayloadError::KemIdentityObjectSize(len));
        }
        Ok(Some(self.take(len)?.to_vec()))
    }

    /// Reads a `u32` written by `write_leb128`, and only that: at most five bytes, no bits beyond
    /// 32, and no trailing zero group. The value is bound in the AD, but its bytes are not — a
    /// second encoding of the same number would let a relay alter a message without breaking it.
    fn leb128(&mut self) -> Result<u32, WirePayloadError> {
        let mut value = 0;
        for i in 0..5 {
            let byte = self.u8()?;
            let group = u32::from(byte & 0x7f);
            if i == 4 && group > 0x0f {
                break;
            }
            value |= group << (7 * i);
            if byte & 0x80 == 0 {
                if i > 0 && byte == 0 {
                    break;
                }
                return Ok(value);
            }
        }
        Err(WirePayloadError::NonCanonicalKeyIndex)
    }
}

/// `bytes` behind their length as a u16.
fn write_sized(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), WirePayloadError> {
    let len =
        u16::try_from(bytes.len()).map_err(|_| WirePayloadError::PqFieldTooLarge(bytes.len()))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Unsigned LEB128: seven bits per byte, low first, high bit = more follows.
fn write_leb128(out: &mut Vec<u8>, mut value: u32) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

#[derive(Debug, thiserror::Error)]
pub enum WirePayloadError {
    #[error("KEM ciphertext too large: {0} bytes (max 65535)")]
    KemTooLarge(usize),
    #[error("PQ ratchet field too large: {0} bytes (max 65535)")]
    PqFieldTooLarge(usize),
    #[error("Invalid PQ ratchet field type: {0}")]
    InvalidPqFieldType(u8),
    #[error("Payload too short: {0} bytes")]
    TooShort(usize),
    #[error("the PQXDH v2 flag and a KEM ciphertext come only together")]
    PqxdhFlagMismatch,
    #[error("a KEM identity key outside a handshake header")]
    KemIdentityWithoutHandshake,
    #[error("KEM identity key or answer of {0} bytes (expected 1568)")]
    KemIdentityObjectSize(usize),
    #[error("suite {0} is retired: this build reads only the per-message PQ ratchet (suite 4)")]
    RetiredSuite(u16),
    #[error("PQ key index {0} on a message with no PQ epoch")]
    PqKeyIndexWithoutEpoch(u32),
    #[error("PQ key index is not minimal LEB128")]
    NonCanonicalKeyIndex,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_sealed_box(n: u8) -> Vec<u8> {
        // 12-byte nonce + 32-byte ciphertext + 16-byte tag = 60 bytes
        vec![n; 60]
    }

    /// PQXDH v2: a KEM ciphertext sets the flag on the wire and nowhere else; `unpack` strips it
    /// back off. A caller cannot set it without a ciphertext, and the wire cannot carry one
    /// without the other.
    ///
    /// Mutation: check either half of the pair alone in `unpack` — the other one reddens.
    #[test]
    fn the_pqxdh_v2_flag_follows_the_ciphertext() {
        let dh_key = [0xAA; 32];
        let sealed = make_sealed_box(0xBB);
        let kem = vec![0x44; 1568];

        let packed = pack(&WireMessage {
            dh_public_key: dh_key,
            kyber_otpk_id: 1_000_001,
            suite_id: 4,
            kem_ciphertext: Some(kem.clone()),
            sealed_box: sealed.clone(),
            ..Default::default()
        })
        .unwrap();
        let wire_suite =
            u16::from_le_bytes(packed[HEADER_SIZE - 2..HEADER_SIZE].try_into().unwrap());
        assert_eq!(
            wire_suite,
            4 | PQXDH_V2_FLAG,
            "an older core sees suite 0x0104 and refuses"
        );
        let decoded = unpack(&packed).unwrap();
        assert_eq!(
            decoded.suite_id, 4,
            "stripped: the AEAD authenticated the PQ-ratchet suite"
        );
        assert_eq!(decoded.kem_ciphertext.as_deref(), Some(kem.as_slice()));

        let plain = pack(&WireMessage {
            dh_public_key: dh_key,
            message_number: 1,
            suite_id: 4 | PQXDH_V2_FLAG,
            sealed_box: sealed.clone(),
            ..Default::default()
        })
        .unwrap();
        let decoded = unpack(&plain).unwrap();
        assert!(
            decoded.kem_ciphertext.is_none(),
            "the caller's bit is not the wire's"
        );
        assert_eq!(decoded.suite_id, 4);

        let mut forged = plain.clone();
        forged[HEADER_SIZE - 2..HEADER_SIZE].copy_from_slice(&(4 | PQXDH_V2_FLAG).to_le_bytes());
        assert!(matches!(
            unpack(&forged),
            Err(WirePayloadError::PqxdhFlagMismatch)
        ));
        let mut stripped = packed.clone();
        stripped[HEADER_SIZE - 2..HEADER_SIZE].copy_from_slice(&4u16.to_le_bytes());
        assert!(matches!(
            unpack(&stripped),
            Err(WirePayloadError::PqxdhFlagMismatch)
        ));
    }

    /// The KEM identity key rides only in a handshake header, the answer to it on any message.
    /// Both survive the round trip ahead of the PQ-ratchet section, their flags follow presence, and
    /// a key outside a handshake or an object of the wrong size is refused both ways.
    #[test]
    fn the_kem_identity_and_its_answer_round_trip() {
        let dh_key = [0xAA; 32];
        let sealed = make_sealed_box(0xBB);
        let (kem, ikk, answer) = (vec![0x44; 1568], vec![0x55; 1568], vec![0x66; 1568]);
        let field = PqRatchetWireField::PublicKey {
            epoch: 2,
            key: vec![7; 1184],
        };
        let suite_of =
            |p: &[u8]| u16::from_le_bytes(p[HEADER_SIZE - 2..HEADER_SIZE].try_into().unwrap());

        let first = pack(&WireMessage {
            dh_public_key: dh_key,
            kyber_otpk_id: 1,
            suite_id: 4,
            kem_ciphertext: Some(kem.clone()),
            kem_identity: Some(ikk.clone()),
            sealed_box: sealed.clone(),
            pq_ratchet_field: Some(field.clone()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(suite_of(&first), 4 | PQXDH_V2_FLAG | KEM_IDENTITY_FLAG);
        let d = unpack(&first).unwrap();
        assert_eq!(d.suite_id, 4);
        assert_eq!(d.kem_identity.as_deref(), Some(ikk.as_slice()));
        assert_eq!(d.identity_proof_ciphertext, None);
        assert_eq!(d.pq_ratchet_field, Some(field));
        assert_eq!(d.sealed_box, sealed);

        let reply = pack(&WireMessage {
            dh_public_key: dh_key,
            message_number: 1,
            suite_id: 4,
            identity_proof_ciphertext: Some(answer.clone()),
            sealed_box: sealed.clone(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(suite_of(&reply), 4 | IDENTITY_PROOF_FLAG);
        let d = unpack(&reply).unwrap();
        assert!(d.kem_ciphertext.is_none());
        assert_eq!(
            d.identity_proof_ciphertext.as_deref(),
            Some(answer.as_slice())
        );
        assert_eq!(d.sealed_box, sealed);

        assert!(matches!(
            pack(&WireMessage {
                dh_public_key: dh_key,
                message_number: 1,
                suite_id: 4,
                kem_identity: Some(ikk.clone()),
                sealed_box: sealed.clone(),
                ..Default::default()
            }),
            Err(WirePayloadError::KemIdentityWithoutHandshake)
        ));
        let mut forged = reply.clone();
        forged[HEADER_SIZE - 2..HEADER_SIZE]
            .copy_from_slice(&(3 | KEM_IDENTITY_FLAG).to_le_bytes());
        assert!(matches!(
            unpack(&forged),
            Err(WirePayloadError::KemIdentityWithoutHandshake)
        ));
        assert!(matches!(
            pack(&WireMessage {
                dh_public_key: dh_key,
                message_number: 1,
                suite_id: 4,
                identity_proof_ciphertext: Some(vec![0u8; 100]),
                sealed_box: sealed.clone(),
                ..Default::default()
            }),
            Err(WirePayloadError::KemIdentityObjectSize(100))
        ));
    }

    #[test]
    fn round_trip_no_pqc() {
        let dh_key = [0xAA; 32];
        let sealed = make_sealed_box(0xBB);
        let packed = pack(&WireMessage {
            dh_public_key: dh_key,
            message_number: 7,
            one_time_prekey_id: 42,
            previous_chain_length: 3,
            suite_id: 1,
            sealed_box: sealed.clone(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(packed.len(), HEADER_SIZE + sealed.len());

        let decoded = unpack(&packed).unwrap();
        assert_eq!(decoded.message_number, 7);
        assert_eq!(decoded.dh_public_key, dh_key);
        assert_eq!(decoded.one_time_prekey_id, 42);
        assert_eq!(decoded.kyber_otpk_id, 0);
        assert_eq!(decoded.previous_chain_length, 3);
        assert_eq!(decoded.suite_id, 1);
        assert!(decoded.kem_ciphertext.is_none());
        assert_eq!(decoded.pq_message_epoch, 0);
        assert!(decoded.pq_ratchet_field.is_none());
        assert_eq!(decoded.sealed_box, sealed);
    }

    #[test]
    fn round_trip_with_pqc() {
        let dh_key = [0x11; 32];
        let kem_ct = vec![0x22; 1088]; // ML-KEM-768 ciphertext size
        let sealed = make_sealed_box(0x33);
        let packed = pack(&WireMessage {
            dh_public_key: dh_key,
            one_time_prekey_id: 99,
            kyber_otpk_id: 5,
            suite_id: 1,
            kem_ciphertext: Some(kem_ct.clone()),
            sealed_box: sealed.clone(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(packed.len(), HEADER_SIZE + kem_ct.len() + sealed.len());

        let decoded = unpack(&packed).unwrap();
        assert_eq!(decoded.message_number, 0);
        assert_eq!(decoded.one_time_prekey_id, 99);
        assert_eq!(decoded.kyber_otpk_id, 5);
        assert_eq!(decoded.previous_chain_length, 0);
        assert_eq!(decoded.suite_id, 1);
        assert_eq!(decoded.kem_ciphertext.as_deref(), Some(kem_ct.as_slice()));
        assert_eq!(decoded.sealed_box, sealed);
    }

    #[test]
    fn too_short_returns_error() {
        assert!(unpack(&[0u8; 10]).is_err());
    }

    #[test]
    fn round_trip_pq_ratchet_no_field() {
        let dh_key = [0x11; 32];
        let sealed = make_sealed_box(0x44);
        let packed = pack(&WireMessage {
            dh_public_key: dh_key,
            message_number: 3,
            previous_chain_length: 1,
            suite_id: 4,
            sealed_box: sealed.clone(),
            pq_message_epoch: 7,
            ..Default::default()
        })
        .unwrap();
        // header + 6-byte PQ section (epoch + index 0 in one LEB128 byte + type 0)
        assert_eq!(packed.len(), HEADER_SIZE + 6 + sealed.len());

        let decoded = unpack(&packed).unwrap();
        assert_eq!(decoded.suite_id, 4);
        assert_eq!(decoded.pq_message_epoch, 7);
        assert!(decoded.pq_ratchet_field.is_none());
        assert_eq!(decoded.sealed_box, sealed);
    }

    #[test]
    fn round_trip_pq_ratchet_public_key_field() {
        let dh_key = [0x11; 32];
        let sealed = make_sealed_box(0x55);
        let ek = vec![0x66; 1184];
        let field = PqRatchetWireField::PublicKey {
            epoch: 8,
            key: ek.clone(),
        };
        let packed = pack(&WireMessage {
            dh_public_key: dh_key,
            message_number: 3,
            previous_chain_length: 1,
            suite_id: 4,
            sealed_box: sealed.clone(),
            pq_message_epoch: 7,
            pq_ratchet_field: Some(field),
            ..Default::default()
        })
        .unwrap();

        let decoded = unpack(&packed).unwrap();
        assert_eq!(decoded.pq_message_epoch, 7);
        match decoded.pq_ratchet_field {
            Some(PqRatchetWireField::PublicKey { epoch, key }) => {
                assert_eq!(epoch, 8);
                assert_eq!(key, ek);
            }
            other => panic!("expected PublicKey field, got {other:?}"),
        }
        assert_eq!(decoded.sealed_box, sealed);
    }

    #[test]
    fn round_trip_pq_ratchet_ciphertext_field() {
        let dh_key = [0x11; 32];
        let sealed = make_sealed_box(0x77);
        let ct = vec![0x88; 1088];
        let ek_hash = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let field = PqRatchetWireField::Ciphertext {
            epoch: 8,
            ek_hash,
            ct: ct.clone(),
        };
        let packed = pack(&WireMessage {
            dh_public_key: dh_key,
            message_number: 3,
            previous_chain_length: 1,
            suite_id: 4,
            sealed_box: sealed.clone(),
            pq_message_epoch: 8,
            pq_ratchet_field: Some(field),
            ..Default::default()
        })
        .unwrap();

        let decoded = unpack(&packed).unwrap();
        assert_eq!(decoded.pq_message_epoch, 8);
        match decoded.pq_ratchet_field {
            Some(PqRatchetWireField::Ciphertext {
                epoch,
                ek_hash: h,
                ct: c,
            }) => {
                assert_eq!(epoch, 8);
                assert_eq!(h, ek_hash);
                assert_eq!(c, ct);
            }
            other => panic!("expected Ciphertext field, got {other:?}"),
        }
        assert_eq!(decoded.sealed_box, sealed);
    }

    /// Every field survives the wire, each with its own value. The message is written out in full,
    /// without `..Default::default()`: a new field does not compile until it is here.
    /// Mutation: `unpack` leaves any one field at its default.
    #[test]
    fn every_field_survives_the_wire() {
        let message = WireMessage {
            dh_public_key: [0x11; 32],
            message_number: 7,
            one_time_prekey_id: 42,
            kyber_otpk_id: 3,
            previous_chain_length: 5,
            suite_id: 4,
            kem_ciphertext: Some(vec![0x22; 1568]),
            kem_identity: Some(vec![0x44; 1568]),
            identity_proof_ciphertext: Some(vec![0x55; 1568]),
            sealed_box: make_sealed_box(0x33),
            pq_message_epoch: 9,
            // Two LEB128 bytes.
            pq_key_index: 300,
            pq_ratchet_field: Some(PqRatchetWireField::PublicKey {
                epoch: 10,
                key: vec![0x5A; 1184],
            }),
            ad_version: 4,
        };
        assert_eq!(unpack(&pack(&message).unwrap()).unwrap(), message);
    }

    #[test]
    fn pq_ratchet_truncated_section_errors() {
        let dh_key = [0x11; 32];
        let sealed = make_sealed_box(0x44);
        let packed = pack(&WireMessage {
            dh_public_key: dh_key,
            message_number: 3,
            previous_chain_length: 1,
            suite_id: 4,
            sealed_box: sealed.clone(),
            pq_message_epoch: 7,
            ..Default::default()
        })
        .unwrap();
        // Cut into the 6-byte PQ section: parsing must fail loudly, not misparse.
        let truncated = &packed[..HEADER_SIZE + 2];
        assert!(matches!(
            unpack(truncated),
            Err(WirePayloadError::TooShort(_))
        ));
    }

    /// A wire payload comes from the network: cut anywhere before its sealed box it is refused
    /// as too short, and never read past its end. Every section is present once across the two
    /// payloads (KEM ciphertext, KEM identity, the answer to it, both PQ-ratchet field types).
    /// Mutation: any bounds check in `unpack` compared with `==`, or its sum taken with `-`/`*`
    /// (a slice past the end panics).
    #[test]
    fn a_payload_cut_before_its_sealed_box_is_too_short_at_every_byte() {
        let dh_key = [0xAA; 32];
        let sealed = make_sealed_box(0xBB);
        let first_flight = pack(&WireMessage {
            dh_public_key: dh_key,
            kyber_otpk_id: 1,
            suite_id: 4,
            kem_ciphertext: Some(vec![0x44; 1568]),
            kem_identity: Some(vec![0x55; 1568]),
            sealed_box: sealed.clone(),
            pq_message_epoch: 1,
            pq_key_index: 300,
            pq_ratchet_field: Some(PqRatchetWireField::PublicKey {
                epoch: 2,
                key: vec![7; 1184],
            }),
            ..Default::default()
        })
        .unwrap();
        let answer = pack(&WireMessage {
            dh_public_key: dh_key,
            message_number: 1,
            suite_id: 4,
            identity_proof_ciphertext: Some(vec![0x66; 1568]),
            sealed_box: sealed.clone(),
            pq_message_epoch: 1,
            pq_ratchet_field: Some(PqRatchetWireField::Ciphertext {
                epoch: 3,
                ek_hash: [9; 8],
                ct: vec![8; 1088],
            }),
            ..Default::default()
        })
        .unwrap();
        for full in [first_flight, answer] {
            assert!(unpack(&full).is_ok());
            for len in 0..=full.len() - sealed.len() {
                assert!(
                    matches!(unpack(&full[..len]), Err(WirePayloadError::TooShort(_))),
                    "cut at {len} of {}",
                    full.len()
                );
            }
        }
    }

    /// Each length the wire writes as a u16 is refused past `u16::MAX` and taken at it.
    /// Mutation: compare a length with `>=` or `==` the limit.
    #[test]
    fn a_length_the_wire_writes_as_u16_fits_up_to_its_max() {
        let dh_key = [0xAA; 32];
        let sealed = make_sealed_box(0xBB);
        let at = vec![1u8; u16::MAX as usize];
        let past = vec![1u8; u16::MAX as usize + 1];
        let with_kem = |kem: &[u8]| {
            pack(&WireMessage {
                dh_public_key: dh_key,
                suite_id: 1,
                kem_ciphertext: Some(kem.to_vec()),
                sealed_box: sealed.clone(),
                ..Default::default()
            })
        };
        assert!(with_kem(&at).is_ok());
        assert!(matches!(
            with_kem(&past),
            Err(WirePayloadError::KemTooLarge(_))
        ));

        let with_field = |field: PqRatchetWireField| {
            pack(&WireMessage {
                dh_public_key: dh_key,
                suite_id: 4,
                sealed_box: sealed.clone(),
                pq_message_epoch: 1,
                pq_ratchet_field: Some(field),
                ..Default::default()
            })
        };
        let key = |key: &Vec<u8>| PqRatchetWireField::PublicKey {
            epoch: 1,
            key: key.clone(),
        };
        let ct = |ct: &Vec<u8>| PqRatchetWireField::Ciphertext {
            epoch: 1,
            ek_hash: [0; 8],
            ct: ct.clone(),
        };
        assert!(with_field(key(&at)).is_ok());
        assert!(matches!(
            with_field(key(&past)),
            Err(WirePayloadError::PqFieldTooLarge(_))
        ));
        assert!(with_field(ct(&at)).is_ok());
        assert!(matches!(
            with_field(ct(&past)),
            Err(WirePayloadError::PqFieldTooLarge(_))
        ));
    }

    /// Verify byte-level layout after format update (52-byte header).
    /// msgNum=1, dh=0x01×32, otpkId=2, kyberOtpkId=0, PN=5, suiteId=1, no PQC, sealed=0xAA×60
    #[test]
    fn known_byte_vector() {
        let dh_key = [0x01; 32];
        let sealed = vec![0xAA; 60];
        let packed = pack(&WireMessage {
            dh_public_key: dh_key,
            message_number: 1,
            one_time_prekey_id: 2,
            previous_chain_length: 5,
            suite_id: 1,
            sealed_box: sealed.clone(),
            ..Default::default()
        })
        .unwrap();

        // message_number = 1 LE → [01 00 00 00]
        assert_eq!(&packed[0..4], &[0x01, 0x00, 0x00, 0x00]);
        // dh_public_key = [01; 32]
        assert_eq!(&packed[4..36], vec![0x01u8; 32].as_slice());
        // otpk_id = 2 LE → [02 00 00 00]
        assert_eq!(&packed[36..40], &[0x02, 0x00, 0x00, 0x00]);
        // kyber_otpk_id = 0 LE → [00 00 00 00]
        assert_eq!(&packed[40..44], &[0x00, 0x00, 0x00, 0x00]);
        // kem_len = 0 LE → [00 00]
        assert_eq!(&packed[44..46], &[0x00, 0x00]);
        // previous_chain_length = 5 LE → [05 00 00 00]
        assert_eq!(&packed[46..50], &[0x05, 0x00, 0x00, 0x00]);
        // suite_id = 1 LE → [01 00]
        assert_eq!(&packed[50..52], &[0x01, 0x00]);
        // sealed box starts at 52
        assert_eq!(&packed[52..], vec![0xAAu8; 60].as_slice());
    }

    /// PQR-2: the key index is LEB128 — one byte below 128, two below 16 384 — and only its
    /// minimal form is read: the AD binds the value, not its bytes, so a second encoding of the
    /// same number would let a relay change a message without breaking it.
    #[test]
    fn the_key_index_is_minimal_leb128() {
        for (value, bytes) in [
            (0u32, vec![0x00]),
            (127, vec![0x7f]),
            (128, vec![0x80, 0x01]),
            (16_383, vec![0xff, 0x7f]),
            (16_384, vec![0x80, 0x80, 0x01]),
            (u32::MAX, vec![0xff, 0xff, 0xff, 0xff, 0x0f]),
        ] {
            let mut out = Vec::new();
            write_leb128(&mut out, value);
            assert_eq!(out, bytes, "{value}");
            let mut r = ByteReader::new(&out);
            assert_eq!(r.leb128().unwrap(), value);
            assert!(r.rest().is_empty(), "{value}");
        }
        for bad in [
            vec![0x80, 0x00],                   // 0 in two bytes
            vec![0xff, 0x80, 0x00],             // 127 padded
            vec![0xff, 0xff, 0xff, 0xff, 0x1f], // beyond 32 bits
            vec![0x80, 0x80, 0x80, 0x80, 0x80], // six bytes
        ] {
            assert!(
                matches!(
                    ByteReader::new(&bad).leb128(),
                    Err(WirePayloadError::NonCanonicalKeyIndex)
                ),
                "{bad:02x?}"
            );
        }
    }

    /// Suite 3 had no key index, so its section read as suite 4 would shift every later byte.
    /// It is refused by name instead; and an index without an epoch is malformed.
    #[test]
    fn suite_3_is_refused_and_an_index_needs_an_epoch() {
        let dh_key = [0x11; 32];
        let sealed = make_sealed_box(0x44);
        let mut packed = pack(&WireMessage {
            dh_public_key: dh_key,
            message_number: 3,
            previous_chain_length: 1,
            suite_id: 1,
            sealed_box: sealed.clone(),
            ..Default::default()
        })
        .unwrap();
        packed[HEADER_SIZE - 2..HEADER_SIZE].copy_from_slice(&3u16.to_le_bytes());
        assert!(matches!(
            unpack(&packed),
            Err(WirePayloadError::RetiredSuite(3))
        ));

        let mut packed = pack(&WireMessage {
            dh_public_key: dh_key,
            message_number: 3,
            previous_chain_length: 1,
            suite_id: 4,
            sealed_box: sealed.clone(),
            ..Default::default()
        })
        .unwrap();
        packed[HEADER_SIZE + 4] = 0x05; // index 5 on epoch 0
        assert!(matches!(
            unpack(&packed),
            Err(WirePayloadError::PqKeyIndexWithoutEpoch(5))
        ));
    }

    /// The wire names the AD version: v4 sets `AD_V4_FLAG`, `unpack` reads it back and strips it
    /// from the suite.
    #[test]
    fn the_wire_names_the_ad_version() {
        let dh_key = [7u8; 32];
        let sealed = vec![9u8; 40];
        let v4 = pack(&WireMessage {
            ad_version: 4,
            dh_public_key: dh_key,
            message_number: 3,
            previous_chain_length: 2,
            suite_id: 1,
            sealed_box: sealed.clone(),
            ..Default::default()
        })
        .unwrap();
        let wire_suite = u16::from_le_bytes(v4[HEADER_SIZE - 2..HEADER_SIZE].try_into().unwrap());
        assert_eq!(
            wire_suite, 0x0801,
            "an older core sees suite 0x0801 and refuses"
        );
        let d = unpack(&v4).unwrap();
        assert_eq!(d.ad_version, 4);
        assert_eq!(d.suite_id, 1, "stripped");
        assert_eq!(d.previous_chain_length, 2);

        let v3 = pack(&WireMessage {
            dh_public_key: dh_key,
            message_number: 3,
            previous_chain_length: 2,
            suite_id: 1,
            sealed_box: sealed.clone(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(unpack(&v3).unwrap().ad_version, 3);
        assert_ne!(v3, v4);
    }
}
