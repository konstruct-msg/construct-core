use super::error::CfeError;
use super::types::CfeMessageType;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::io::{self, Write};

pub const CFE_MAGIC: [u8; 2] = [0x43, 0x46]; // "CF"
pub const CFE_VERSION: u8 = 0x01;
pub const CFE_HEADER_LEN: usize = 16;

/// Largest payload of a message-sized envelope (`Generic`, 256 KiB).
///
/// Plaintext is limited to 64 KiB (`MAX_MESSAGE_SIZE`); after padding, AEAD and the ratchet
/// header a legitimate message envelope is well under 128 KiB. The cap stops an attacker from
/// making the reader allocate multi-MiB buffers before authentication fails.
pub const MAX_PAYLOAD_LEN: usize = 256 * 1024;

/// Largest payload of a state blob (64 MiB): the orchestrator state, a record of the MLS state, a session
/// record and the key stores grow with use and are read back from this device's own secure
/// store, never from the network. Until 0.54.2 every type shared the 256 KiB cap, and only on
/// decode: a state blob that grew past it was written without complaint and refused at the
/// next launch, so the state it held was gone.
pub const MAX_STATE_PAYLOAD_LEN: usize = 64 * 1024 * 1024;

/// The payload cap of `msg_type`, applied on both sides: `encode` refuses to write a blob the
/// reader would refuse, so the writer learns at write time, not the next launch.
pub fn max_payload_len(msg_type: CfeMessageType) -> usize {
    match msg_type {
        CfeMessageType::Generic
        | CfeMessageType::MailboxGapNotice
        | CfeMessageType::FanoutRetryQueue
        | CfeMessageType::ReadSyncState
        | CfeMessageType::IntakePublished
        | CfeMessageType::PrivacyPassWallet
        | CfeMessageType::OwedReceipts
        | CfeMessageType::AccountSuspension
        | CfeMessageType::AccountKey
        | CfeMessageType::PeerAccountTrust
        | CfeMessageType::AccountKeyring
        | CfeMessageType::ClientAuthSession
        | CfeMessageType::ClientBlockWishes
        | CfeMessageType::ClientStickerState
        | CfeMessageType::ClientVeilFronts
        | CfeMessageType::ClientShareDraft
        | CfeMessageType::ClientPhotoUpload => MAX_PAYLOAD_LEN,
        CfeMessageType::PrivateKeys
        | CfeMessageType::SessionState
        | CfeMessageType::OtpkBundle
        | CfeMessageType::OrchestratorState
        | CfeMessageType::KyberPrivateKeys
        | CfeMessageType::MlsRecord => MAX_STATE_PAYLOAD_LEN,
    }
}

/// A checked envelope. The payload is borrowed: it may hold private keys, and a copy of it
/// would stay in memory after the decoded value is wiped.
pub struct CfeEnvelope<'a> {
    pub msg_type: CfeMessageType,
    pub payload: &'a [u8],
}

impl std::fmt::Debug for CfeEnvelope<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}, {} bytes", self.msg_type, self.payload.len())
    }
}

/// Like rmp-serde's to_vec_named writer, allocation failure remains a serialization error.
/// Write is memory-only: the core performs no I/O here.
#[derive(Default)]
struct EncodeBuffer(Vec<u8>);

impl Write for EncodeBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.write_all(bytes)?;
        Ok(bytes.len())
    }

    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.0
            .try_reserve(bytes.len())
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        self.0.extend_from_slice(bytes);
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The flags byte is part of the header format but no flag is defined: it is written as zero
/// and any other value is refused on read.
pub fn encode<T: Serialize>(msg_type: CfeMessageType, value: &T) -> Result<Vec<u8>, CfeError> {
    sealed(msg_type, |out| rmp_serde::encode::write_named(out, value))
}

/// `encode` for a type of another crate, whose byte strings are not marked for serde: without this
/// each byte of a key would be written as a number of its own. Read with `decode_as`.
#[cfg(any(feature = "ios", feature = "mac", feature = "android"))]
pub(crate) fn encode_foreign<T: Serialize + ?Sized>(
    msg_type: CfeMessageType,
    value: &T,
) -> Result<Vec<u8>, CfeError> {
    sealed(msg_type, |out| write_foreign(out, value))
}

/// The bytes alone, without an envelope: a name, or an element of a list that has one.
#[cfg(any(feature = "ios", feature = "mac", feature = "android"))]
pub(crate) fn foreign_bytes<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, CfeError> {
    let mut out = EncodeBuffer::default();
    write_foreign(&mut out, value).map_err(|e| CfeError::SerializeFailed(e.to_string()))?;
    Ok(out.0)
}

#[cfg(any(feature = "ios", feature = "mac", feature = "android"))]
fn write_foreign<T: Serialize + ?Sized>(
    out: &mut EncodeBuffer,
    value: &T,
) -> Result<(), rmp_serde::encode::Error> {
    let mut serializer = rmp_serde::Serializer::new(out)
        .with_struct_map()
        .with_bytes(rmp_serde::config::BytesMode::ForceAll);
    value.serialize(&mut serializer)
}

fn sealed(
    msg_type: CfeMessageType,
    write: impl FnOnce(&mut EncodeBuffer) -> Result<(), rmp_serde::encode::Error>,
) -> Result<Vec<u8>, CfeError> {
    let mut out = EncodeBuffer::default();
    out.write_all(&[0; CFE_HEADER_LEN])
        .map_err(|e| CfeError::SerializeFailed(e.to_string()))?;
    write(&mut out).map_err(|e| CfeError::SerializeFailed(e.to_string()))?;
    let payload_len = out.0.len() - CFE_HEADER_LEN;
    let max = max_payload_len(msg_type);
    if payload_len > max {
        return Err(CfeError::PayloadTooLarge {
            max,
            got: payload_len,
        });
    }

    let crc = crc32fast::hash(&out.0[CFE_HEADER_LEN..]);

    out.0[..2].copy_from_slice(&CFE_MAGIC);
    out.0[2] = CFE_VERSION;
    out.0[3] = msg_type as u8;
    // Flags and reserved bytes stay zero; length and checksum describe the payload only.
    out.0[8..12].copy_from_slice(&(payload_len as u32).to_le_bytes());
    out.0[12..16].copy_from_slice(&crc.to_le_bytes());
    // Queued saves must not retain the writer's growth capacity. Compaction may use realloc,
    // but there is no second payload Vec; Box's slice length fixes the returned capacity.
    Ok(out.0.into_boxed_slice().into_vec())
}

pub fn decode_as<T: DeserializeOwned>(
    data: &[u8],
    expected_type: CfeMessageType,
) -> Result<T, CfeError> {
    let envelope = decode(data)?;
    if envelope.msg_type != expected_type {
        return Err(CfeError::TypeMismatch {
            expected: expected_type,
            got: envelope.msg_type,
        });
    }
    rmp_serde::from_slice(envelope.payload).map_err(|e| CfeError::DeserializeFailed(e.to_string()))
}

/// Check the header, the length and the checksum.
pub fn decode(data: &[u8]) -> Result<CfeEnvelope<'_>, CfeError> {
    if data.len() < CFE_HEADER_LEN {
        return Err(CfeError::TooShort {
            min: CFE_HEADER_LEN,
            got: data.len(),
        });
    }

    if data[0..2] != CFE_MAGIC {
        return Err(CfeError::InvalidMagic);
    }

    let version = data[2];
    if version != CFE_VERSION {
        return Err(CfeError::UnsupportedVersion(version));
    }

    let msg_type_raw = data[3];
    let msg_type =
        CfeMessageType::from_u8(msg_type_raw).ok_or(CfeError::UnknownType(msg_type_raw))?;

    let flags = data[4];
    if flags != 0 {
        return Err(CfeError::UnsupportedFlags(flags));
    }

    if data[5] != 0 || data[6] != 0 || data[7] != 0 {
        return Err(CfeError::InvalidReservedBytes);
    }

    let payload_len = u32::from_le_bytes([data[8], data[9], data[10], data[11]]) as usize;
    let max = max_payload_len(msg_type);
    if payload_len > max {
        return Err(CfeError::PayloadTooLarge {
            max,
            got: payload_len,
        });
    }

    let total_len = CFE_HEADER_LEN + payload_len;
    if data.len() < total_len {
        return Err(CfeError::TruncatedPayload {
            expected: payload_len,
            got: data.len().saturating_sub(CFE_HEADER_LEN),
        });
    }

    let stored_crc = u32::from_le_bytes([data[12], data[13], data[14], data[15]]);
    let payload = &data[CFE_HEADER_LEN..total_len];
    let computed_crc = crc32fast::hash(payload);
    if stored_crc != computed_crc {
        return Err(CfeError::ChecksumMismatch {
            stored: stored_crc,
            computed: computed_crc,
        });
    }

    Ok(CfeEnvelope { msg_type, payload })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
    struct Dummy {
        a: u32,
        b: String,
    }

    /// TODO 296 step 2: keep the named MessagePack bytes and payload-only CRC while
    /// reserving header space before serialization. The CRC is an independent zlib vector.
    #[test]
    fn reserved_header_keeps_the_exact_cfe_bytes_and_serializes_once() {
        use std::cell::Cell;

        struct Counted<'a>(&'a Cell<usize>);
        impl Serialize for Counted<'_> {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                self.0.set(self.0.get() + 1);
                Dummy {
                    a: 42,
                    b: "hello".into(),
                }
                .serialize(serializer)
            }
        }

        let calls = Cell::new(0);
        let actual = encode(CfeMessageType::SessionState, &Counted(&calls)).unwrap();
        // fixmap {"a":42,"b":"hello"}: 12 bytes, CRC32 = 0x2d0d5ef3.
        let expected =
            hex::decode("43460102000000000c000000f35e0d2d82a1612aa162a568656c6c6f").unwrap();
        assert_eq!(actual, expected);
        assert_eq!(
            calls.get(),
            1,
            "a Serialize implementation may have side effects"
        );
        assert_eq!(
            decode_as::<Dummy>(&actual, CfeMessageType::SessionState).unwrap(),
            Dummy {
                a: 42,
                b: "hello".into()
            }
        );
    }

    #[test]
    fn a_serializer_failure_after_writing_is_returned_without_an_envelope() {
        struct Refused;
        impl Serialize for Refused {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                use serde::ser::SerializeSeq;
                let mut sequence = serializer.serialize_seq(Some(2))?;
                sequence.serialize_element(&17u8)?;
                Err(serde::ser::Error::custom("fixture refused"))
            }
        }
        assert!(matches!(encode(CfeMessageType::Generic, &Refused),
            Err(CfeError::SerializeFailed(message)) if message == "fixture refused"));
    }

    #[test]
    fn the_payload_limit_does_not_include_the_reserved_header() {
        // MessagePack bin32 contributes exactly five bytes to this payload.
        let mut blob = vec![9u8; MAX_PAYLOAD_LEN - 5];
        let encoded = encode(CfeMessageType::Generic, &serde_bytes::Bytes::new(&blob)).unwrap();
        assert_eq!(encoded.len(), CFE_HEADER_LEN + MAX_PAYLOAD_LEN);
        assert_eq!(
            u32::from_le_bytes(encoded[8..12].try_into().unwrap()) as usize,
            MAX_PAYLOAD_LEN
        );
        // Exactly at the cap reads back. Mutation: refuse `>=` the cap on read.
        let back: serde_bytes::ByteBuf = decode_as(&encoded, CfeMessageType::Generic).unwrap();
        assert_eq!(back.as_ref(), blob.as_slice());
        blob.push(9);
        assert!(
            matches!(encode(CfeMessageType::Generic, &serde_bytes::Bytes::new(&blob)),
            Err(CfeError::PayloadTooLarge { max, got }) if max == MAX_PAYLOAD_LEN && got == MAX_PAYLOAD_LEN + 1)
        );
    }

    #[test]
    fn test_encode_decode_roundtrip() {
        let msg = Dummy {
            a: 42,
            b: "hello".to_string(),
        };
        let bytes = encode(CfeMessageType::Generic, &msg).expect("encode");
        let decoded: Dummy = decode_as(&bytes, CfeMessageType::Generic).expect("decode_as");
        assert_eq!(decoded, msg);
    }

    #[test]
    fn test_crc_corruption_detected() {
        let msg = Dummy {
            a: 7,
            b: "world".to_string(),
        };
        let mut bytes = encode(CfeMessageType::Generic, &msg).expect("encode");
        let payload_start = CFE_HEADER_LEN;
        bytes[payload_start] ^= 0xFF;
        let err = decode(&bytes).expect_err("must fail");
        assert!(matches!(err, CfeError::ChecksumMismatch { .. }));
    }

    #[test]
    fn json_is_refused() {
        let data = br#"{"key":"a value past the header"}"#;
        let err = decode(data).expect_err("must fail");
        assert!(matches!(err, CfeError::InvalidMagic), "got {err:?}");
    }

    #[test]
    fn test_reserved_bytes_validation() {
        let msg = Dummy {
            a: 1,
            b: "x".to_string(),
        };
        let bytes = encode(CfeMessageType::Generic, &msg).expect("encode");
        // Each reserved byte alone. Mutation: refuse only when all three are set.
        for at in 5..8 {
            let mut set = bytes.clone();
            set[at] = 1;
            let err = decode(&set).expect_err("must fail");
            assert!(matches!(err, CfeError::InvalidReservedBytes), "byte {at}");
        }
    }

    /// The state cap is a value a device's stored blobs grow into; the tests above count from
    /// the constant and would follow a wrong one. Mutation: any change to the product.
    #[test]
    fn the_caps_are_256_kib_and_64_mib() {
        assert_eq!(MAX_PAYLOAD_LEN, 262_144);
        assert_eq!(MAX_STATE_PAYLOAD_LEN, 67_108_864);
    }

    /// `encode` goes through `write_all`, so nothing in this crate calls `write`; a serializer
    /// that does must see every byte taken. Mutation: report fewer bytes than written.
    #[test]
    fn the_encode_buffer_takes_every_byte_it_is_given() {
        let mut buffer = EncodeBuffer::default();
        assert_eq!(buffer.write(b"abc").unwrap(), 3);
        assert_eq!(buffer.write(b"").unwrap(), 0);
        assert_eq!(buffer.0, b"abc");
    }

    #[test]
    fn test_truncated_payload_detected() {
        let msg = Dummy {
            a: 2,
            b: "y".to_string(),
        };
        let bytes = encode(CfeMessageType::Generic, &msg).expect("encode");
        let truncated = &bytes[..bytes.len() - 1];
        let err = decode(truncated).expect_err("must fail");
        assert!(matches!(err, CfeError::TruncatedPayload { .. }));
    }

    #[test]
    fn test_payload_too_large_rejected() {
        let mut bytes = vec![0u8; CFE_HEADER_LEN];
        bytes[0..2].copy_from_slice(&CFE_MAGIC);
        bytes[2] = CFE_VERSION;
        bytes[3] = CfeMessageType::Generic as u8;
        bytes[4] = 0;
        bytes[5] = 0;
        bytes[6] = 0;
        bytes[7] = 0;
        let too_large = (MAX_PAYLOAD_LEN as u32) + 1;
        bytes[8..12].copy_from_slice(&too_large.to_le_bytes());
        bytes[12..16].copy_from_slice(&0u32.to_le_bytes());

        let err = decode(&bytes).expect_err("must fail");
        assert!(matches!(err, CfeError::PayloadTooLarge { .. }));
    }

    #[derive(Serialize, serde::Deserialize, PartialEq, Debug)]
    struct Big {
        #[serde(with = "serde_bytes")]
        blob: Vec<u8>,
    }

    #[test]
    fn a_state_blob_past_256_kib_is_written_and_read_back() {
        let big = Big {
            blob: vec![7u8; MAX_PAYLOAD_LEN + 1],
        };
        for msg_type in [
            CfeMessageType::OrchestratorState,
            CfeMessageType::MlsRecord,
            CfeMessageType::SessionState,
            CfeMessageType::PrivateKeys,
            CfeMessageType::OtpkBundle,
            CfeMessageType::KyberPrivateKeys,
        ] {
            let bytes = encode(msg_type, &big).expect("a state blob is not capped at 256 KiB");
            let back: Big = decode_as(&bytes, msg_type).expect("and reads back");
            assert_eq!(back, big);
        }
    }

    #[test]
    fn a_generic_payload_past_256_kib_is_refused_when_written_not_when_read() {
        let big = Big {
            blob: vec![7u8; MAX_PAYLOAD_LEN + 1],
        };
        assert!(matches!(
            encode(CfeMessageType::Generic, &big),
            Err(CfeError::PayloadTooLarge { .. })
        ));
    }

    #[test]
    fn a_state_blob_past_its_own_cap_is_refused_on_read() {
        // A header that claims more than the state cap is refused before any allocation.
        let mut bytes = encode(CfeMessageType::OrchestratorState, &Big { blob: vec![1] }).unwrap();
        let claimed = (MAX_STATE_PAYLOAD_LEN as u32 + 1).to_le_bytes();
        bytes[8..12].copy_from_slice(&claimed);
        assert!(matches!(
            decode_as::<Big>(&bytes, CfeMessageType::OrchestratorState),
            Err(CfeError::PayloadTooLarge { .. })
        ));
    }
}
