//! The KNST plaintext frame: the 30-byte header every message body is framed with before it is
//! encrypted.
//!
//! ```text
//! [0..4]   magic b"KNST"
//! [4]      version 0x01
//! [5]      content_type — inside the ciphertext, which is why the server cannot read it
//! [6..22]  message id, the UUID's 16 raw bytes
//! [22..24] chunk_index      (u16, big-endian)
//! [24..26] total_chunks     (u16, big-endian)
//! [26..30] plaintext_length (u32, big-endian)
//! [30..]   payload
//! ```
//!
//! The core writes it (`encode_chunks`, `frame_whole`) and is its one reader: a platform gets a
//! `MessagePart` and never sees a header. A sealed envelope says GENERIC, so the type here is the
//! only true one (TODO 94). The rule is fixed for every implementation by
//! `construct-protos/conformance/knst_frame.json`, vendored in `tests/conformance/`; a change there
//! is copied here in the same change that makes the core pass it.

pub const MAGIC: [u8; 4] = *b"KNST";
pub const VERSION: u8 = 0x01;
pub const HEADER_LEN: usize = 30;

/// The most body bytes one frame carries. A larger body is split into frames of this size.
pub const CHUNK_PAYLOAD_SIZE: usize = 3770;
/// The most frames one body is split into; a body that needs more is refused, not truncated.
pub const MAX_CHUNKS: usize = 256;

/// The content types a KNST frame may carry in byte 5: the rows of `knst_content_types.json` with
/// `knst_byte5: true`, pinned against that file by a test. The number is
/// `construct-protos/core/envelope.proto`'s; a type added there is added here in the same change,
/// and the `match` in `Frame::reading` will not build until it is given its reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ContentType {
    E2eeSignal = 1,
    CallSignal = 12,
    Heartbeat = 13,
    DeliveryReceipt = 14,
    SenderSync = 23,
    SessionPing = 25,
    SessionReady = 26,
    ContactCard = 27,
    Profile = 29,
    ReadSync = 30,
    AccountKey = 128,
    AccountKeyRequest = 129,
    ChatJoins = 130,
}

impl ContentType {
    const ALL: [Self; 13] = [
        Self::E2eeSignal,
        Self::CallSignal,
        Self::Heartbeat,
        Self::DeliveryReceipt,
        Self::SenderSync,
        Self::SessionPing,
        Self::SessionReady,
        Self::ContactCard,
        Self::Profile,
        Self::ReadSync,
        Self::AccountKey,
        Self::AccountKeyRequest,
        Self::ChatJoins,
    ];

    /// The type byte 5 names, or `None` for a number this build does not know there.
    pub fn from_byte(byte: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|t| *t as u8 == byte)
    }
}

/// A silent frame other than a call signal, as the platform gets it (`ControlFrameDecrypted`): the
/// client switches over this instead of keeping its own list of numbers (todo 427).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlType {
    Heartbeat,
    DeliveryReceipt,
    /// Retired; still read from older builds.
    SessionPing,
    /// Retired; still read from older builds.
    SessionReady,
    ContactCard,
    Profile,
    ReadSync,
    /// The account key, from a device of ours that holds it (`Keyring::answer`).
    AccountKey,
    /// A device of ours asks for the key it names (`Step::wanted`).
    AccountKeyRequest,
    /// The joined chats a device of ours holds (`chat_joins`).
    ChatJoins,
    /// A number from the silent range this build does not know: from a newer version. Dropped.
    Unknown {
        number: u8,
    },
}

/// The first number of the silent range: a type from here up is never shown, so a reader that does
/// not know one drops it, and one below that it does not know is a message it cannot show
/// (`decisions/unknown-content-type-is-not-text.md`). A new silent type takes its number here.
pub const FIRST_SILENT_NUMBER: u8 = 128;

/// What a reader does with a frame, by its type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reading {
    /// A chat message, or one part of a split one.
    Message,
    /// A call signal, sent whole.
    CallSignal,
    /// Another silent frame, sent whole: a known one, or one from the silent range this build does
    /// not know.
    Control(ControlType),
    /// A part of a silent frame. No sender splits one, so its other parts are never put together:
    /// dropped, never handed over as a message part (todo 427).
    ControlInParts,
    /// A type below the silent range this build does not know: a message from a newer version, or a
    /// peer that is wrong. Never read as text.
    Unsupported,
}

/// A frame whose header agrees with itself and with its payload: the one answer to what a decrypted
/// plaintext is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame<'a> {
    pub content_type: u8,
    pub message_id: [u8; 16],
    pub chunk_index: u16,
    pub total_chunks: u16,
    /// The whole body's length, the same in each of its frames.
    pub plaintext_length: u32,
    /// This frame's share of the body, without trailing padding: the whole body when
    /// `total_chunks` is 1 (of any size), else exactly what `encode_chunks` gives this index, so
    /// `total_chunks` distinct frames of one message always join into `plaintext_length` bytes.
    pub body: &'a [u8],
}

/// Why a plaintext is not a frame. Nothing it holds is shown or read as text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("not a KNST frame")]
    NotAFrame,
    #[error("a KNST version this build does not read")]
    Version,
    #[error("a KNST chunk count out of range")]
    ChunkCount,
    #[error("a KNST chunk index outside its count")]
    ChunkIndex,
    #[error("a KNST length that disagrees with the count or the payload")]
    Length,
}

impl<'a> Frame<'a> {
    /// Reads `plaintext` as a frame. The content type is returned as it came: what to do with an
    /// unknown one is the reader's.
    pub fn parse(plaintext: &'a [u8]) -> Result<Self, Refusal> {
        let Some((header, payload)) = plaintext.split_first_chunk::<HEADER_LEN>() else {
            return Err(Refusal::NotAFrame);
        };
        if header[..4] != MAGIC {
            return Err(Refusal::NotAFrame);
        }
        if header[4] != VERSION {
            return Err(Refusal::Version);
        }
        let mut message_id = [0u8; 16];
        message_id.copy_from_slice(&header[6..22]);
        let chunk_index = u16::from_be_bytes([header[22], header[23]]);
        let total_chunks = u16::from_be_bytes([header[24], header[25]]);
        let plaintext_length = u32::from_be_bytes([header[26], header[27], header[28], header[29]]);

        let (index, total) = (usize::from(chunk_index), usize::from(total_chunks));
        if total == 0 || total > MAX_CHUNKS {
            return Err(Refusal::ChunkCount);
        }
        if index >= total {
            return Err(Refusal::ChunkIndex);
        }
        let length = usize::try_from(plaintext_length).map_err(|_| Refusal::Length)?;
        let share = if total == 1 {
            length
        } else if length.div_ceil(CHUNK_PAYLOAD_SIZE) == total {
            (length - index * CHUNK_PAYLOAD_SIZE).min(CHUNK_PAYLOAD_SIZE)
        } else {
            // The split is fixed, so the count follows from the length; a pair that disagrees
            // could never be put together.
            return Err(Refusal::Length);
        };
        Ok(Self {
            content_type: header[5],
            message_id,
            chunk_index,
            total_chunks,
            plaintext_length,
            body: payload.get(..share).ok_or(Refusal::Length)?,
        })
    }

    /// What to do with this frame. The `match` names every type, so a type added to `ContentType`
    /// does not build until it is given its reading: a chat message, or a silent frame and which.
    pub fn reading(&self) -> Reading {
        let Some(known) = ContentType::from_byte(self.content_type) else {
            return if self.content_type < FIRST_SILENT_NUMBER {
                Reading::Unsupported
            } else if self.total_chunks > 1 {
                Reading::ControlInParts
            } else {
                Reading::Control(ControlType::Unknown {
                    number: self.content_type,
                })
            };
        };
        let control = match known {
            ContentType::E2eeSignal | ContentType::SenderSync => return Reading::Message,
            _ if self.total_chunks > 1 => return Reading::ControlInParts,
            ContentType::CallSignal => return Reading::CallSignal,
            ContentType::Heartbeat => ControlType::Heartbeat,
            ContentType::DeliveryReceipt => ControlType::DeliveryReceipt,
            ContentType::SessionPing => ControlType::SessionPing,
            ContentType::SessionReady => ControlType::SessionReady,
            ContentType::ContactCard => ControlType::ContactCard,
            ContentType::Profile => ControlType::Profile,
            ContentType::ReadSync => ControlType::ReadSync,
            ContentType::AccountKey => ControlType::AccountKey,
            ContentType::AccountKeyRequest => ControlType::AccountKeyRequest,
            ContentType::ChatJoins => ControlType::ChatJoins,
        };
        Reading::Control(control)
    }
}

/// A message id as the header carries it: the UUID's 16 bytes. Accepts the usual dashed form,
/// any case. `None` for anything that is not 32 hex digits.
pub fn message_id_bytes(id: &str) -> Option<[u8; 16]> {
    let digits: String = id.chars().filter(|c| *c != '-').collect();
    let bytes = hex::decode(digits).ok()?;
    bytes.try_into().ok()
}

/// The dashed lowercase form of a header's message id.
pub fn message_id_string(id: &[u8; 16]) -> String {
    let h = hex::encode(id);
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

fn frame(
    body: &[u8],
    content_type: u8,
    message_id: &[u8; 16],
    chunk_index: u16,
    total_chunks: u16,
    plaintext_length: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    out.extend_from_slice(&MAGIC);
    out.push(VERSION);
    out.push(content_type);
    out.extend_from_slice(message_id);
    out.extend_from_slice(&chunk_index.to_be_bytes());
    out.extend_from_slice(&total_chunks.to_be_bytes());
    out.extend_from_slice(&plaintext_length.to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// One frame holding the whole body, whatever its size — for a control carrier, which is sent as
/// one message and never split. `None` when the body is longer than a u32 can say.
pub fn frame_whole(body: &[u8], content_type: u8, message_id: &[u8; 16]) -> Option<Vec<u8>> {
    let length = u32::try_from(body.len()).ok()?;
    Some(frame(body, content_type, message_id, 0, 1, length))
}

/// `body` as frames of at most `CHUNK_PAYLOAD_SIZE` bytes, each carrying the whole body's length;
/// an empty body is one frame. `None` when it would take more than `MAX_CHUNKS` frames.
pub fn encode_chunks(body: &[u8], content_type: u8, message_id: &[u8; 16]) -> Option<Vec<Vec<u8>>> {
    let total = body.len().div_ceil(CHUNK_PAYLOAD_SIZE).max(1);
    if total > MAX_CHUNKS {
        return None;
    }
    let length = u32::try_from(body.len()).ok()?;
    let total_u16 = u16::try_from(total).ok()?;
    Some(
        (0..total)
            .map(|i| {
                let start = i * CHUNK_PAYLOAD_SIZE;
                let end = (start + CHUNK_PAYLOAD_SIZE).min(body.len());
                frame(
                    &body[start..end],
                    content_type,
                    message_id,
                    i as u16,
                    total_u16,
                    length,
                )
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What does not hold together is refused by name, never read as a body.
    /// Mutation: drop any one check in `Frame::parse` — its row reddens.
    #[test]
    fn a_frame_that_does_not_hold_together_is_refused_by_name() {
        let full = vec![1u8; CHUNK_PAYLOAD_SIZE];
        let two = CHUNK_PAYLOAD_SIZE as u32 + 1;
        let of = |body: &[u8], index, total, length| frame(body, 1, &[7; 16], index, total, length);
        let mut version = of(b"body", 0, 1, 4);
        version[4] = 2;
        let mut magic = of(b"body", 0, 1, 4);
        magic[3] = b'U';
        use Refusal::*;
        let rows = [
            ("nothing", Vec::new(), NotAFrame),
            ("text", "привет, это не кадр вовсе".into(), NotAFrame),
            ("another magic", magic, NotAFrame),
            ("a short header", of(b"", 0, 1, 0)[..29].to_vec(), NotAFrame),
            ("another version", version, Version),
            ("no chunks", of(b"body", 0, 0, 4), ChunkCount),
            ("257 chunks", of(&full, 0, 257, 965_121), ChunkCount),
            ("index 1 of 1", of(b"body", 1, 1, 4), ChunkIndex),
            ("index 2 of 2", of(&full, 2, 2, two), ChunkIndex),
            (
                "whole, length past the payload",
                of(b"body", 0, 1, 5),
                Length,
            ),
            (
                "two chunks for one's length",
                of(&full, 0, 2, two - 1),
                Length,
            ),
            ("two chunks for three's", of(&full, 0, 2, 2 * two), Length),
            ("a short first part", of(&full[1..], 0, 2, two), Length),
            ("an empty last part", of(b"", 1, 2, two), Length),
        ];
        for (name, bytes, refusal) in rows {
            assert_eq!(Frame::parse(&bytes), Err(refusal), "{name}");
        }
    }

    /// What `encode_chunks` splits, `parse` gives back part by part, padding cut off.
    /// Mutation: return the payload uncut, or size the last part as a full one.
    #[test]
    fn the_parts_read_back_join_into_the_body() {
        let id = [7u8; 16];
        let full = CHUNK_PAYLOAD_SIZE;
        for size in [0, full, full + 1, 2 * full, 2 * full + 1, MAX_CHUNKS * full] {
            let whole: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let frames = encode_chunks(&whole, 23, &id).unwrap();
            let total = frames.len();
            let mut joined = Vec::new();
            for (i, mut bytes) in frames.into_iter().enumerate() {
                bytes.extend_from_slice(&[0xee; 5]);
                let part = Frame::parse(&bytes).unwrap();
                assert_eq!((part.content_type, part.message_id), (23, id));
                let (index, of) = (part.chunk_index, part.total_chunks);
                assert_eq!((usize::from(index), usize::from(of)), (i, total));
                assert_eq!(part.plaintext_length as usize, size);
                joined.extend_from_slice(part.body);
            }
            assert_eq!(joined, whole);
        }
    }

    /// Each frame is read by its type and count: a control message is one whole frame of a silent
    /// type, named; a part of one is dropped, never a message part; a number this build does not
    /// know is silent from 128 up and never text below it. Mutation: drop the count check, swap two
    /// control types, read an unknown low number as a message, or move the boundary by one — a row
    /// reddens.
    #[test]
    fn a_frame_is_read_by_its_type() {
        let id = [7u8; 16];
        let whole = |content_type| frame_whole(b"body", content_type, &id).unwrap();
        let split = vec![1u8; CHUNK_PAYLOAD_SIZE + 1];
        let parts = |content_type| encode_chunks(&split, content_type, &id).unwrap();
        use Reading::*;
        let rows = [
            ("text", whole(1), Message),
            ("own copy", whole(23), Message),
            ("call signal", whole(12), CallSignal),
            (
                "call signal, sent whole whatever its size",
                frame_whole(&split, 12, &id).unwrap(),
                CallSignal,
            ),
            (
                "a part naming call signal",
                parts(12)[0].clone(),
                ControlInParts,
            ),
            ("receipt", whole(14), Control(ControlType::DeliveryReceipt)),
            (
                "a part naming a receipt",
                parts(14)[1].clone(),
                ControlInParts,
            ),
            ("heartbeat", whole(13), Control(ControlType::Heartbeat)),
            ("ping", whole(25), Control(ControlType::SessionPing)),
            ("ready", whole(26), Control(ControlType::SessionReady)),
            ("contact card", whole(27), Control(ControlType::ContactCard)),
            ("profile", whole(29), Control(ControlType::Profile)),
            ("read sync", whole(30), Control(ControlType::ReadSync)),
            (
                "read sync, sent whole whatever its size",
                frame_whole(&split, 30, &id).unwrap(),
                Control(ControlType::ReadSync),
            ),
            ("a part of read sync", parts(30)[0].clone(), ControlInParts),
            ("a part of a text", parts(1)[1].clone(), Message),
            ("a part of an own copy", parts(23)[0].clone(), Message),
            ("a newer message type", whole(31), Unsupported),
            ("a part of one", parts(31)[1].clone(), Unsupported),
            ("unspecified", whole(0), Unsupported),
            ("session reset, never framed", whole(21), Unsupported),
            ("decryption error, never framed", whole(28), Unsupported),
            (
                "the last number below the silent range",
                whole(127),
                Unsupported,
            ),
            ("account key", whole(128), Control(ControlType::AccountKey)),
            (
                "account key request",
                whole(129),
                Control(ControlType::AccountKeyRequest),
            ),
            ("joined chats", whole(130), Control(ControlType::ChatJoins)),
            (
                "the first silent number not taken",
                whole(131),
                Control(ControlType::Unknown { number: 131 }),
            ),
            (
                "the last",
                whole(255),
                Control(ControlType::Unknown { number: 255 }),
            ),
            (
                "a part of an unknown silent type",
                parts(200)[1].clone(),
                ControlInParts,
            ),
        ];
        for (name, bytes, reading) in rows {
            assert_eq!(Frame::parse(&bytes).unwrap().reading(), reading, "{name}");
        }
    }

    fn cases() -> Vec<serde_json::Value> {
        let text = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/conformance/knst_frame.json"
        ));
        let root: serde_json::Value = serde_json::from_str(text).expect("vectors parse");
        let cases = root["cases"].as_array().expect("cases").clone();
        // An empty list would let every assertion below pass by never running.
        assert!(cases.len() >= 9, "vectors look truncated");
        cases
    }

    /// Every case reads as `knst_frame.json` says. Its `is_frame` is about the header alone; what
    /// has a header and no whole body (`control: false`) does not hold together in either case.
    /// Mutation: drop the length check, or cut the body at the payload's end — a case reddens.
    #[test]
    fn every_vector_reads_as_stated() {
        for case in cases() {
            let name = case["name"].as_str().unwrap();
            let bytes = hex::decode(case["frame"].as_str().unwrap()).unwrap();
            let read = Frame::parse(&bytes);
            if case["is_frame"] == false {
                assert!(
                    matches!(read, Err(Refusal::NotAFrame | Refusal::Version)),
                    "{name}: {read:?}"
                );
                continue;
            }
            if case["control"] == false {
                assert_eq!(read, Err(Refusal::Length), "{name}");
                continue;
            }
            let frame = read.unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(
                Some(hex::encode(frame.body).as_str()),
                case["body"].as_str(),
                "{name}: body"
            );
            for (field, value) in [
                ("content_type", u64::from(frame.content_type)),
                ("chunk_index", u64::from(frame.chunk_index)),
                ("total_chunks", u64::from(frame.total_chunks)),
                ("plaintext_length", u64::from(frame.plaintext_length)),
            ] {
                assert_eq!(case[field].as_u64(), Some(value), "{name}: {field}");
            }
            assert_eq!(
                case["message_id"].as_str(),
                Some(message_id_string(&frame.message_id).as_str()),
                "{name}: message id"
            );
        }
    }

    /// `ContentType` is exactly what the cross-client table says, number by number: a type is known
    /// in byte 5 when its row says `knst_byte5`, and silent when it says `silent_control`. A row
    /// from the silent range is silent, and the range starts where the table says. Mutation: drop a
    /// type from `ALL`, add one, move one to the other class in `is_silent`, or move the boundary
    /// in either place — this reddens.
    #[test]
    fn the_types_are_the_tables() {
        let text = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/conformance/knst_content_types.json"
        ));
        let root: serde_json::Value = serde_json::from_str(text).expect("table parses");
        let rows = root["types"].as_array().expect("types");
        assert!(rows.len() >= 15, "table looks truncated");
        assert_eq!(
            root["first_silent_number"].as_u64(),
            Some(u64::from(FIRST_SILENT_NUMBER))
        );
        let row = |byte: u8| {
            rows.iter()
                .find(|r| r["value"].as_u64() == Some(u64::from(byte)))
        };
        for byte in 0..=u8::MAX {
            let framed = row(byte).filter(|r| r["knst_byte5"] == true);
            let silent = framed.map(|r| r["disposition"] == "silent_control");
            let whole = frame_whole(b"x", byte, &[0; 16]).unwrap();
            let read_silent = Frame::parse(&whole).unwrap().reading() != Reading::Message;
            assert_eq!(
                ContentType::from_byte(byte).map(|_| read_silent),
                silent,
                "type {byte}"
            );
            if byte >= FIRST_SILENT_NUMBER
                && let Some(r) = row(byte)
            {
                assert_eq!(
                    r["disposition"], "silent_control",
                    "type {byte} is in the silent range"
                );
            }
        }
    }

    /// Every encode case splits as `knst_frame.json` says, byte for byte — the frames iOS,
    /// Android and the TUI produced by hand. Mutation: an off-by-one in the chunk size, the
    /// chunk's own length in the header instead of the body's, or no frame for an empty body —
    /// a case reddens.
    #[test]
    fn every_encode_vector_splits_as_stated() {
        let text = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/conformance/knst_frame.json"
        ));
        let root: serde_json::Value = serde_json::from_str(text).expect("vectors parse");
        assert_eq!(
            root["chunk_payload_size"].as_u64(),
            Some(CHUNK_PAYLOAD_SIZE as u64)
        );
        assert_eq!(root["max_chunks"].as_u64(), Some(MAX_CHUNKS as u64));
        let id = message_id_bytes(root["message_id"].as_str().unwrap()).expect("message id");
        let cases = root["encode"].as_array().expect("encode");
        assert!(cases.len() >= 6, "vectors look truncated");
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let len = case["payload_len"].as_u64().unwrap() as usize;
            let body: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let ct = case["content_type"].as_u64().unwrap() as u8;
            let got = encode_chunks(&body, ct, &id)
                .map(|f| f.iter().map(hex::encode).collect::<Vec<_>>());
            let want = case["frames"].as_array().map(|f| {
                f.iter()
                    .map(|x| x.as_str().unwrap().to_string())
                    .collect::<Vec<_>>()
            });
            assert_eq!(got, want, "{name}");
        }
    }

    /// The largest body is `MAX_CHUNKS` full frames; one byte more is refused.
    /// Mutation: refuse `>=` `MAX_CHUNKS` frames.
    #[test]
    fn a_body_of_max_chunks_full_frames_is_the_largest() {
        let id = [7u8; 16];
        let largest = vec![1u8; MAX_CHUNKS * CHUNK_PAYLOAD_SIZE];
        assert_eq!(
            encode_chunks(&largest, 1, &id).map(|f| f.len()),
            Some(MAX_CHUNKS)
        );
        let past = vec![1u8; MAX_CHUNKS * CHUNK_PAYLOAD_SIZE + 1];
        assert_eq!(encode_chunks(&past, 1, &id), None);
    }

    #[test]
    fn a_message_id_that_is_not_a_uuid_is_refused() {
        assert_eq!(message_id_bytes("not-a-uuid"), None);
        assert_eq!(message_id_bytes("0b8e2f5c6a1d4e7b9c3f1a2b3c4d5e"), None);
    }
}
