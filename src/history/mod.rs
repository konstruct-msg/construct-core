//! History transfer between two devices of one account: the CTH1 record stream, its sealed chunk
//! layer, and the two envelopes it travels in — CTT1 v2 over the local network, CTHF as a file.
//!
//! The stream protocol is sans-I/O: the platform owns the socket and the file. `export` reads what
//! goes out of the open store and the media beside it, `import` writes what arrives there. iOS still
//! does both itself, over the records as bytes and the rows of `project`. Media is streamed.
//!
//! Until 2026-09 this was Swift, shared by iOS and macOS and by nothing else. Two clients must
//! read each other's snapshots byte for byte, so it lives here.
//! Design: `construct-docs/decisions/history-transfer-protocol-in-the-core.md`.
//! Format: `construct-docs/client/specs/DEVICE_LINK_HISTORY_TRANSFER.md` §4–§6.
//! Vectors: `construct-protos/conformance/knst_history_snapshot.json`, vendored in
//! `tests/conformance/`.

pub mod channel;
pub mod cth1;
pub mod discovery;
#[cfg(feature = "store")]
pub mod export;
pub mod frames;
#[cfg(feature = "store")]
pub mod import;
pub mod media_gate;
#[cfg(feature = "store")]
pub mod media_place;
pub mod pins;
#[cfg(feature = "store")]
pub mod project;
pub mod records;
pub mod session;
#[cfg(feature = "store")]
pub mod shared_chat;
pub mod trust;
pub(crate) mod wire;

/// 512 MiB. A record announcing more is malformed and nothing is allocated for it. A legal
/// 500 MB video fits; the encoder skips a blob at or over this and counts it.
pub const MAX_RECORD_BYTES: u64 = 512 * 1024 * 1024;

/// The largest blob whose record, a head of at most `MEDIA_HEAD_CAP` and the blob, fits
/// `MAX_RECORD_BYTES`.
pub const MAX_BLOB_BYTES: u64 = MAX_RECORD_BYTES - cth1::MEDIA_HEAD_CAP as u64;

/// Record types of CTH1 v1. `0x09`–`0x0D` are reserved for groups (CTH1 v2); any type the reader
/// does not know is skipped, never an error.
pub mod record_type {
    pub const END: u8 = 0x00;
    pub const MANIFEST: u8 = 0x01;
    pub const CONTACT: u8 = 0x02;
    pub const CHAT: u8 = 0x03;
    pub const MESSAGE: u8 = 0x04;
    pub const REACTION: u8 = 0x05;
    pub const PEER_DEVICE: u8 = 0x06;
    pub const CALL: u8 = 0x07;
    pub const MEDIA_BLOB: u8 = 0x08;
}

/// What a stream carries (`manifest.phase`).
#[cfg(feature = "store")]
pub(crate) mod phase {
    /// The transcript alone, its media coming in a transfer of their own.
    pub const TRANSCRIPT: u64 = 1;
    /// The media alone, for messages an earlier transfer brought.
    pub const MEDIA: u64 = 2;
    /// The transcript, then its media: a file.
    pub const ALL: u64 = 3;
}

/// Why a snapshot was refused. One set for every platform, so the same failure reads the same in
/// every log and maps to the same message for a person. `as_str` is the spec's name for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryFailure {
    /// Bytes that are not the format, or break a rule of it that has no name of its own.
    Malformed,
    /// The stream ended before its End record.
    Truncated,
    /// A manifest `format_version` this reader does not speak.
    UnknownVersion,
    /// A file for another account than this device's.
    UserMismatch,
    /// A record the phase does not allow, or one out of the required order.
    RecordOrder,
    /// The manifest names a different snapshot or account than the envelope it arrived in.
    EnvelopeManifestMismatch,
    /// A history frame on CTT1 v1, the PIN-HMAC backup handshake.
    V1RefusedForHistory,
    /// Keys or ids in a frame are not the ones the directory holds for that device.
    IdentityMismatch,
    /// The frame was made for a Kyber prekey this device no longer holds.
    KemKeyIdMismatch,
    /// The link QR pinned other keys than the frame carries.
    QrPinMismatch,
    /// No QR pin and no bundle-only allowance: nothing authenticates the other device.
    QrPinAbsent,
    /// The other device has no hybrid identity key to verify with.
    NoHybridKey,
    /// The hybrid signature does not verify under the known key.
    SignatureInvalid,
    /// A sealed chunk did not open: wrong key, reordered, spliced or corrupted.
    ChunkOpenFailed,
    /// This device lacks a key the transfer needs (hybrid identity, Kyber signed prekey).
    LocalKeysUnavailable,
}

impl HistoryFailure {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::Truncated => "truncated",
            Self::UnknownVersion => "unknown_version",
            Self::UserMismatch => "user_mismatch",
            Self::RecordOrder => "record_order",
            Self::EnvelopeManifestMismatch => "envelope_manifest_mismatch",
            Self::V1RefusedForHistory => "v1_refused_for_history",
            Self::IdentityMismatch => "identity_mismatch",
            Self::KemKeyIdMismatch => "kem_key_id_mismatch",
            Self::QrPinMismatch => "qr_pin_mismatch",
            Self::QrPinAbsent => "qr_pin_absent",
            Self::NoHybridKey => "no_hybrid_key",
            Self::SignatureInvalid => "signature_invalid",
            Self::ChunkOpenFailed => "chunk_open_failed",
            Self::LocalKeysUnavailable => "local_keys_unavailable",
        }
    }
}

impl std::fmt::Display for HistoryFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for HistoryFailure {}

pub(crate) use crate::crypto::ct_eq;

#[cfg(test)]
pub(crate) mod vectors {
    //! The vendored cross-client vectors. A copy of
    //! `construct-protos/conformance/knst_history_snapshot.json` (V1–V33); a change there is
    //! copied here in the same change that makes the core pass it.

    fn root() -> serde_json::Value {
        let text = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/conformance/knst_history_snapshot.json"
        ));
        serde_json::from_str(text).expect("vectors parse")
    }

    pub fn all() -> Vec<serde_json::Value> {
        root()["vectors"].as_array().expect("vectors array").clone()
    }

    /// The fixed test keys the crypto vectors were made with (`$keys`).
    pub fn keys() -> serde_json::Value {
        root()["$keys"].clone()
    }

    pub fn named(name: &str) -> serde_json::Value {
        all()
            .into_iter()
            .find(|v| v["name"] == name)
            .unwrap_or_else(|| panic!("no vector named {name}"))
    }

    pub fn hex_field(v: &serde_json::Value, key: &str) -> Vec<u8> {
        hex::decode(v[key].as_str().unwrap_or_else(|| panic!("{key} missing"))).expect("hex")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A failure's name is the vectors' vocabulary (`expect` in knst_history_snapshot.json) and
    /// what `Display` prints. Mutation: `as_str` → `""` / `"xyzzy"`, `Display` writing nothing.
    #[test]
    fn every_failure_has_its_own_name() {
        use HistoryFailure as F;
        let names = [
            (F::Malformed, "malformed"),
            (F::Truncated, "truncated"),
            (F::UnknownVersion, "unknown_version"),
            (F::UserMismatch, "user_mismatch"),
            (F::RecordOrder, "record_order"),
            (F::EnvelopeManifestMismatch, "envelope_manifest_mismatch"),
            (F::V1RefusedForHistory, "v1_refused_for_history"),
            (F::IdentityMismatch, "identity_mismatch"),
            (F::KemKeyIdMismatch, "kem_key_id_mismatch"),
            (F::QrPinMismatch, "qr_pin_mismatch"),
            (F::QrPinAbsent, "qr_pin_absent"),
            (F::NoHybridKey, "no_hybrid_key"),
            (F::SignatureInvalid, "signature_invalid"),
            (F::ChunkOpenFailed, "chunk_open_failed"),
            (F::LocalKeysUnavailable, "local_keys_unavailable"),
        ];
        for (failure, name) in names {
            assert_eq!(failure.as_str(), name);
            assert_eq!(failure.to_string(), name);
        }
        let vocabulary: std::collections::HashSet<&str> = names.iter().map(|(_, n)| *n).collect();
        for v in vectors::all() {
            let Some(expect) = v["expect"].as_str() else {
                continue;
            };
            if expect.ends_with("_failed") || expect.ends_with("_mismatch") {
                assert!(vocabulary.contains(expect), "{expect} names no failure");
            }
        }
    }

    /// Mutation: `512 * 1024 * 1024` → `512 + 1024 * 1024` or `512 * 1024 + 1024`.
    #[test]
    fn a_record_is_at_most_512_mib() {
        assert_eq!(MAX_RECORD_BYTES, 536_870_912);
    }
}
