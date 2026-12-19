//! What a sealed copy is called, known before it is sent.
//!
//! The server takes a copy, the answer is lost, the sender sends it again. With a random tag the
//! repeat was a second message under a second id: the recipient confirmed the first, the sender
//! knew only the second, and the message never showed as delivered. Here both names come from the
//! message itself, so the same bytes sent again are the same copy, and the sender writes the id
//! down before it sends. A message encrypted again is another copy with its own name: both ids then
//! lead the sender to its message.
//!
//! ```text
//! delivery_tag = SHA-256("konstruct/sealed-copy/v1" ‖ message)
//! message_id   = first 16 bytes of SHA-256("konstruct/sealed-id/v1" ‖ delivery_tag), UUID v8
//! ```
//!
//! The recipient's server computes the id from the tag on its own (construct-server
//! `construct_message::sealed_copy_id`); `conformance/knst_sealed_copy.json` holds the two
//! together. See `construct-docs/decisions/a-sealed-copy-has-one-id-known-before-it-is-sent.md`.

use sha2::{Digest, Sha256};

use crate::error::CryptoError;

const TAG_DOMAIN: &[u8] = b"konstruct/sealed-copy/v1";
const ID_DOMAIN: &[u8] = b"konstruct/sealed-id/v1";

/// The two names of one sealed copy — UDL `dictionary SealedCopyName`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedCopyName {
    /// Goes in `SealedInner.delivery_tag`.
    pub delivery_tag: Vec<u8>,
    /// The id the recipient's server stores the copy under, and a receipt or a DECRYPTION_ERROR
    /// names it by.
    pub message_id: String,
}

impl SealedCopyName {
    /// Name the copy that carries `message`: the bytes the core produced for one device, before
    /// they are put into a session envelope or a first flight. Those are sealed anew on every
    /// attempt; the message is not. Every such message is unique — ratchet-encrypted under a key
    /// used once, or sealed with a random one — so two copies never share a name.
    ///
    /// No bytes are refused: every copy named after nothing would be one copy to the server, and
    /// all but the first would be dropped as its repeats.
    pub fn of(message: &[u8]) -> Result<Self, CryptoError> {
        if message.is_empty() {
            return Err(CryptoError::InvalidInputError(
                "a sealed copy is named after its message, and this one is empty".to_string(),
            ));
        }
        let delivery_tag = delivery_tag(message);
        Ok(Self {
            message_id: message_id(&delivery_tag),
            delivery_tag: delivery_tag.to_vec(),
        })
    }
}

fn delivery_tag(message: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(TAG_DOMAIN)
        .chain_update(message)
        .finalize()
        .into()
}

fn message_id(delivery_tag: &[u8; 32]) -> String {
    let digest = Sha256::new()
        .chain_update(ID_DOMAIN)
        .chain_update(delivery_tag)
        .finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    // Version 8, a UUID whose bits the application defines, and the RFC 9562 variant.
    id[6] = id[6] & 0x0f | 0x80;
    id[8] = id[8] & 0x3f | 0x80;
    let hex = hex::encode(id);
    [
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..],
    ]
    .join("-")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The server derives the id on its own; one other bit here and no receipt finds its message.
    /// Mutation: change a domain, the version or the variant.
    #[test]
    fn every_vector_is_named_as_stated() {
        let text = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/conformance/knst_sealed_copy.json"
        ));
        let root: serde_json::Value = serde_json::from_str(text).expect("vectors parse");
        let cases = root["cases"].as_array().expect("cases");
        assert!(cases.len() >= 3, "vectors look truncated");
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let message = hex::decode(case["message_hex"].as_str().unwrap()).unwrap();
            let tag = delivery_tag(&message);
            assert_eq!(hex::encode(tag), case["delivery_tag_hex"], "{name}");
            assert_eq!(message_id(&tag), case["message_id"], "{name}");
            if !message.is_empty() {
                let named = SealedCopyName::of(&message).unwrap();
                assert_eq!(hex::encode(&named.delivery_tag), case["delivery_tag_hex"]);
                assert_eq!(named.message_id, case["message_id"], "{name}");
            }
        }
    }

    /// An enveloped DECRYPTION_ERROR reaches the sealing code with an empty payload beside it.
    /// Mutation: drop the check.
    #[test]
    fn a_copy_is_not_named_after_nothing() {
        assert!(SealedCopyName::of(&[]).is_err());
    }
}
