//! Content type 27, `CONTACT_CARD`: what an account hands each contact about itself — its intake
//! key, that key's generation, and its address.
//!
//! Exactly 32 bytes is a bare intake key, as builds before the card sent it; anything else is a
//! `ContactCard` proto (`construct-protos` `core/envelope.proto`: `intake_key` 1, `account_address`
//! 2, `intake_generation` 3). A field of the wrong length is dropped, not an error. Fixed for every
//! reader by `construct-protos/conformance/knst_contact_card.json` (vendored in
//! `tests/conformance/`). Until 0.88 iOS and Android each read and wrote it
//! (`decisions/contact-card-carries-the-address-back.md`).

use crate::protobuf_wire::{Value, fields, tag, write_varint};

/// An intake key, and an account address: both 32 bytes.
const KEY_LEN: usize = 32;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContactCard {
    pub intake_key: Option<Vec<u8>>,
    pub account_address: Option<Vec<u8>>,
    /// The generation of `intake_key` (`intake_offer`); 0 for a card from before generations.
    pub intake_generation: u32,
}

impl ContactCard {
    /// `None` when the payload is neither a bare key nor a card.
    pub fn read(payload: &[u8]) -> Option<Self> {
        if payload.len() == KEY_LEN {
            return Some(Self {
                intake_key: Some(payload.to_vec()),
                ..Self::default()
            });
        }
        let mut card = Self::default();
        for field in fields(payload) {
            match field.ok()? {
                (1, Value::Bytes(b)) => card.intake_key = sized(b),
                (2, Value::Bytes(b)) => card.account_address = sized(b),
                (3, Value::Varint(v)) => card.intake_generation = v as u32,
                (1..=3, _) => return None,
                _ => {}
            }
        }
        Some(card)
    }

    /// Always a card, never the bare key: a card with a key is longer than 32 bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(72);
        for (number, value) in [(1, &self.intake_key), (2, &self.account_address)] {
            if let Some(b) = value.as_deref().filter(|b| !b.is_empty()) {
                out.push(tag(number, 2));
                write_varint(b.len() as u64, &mut out);
                out.extend_from_slice(b);
            }
        }
        if self.intake_generation != 0 {
            out.push(tag(3, 0));
            write_varint(u64::from(self.intake_generation), &mut out);
        }
        out
    }
}

fn sized(b: &[u8]) -> Option<Vec<u8>> {
    (b.len() == KEY_LEN).then(|| b.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTORS: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/conformance/knst_contact_card.json"
    ));

    fn hex_opt(v: &serde_json::Value) -> Option<Vec<u8>> {
        v.as_str().map(|s| hex::decode(s).unwrap())
    }

    #[test]
    fn the_shared_vectors_read_and_write_back() {
        let doc: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
        for case in doc["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let payload = hex::decode(case["payload"].as_str().unwrap()).unwrap();
            let card = ContactCard::read(&payload).unwrap_or_else(|| panic!("{name}"));
            let want = ContactCard {
                intake_key: hex_opt(&case["intake_key"]),
                account_address: hex_opt(&case["account_address"]),
                intake_generation: case["intake_generation"].as_u64().unwrap() as u32,
            };
            assert_eq!(card, want, "{name}");
            if case["reads_as"] == "card" {
                assert_eq!(card.encode(), payload, "{name}: written back");
            } else {
                assert_eq!(case["reads_as"], "legacy_intake_key", "{name}");
                assert_ne!(
                    card.encode().len(),
                    KEY_LEN,
                    "{name}: never written as a bare key"
                );
            }
        }
    }

    #[test]
    fn a_field_of_the_wrong_length_is_dropped_and_the_rest_kept() {
        let card = ContactCard {
            intake_key: Some(vec![1; 31]),
            account_address: Some(vec![2; KEY_LEN]),
            intake_generation: 4,
        };
        let read = ContactCard::read(&card.encode()).unwrap();
        assert_eq!(read.intake_key, None);
        assert_eq!(read.account_address, Some(vec![2; KEY_LEN]));
        assert_eq!(read.intake_generation, 4);
    }

    #[test]
    fn bytes_that_are_not_a_card_read_as_nothing() {
        assert_eq!(ContactCard::read(&[0x0a, 0x20, 1, 2]), None, "cut short");
        assert_eq!(
            ContactCard::read(&[0x08, 0x01]),
            None,
            "a key that is a number"
        );
    }

    #[test]
    fn an_unknown_field_is_skipped() {
        let mut payload = ContactCard {
            account_address: Some(vec![2; KEY_LEN]),
            ..ContactCard::default()
        }
        .encode();
        payload.extend_from_slice(&[0x20, 0x05]);
        assert_eq!(
            ContactCard::read(&payload).unwrap().account_address,
            Some(vec![2; KEY_LEN])
        );
    }
}
