//! The associated data of a ratchet message: one layout, computed by the sealing side and
//! rebuilt by the opening side.
//!
//! Both halves of the ratchet need it — `messaging` seals, `internals` opens — so it lives in a
//! leaf both import, not in either. `wire_payload` declares the version history; nothing here
//! reads the session.

use crate::wire_payload::ratchet::{AD_VERSION_HEADER, PqRatchetWireField};

use super::EncryptedRatchetMessage;

/// The header fields the AD binds. Borrowed from a message on the way in; built from the parts
/// on the way out, before the message exists.
pub(super) struct AdHeader<'a> {
    pub(super) dh_public_key: &'a [u8; 32],
    pub(super) message_number: u32,
    pub(super) pq_message_epoch: u32,
    pub(super) pq_key_index: u32,
    pub(super) previous_chain_length: u32,
    pub(super) suite_id: u16,
    pub(super) pq_ratchet_field: Option<&'a PqRatchetWireField>,
    pub(super) identity_proof_ciphertext: Option<&'a [u8]>,
}

impl<'a> From<&'a EncryptedRatchetMessage> for AdHeader<'a> {
    fn from(m: &'a EncryptedRatchetMessage) -> Self {
        AdHeader {
            dh_public_key: &m.dh_public_key,
            message_number: m.message_number,
            pq_message_epoch: m.pq_message_epoch,
            pq_key_index: m.pq_key_index,
            previous_chain_length: m.previous_chain_length,
            suite_id: m.suite_id,
            pq_ratchet_field: m.pq_ratchet_field.as_ref(),
            identity_proof_ciphertext: m.identity_proof_ciphertext.as_deref(),
        }
    }
}

/// The associated data of one message, the same bytes on both sides: `sender`/`receiver` are
/// the sealing side's `local_user_id`/`contact_id`, which the opening side swaps.
///
/// v3: `version ‖ sender ‖ receiver ‖ session_id(16) ‖ dh_pub(32) ‖ msg_num(BE32)`, and for a
/// PQ-ratchet suite `‖ pq_epoch(BE32) ‖ pq_index(BE32)`.
/// v4: v3 `‖ previous_chain_length(BE32) ‖ suite_id(BE16) ‖ pq_field ‖ identity_proof`, where
/// `pq_field` is `0x00` for none, `0x01 ‖ epoch(BE32) ‖ len(BE16) ‖ key` for a public key,
/// `0x02 ‖ epoch(BE32) ‖ ek_hash(8) ‖ len(BE16) ‖ ct` for a ciphertext, and `identity_proof` is
/// `len(BE16) ‖ bytes` (`len` 0 for none). Lengths are prefixed so no two headers share an AD.
pub(super) fn associated_data(
    version: u8,
    sender: &str,
    receiver: &str,
    session_id_bytes: &[u8],
    pq_ratchet_suite: bool,
    h: &AdHeader<'_>,
) -> Vec<u8> {
    let mut ad = Vec::with_capacity(1 + sender.len() + receiver.len() + 16 + 32 + 4 + 8 + 16);
    ad.push(version);
    ad.extend_from_slice(sender.as_bytes());
    ad.extend_from_slice(receiver.as_bytes());
    ad.extend_from_slice(session_id_bytes);
    ad.extend_from_slice(h.dh_public_key);
    ad.extend_from_slice(&h.message_number.to_be_bytes());
    if pq_ratchet_suite {
        // Bind the PQ epoch and key index under AEAD authentication: a tampered tag
        // must fail the MAC itself, not merely derive a mismatched key.
        ad.extend_from_slice(&h.pq_message_epoch.to_be_bytes());
        ad.extend_from_slice(&h.pq_key_index.to_be_bytes());
    }
    if version >= AD_VERSION_HEADER {
        ad.extend_from_slice(&h.previous_chain_length.to_be_bytes());
        ad.extend_from_slice(&h.suite_id.to_be_bytes());
        let len16 = |b: &[u8]| (b.len().min(u16::MAX as usize) as u16).to_be_bytes();
        match h.pq_ratchet_field {
            None => ad.push(0),
            Some(PqRatchetWireField::PublicKey { epoch, key }) => {
                ad.push(1);
                ad.extend_from_slice(&epoch.to_be_bytes());
                ad.extend_from_slice(&len16(key));
                ad.extend_from_slice(key);
            }
            Some(PqRatchetWireField::Ciphertext { epoch, ek_hash, ct }) => {
                ad.push(2);
                ad.extend_from_slice(&epoch.to_be_bytes());
                ad.extend_from_slice(ek_hash);
                ad.extend_from_slice(&len16(ct));
                ad.extend_from_slice(ct);
            }
        }
        let proof = h.identity_proof_ciphertext.unwrap_or(&[]);
        ad.extend_from_slice(&len16(proof));
        ad.extend_from_slice(proof);
    }
    ad
}
