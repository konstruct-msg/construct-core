//! Between a ratchet message and the message the wire carries (`wire_payload::WireMessage`): the
//! one place that copies the fields across, each way.

use super::{EncryptedRatchetMessage, PrekeyHeader};
use crate::limits::CHACHA_NONCE_LENGTH;
use crate::wire_payload::WireMessage;

impl EncryptedRatchetMessage {
    /// What the ratchet reads of a received message. Every field the sealed box was authenticated
    /// with comes from the wire, none from our own state: the suite is the one the initiator
    /// negotiated, not the one of our bundle.
    pub(crate) fn from_wire(wire: &WireMessage) -> Result<Self, String> {
        let (nonce, ciphertext) = wire
            .sealed_box
            .split_at_checked(CHACHA_NONCE_LENGTH)
            .ok_or("sealed_box too short")?;
        Ok(Self {
            dh_public_key: wire.dh_public_key,
            message_number: wire.message_number,
            ciphertext: ciphertext.to_vec(),
            nonce: nonce.to_vec(),
            previous_chain_length: wire.previous_chain_length,
            suite_id: wire.suite_id,
            pq_message_epoch: wire.pq_message_epoch,
            pq_key_index: wire.pq_key_index,
            pq_ratchet_field: wire.pq_ratchet_field.clone(),
            identity_proof_ciphertext: wire.identity_proof_ciphertext.clone(),
            ad_version: wire.ad_version,
        })
    }

    /// The message to send, with the handshake header it must carry (`PrekeyHeader`).
    pub(crate) fn into_wire(self, header: Option<PrekeyHeader>) -> WireMessage {
        let mut sealed_box = self.nonce;
        sealed_box.extend_from_slice(&self.ciphertext);
        let present = |bytes: Vec<u8>| (!bytes.is_empty()).then_some(bytes);
        let (one_time_prekey_id, kyber_otpk_id, kem_ciphertext, kem_identity) = match header {
            Some(h) => (
                h.one_time_prekey_id,
                h.kyber_prekey_id,
                present(h.kem_ciphertext),
                present(h.kem_identity),
            ),
            None => (0, 0, None, None),
        };
        WireMessage {
            message_number: self.message_number,
            dh_public_key: self.dh_public_key,
            one_time_prekey_id,
            kyber_otpk_id,
            previous_chain_length: self.previous_chain_length,
            suite_id: self.suite_id,
            kem_ciphertext,
            kem_identity,
            identity_proof_ciphertext: self.identity_proof_ciphertext,
            pq_message_epoch: self.pq_message_epoch,
            pq_key_index: self.pq_key_index,
            pq_ratchet_field: self.pq_ratchet_field,
            ad_version: self.ad_version,
            sealed_box,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire_payload::{pack, ratchet::PqRatchetWireField, unpack};

    /// Every field differs from its default and from the others, so one that is dropped or crossed
    /// with another on the way out or in shows.
    ///
    /// Mutation: in `from_wire` or `into_wire` replace any field with a constant — this reddens.
    #[test]
    fn every_field_crosses_the_wire_both_ways() {
        let sent = EncryptedRatchetMessage {
            dh_public_key: [1; 32],
            message_number: 2,
            ciphertext: vec![3; 40],
            nonce: vec![4; CHACHA_NONCE_LENGTH],
            previous_chain_length: 5,
            suite_id: 4,
            pq_message_epoch: 6,
            pq_key_index: 7,
            pq_ratchet_field: Some(PqRatchetWireField::PublicKey {
                epoch: 8,
                key: vec![9; 1184],
            }),
            identity_proof_ciphertext: Some(vec![10; 1568]),
            ad_version: 4,
        };
        let header = PrekeyHeader {
            one_time_prekey_id: 11,
            kyber_prekey_id: 12,
            kem_ciphertext: vec![13; 1568],
            kem_identity: vec![14; 1568],
        };
        let wire = unpack(&pack(&sent.clone().into_wire(Some(header.clone()))).unwrap()).unwrap();

        assert_eq!(wire.one_time_prekey_id, header.one_time_prekey_id);
        assert_eq!(wire.kyber_otpk_id, header.kyber_prekey_id);
        assert_eq!(wire.kem_ciphertext, Some(header.kem_ciphertext));
        assert_eq!(wire.kem_identity, Some(header.kem_identity));

        let read = EncryptedRatchetMessage::from_wire(&wire).unwrap();
        assert_eq!(format!("{read:?}"), format!("{sent:?}"));
        assert_eq!(sent.into_wire(None).kem_ciphertext, None);
    }
}
