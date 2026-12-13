use super::super::error::CryptoError;
use super::session::ReceivingInitKind;

/// Mirrors the UDL `WirePayload` dictionary and `wire_payload::DecodedWirePayload`.
/// The canonical binary layout lives in `wire_payload.rs`; this is just the FFI
/// shuttle so platform SDKs pack/unpack via the core instead of duplicating it.
#[derive(Debug, Clone)]
pub struct WirePayload {
    pub dh_public_key: Vec<u8>,
    pub message_number: u32,
    pub one_time_prekey_id: u32,
    pub kyber_otpk_id: u32,
    pub previous_chain_length: u32,
    pub suite_id: u16,
    pub kem_ciphertext: Option<Vec<u8>>,
    pub sealed_box: Vec<u8>,
    pub pq_message_epoch: u32,
    /// PQ-ratchet sparse PQ-ratchet field, serialized (empty = none). Opaque to the transport.
    pub pq_ratchet_field: Vec<u8>,
    /// The wire carried `PQXDH_V2_FLAG`.
    pub pqxdh_v2: bool,
    /// The initiator's ML-KEM-1024 identity key, on a first flight.
    pub kem_identity: Option<Vec<u8>>,
    /// The responder's answer to it, until the initiator proves itself.
    pub identity_proof_ciphertext: Option<Vec<u8>>,
    /// The key's index in the sender's chain of `pq_message_epoch` (PQR-2).
    pub pq_key_index: u32,
}

/// Serialize the optional PQ-ratchet sparse PQ-ratchet field for the FFI/wire boundary.
/// Empty vec = `None`. Opaque bytes as far as the transport (iOS) is concerned.
pub(in crate::uniffi_bindings) fn pq_field_to_bytes(
    field: &Option<crate::crypto::messaging::double_ratchet::PqRatchetWireField>,
) -> Vec<u8> {
    match field {
        Some(f) => serde_json::to_vec(f).unwrap_or_default(),
        None => Vec::new(),
    }
}

#[cfg(test)]
/// Inverse of [`pq_field_to_bytes`]. An empty (or unparseable) slice yields `None`.
pub(in crate::uniffi_bindings) fn pq_field_from_bytes(
    bytes: &[u8],
) -> Option<crate::crypto::messaging::double_ratchet::PqRatchetWireField> {
    if bytes.is_empty() {
        None
    } else {
        serde_json::from_slice(bytes).ok()
    }
}

/// Unpack a received `encrypted_payload` blob into its components.
/// Forwards to [`crate::wire_payload::unpack`]. For reading routing fields only: decrypting takes the
/// whole payload (`OrchestratorCore::decrypt_wire_payload`).
pub fn wire_payload_unpack(data: Vec<u8>) -> Result<WirePayload, CryptoError> {
    let decoded =
        crate::wire_payload::unpack(&data).map_err(|e| CryptoError::SerializationFailed {
            detail: format!("wire_payload_unpack: {e}"),
        })?;
    Ok(WirePayload {
        dh_public_key: decoded.dh_public_key,
        message_number: decoded.message_number,
        one_time_prekey_id: decoded.one_time_prekey_id,
        kyber_otpk_id: decoded.kyber_otpk_id,
        previous_chain_length: decoded.previous_chain_length,
        suite_id: decoded.suite_id,
        kem_ciphertext: decoded.kem_ciphertext,
        sealed_box: decoded.sealed_box,
        pq_message_epoch: decoded.pq_message_epoch,
        pq_key_index: decoded.pq_key_index,
        pq_ratchet_field: pq_field_to_bytes(&decoded.pq_ratchet_field),
        pqxdh_v2: decoded.pqxdh_v2,
        kem_identity: decoded.kem_identity,
        identity_proof_ciphertext: decoded.identity_proof_ciphertext,
    })
}

/// See the UDL `wire_summary`.
#[derive(Debug, Clone, PartialEq)]
pub struct WireSummary {
    pub message_number: u32,
    pub init_kind: ReceivingInitKind,
}

/// One parse of a received payload into what a platform routes on. The classification is the
/// same `receiving_init_kind` the carrier form asks; only the input is the payload itself.
pub fn wire_summary(wire_payload: Vec<u8>) -> Result<WireSummary, CryptoError> {
    let d = crate::wire_payload::unpack(&wire_payload).map_err(|e| {
        CryptoError::SerializationFailed {
            detail: format!("wire_summary: {e}"),
        }
    })?;
    let carrier = crate::orchestration::ReceivingInitCarrier {
        message_number: d.message_number,
        one_time_prekey_id: d.one_time_prekey_id,
        kem_ciphertext_bytes: d.kem_ciphertext.as_ref().map_or(0, |k| k.len() as u32),
        pq_message_epoch: d.pq_message_epoch,
    };
    Ok(WireSummary {
        message_number: d.message_number,
        init_kind: crate::orchestration::receiving_init_kind(&carrier).into(),
    })
}

/// See the UDL `KnstFrame`.
#[derive(Debug, Clone, PartialEq)]
pub struct KnstFrame {
    pub content_type: u8,
    pub message_id: String,
    pub chunk_index: u16,
    pub total_chunks: u16,
    pub plaintext_length: u32,
    pub payload: Vec<u8>,
}

pub fn knst_encode_chunks(
    payload: Vec<u8>,
    content_type: u8,
    message_id: String,
) -> Option<Vec<Vec<u8>>> {
    let id = crate::knst::message_id_bytes(&message_id)?;
    crate::knst::encode_chunks(&payload, content_type, &id)
}

pub fn knst_frame_whole(payload: Vec<u8>, content_type: u8, message_id: String) -> Option<Vec<u8>> {
    let id = crate::knst::message_id_bytes(&message_id)?;
    crate::knst::frame_whole(&payload, content_type, &id)
}

pub fn knst_parse(frame: Vec<u8>) -> Option<KnstFrame> {
    let f = crate::knst::Frame::parse(&frame)?;
    Some(KnstFrame {
        content_type: f.content_type,
        message_id: crate::knst::message_id_string(&f.message_id),
        chunk_index: f.chunk_index,
        total_chunks: f.total_chunks,
        plaintext_length: f.plaintext_length,
        payload: f.payload.to_vec(),
    })
}
