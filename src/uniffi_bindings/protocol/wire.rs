use super::super::error::CryptoError;
use super::session::ReceivingInitKind;

/// See the UDL `wire_summary`.
#[derive(Debug, Clone, PartialEq)]
pub struct WireSummary {
    pub message_number: u32,
    pub init_kind: ReceivingInitKind,
}

/// One parse of a received payload into what a platform routes on. The classification is the
/// core's own (`orchestration::receiving_init_kind`).
pub fn wire_summary(wire_payload: Vec<u8>) -> Result<WireSummary, CryptoError> {
    let d = crate::wire_payload::unpack(&wire_payload).map_err(|e| {
        CryptoError::SerializationFailed {
            detail: format!("wire_summary: {e}"),
        }
    })?;
    Ok(WireSummary {
        message_number: d.message_number,
        init_kind: crate::orchestration::receiving_init_kind(&d),
    })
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
