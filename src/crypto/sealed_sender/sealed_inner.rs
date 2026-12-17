//! Which way a `SealedInner` (construct-protos `core/envelope.proto`) is opened.
//!
//! A sealed delivery carries its writer in one of three fields, and which one is set is the
//! choice of route. Until 2026-10-11 that choice was the platform's. The iOS app read the fields
//! with its generated code and called the core per field, and Android would have had to make the
//! same choice again. It is read here, by field number, with the shared protobuf field reader,
//! without generating another copy of the schema.

use crate::protobuf_wire::{self as wire, Value};

/// `SealedInner.sender_cert_ciphertext`.
const SENDER_CERT_CIPHERTEXT: u32 = 3;
/// `SealedInner.encrypted_payload` — the E2EE body beside a sender certificate. A first flight's
/// body and a session envelope's are inside those fields, not here.
const ENCRYPTED_PAYLOAD: u32 = 4;
/// `SealedInner.content_type` — the only type field that still says anything on a sealed
/// delivery, and only for a first flight or a certificate (a session envelope's type is inside
/// the envelope).
const CONTENT_TYPE: u32 = 5;
/// `SealedInner.session_envelope`.
const SESSION_ENVELOPE: u32 = 21;
/// `SealedInner.first_flight`.
const FIRST_FLIGHT: u32 = 22;

/// The route a sealed delivery takes, with the bytes that route opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealedRoute<'a> {
    /// A session envelope: the writer is found by the envelope book's tag
    /// (`decisions/sealed-envelope-keyed-by-the-session.md`).
    SessionEnvelope(&'a [u8]),
    /// A session's first flight, sealed whole to this device.
    FirstFlight(&'a [u8]),
    /// A sender certificate sealed to this device's identity key, with the payload beside it.
    SenderCertificate(&'a [u8]),
}

/// A `SealedInner`, read once: the route it names and the two fields that travel beside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealedInner<'a> {
    pub route: SealedRoute<'a>,
    /// `SealedInner.content_type`; 0 (UNSPECIFIED) when absent or not a type there can be.
    pub content_type: u8,
    /// `SealedInner.encrypted_payload`: the E2EE body a sender certificate travels with. Empty
    /// for the other routes, which carry the body inside their own field.
    pub encrypted_payload: &'a [u8],
}

impl<'a> SealedInner<'a> {
    /// `None` when the bytes are not well-formed or name no writer.
    ///
    /// The route is the one senders follow: a session envelope when one is set, then a first
    /// flight, then a certificate. A field repeated on the wire counts by its last occurrence, as
    /// protobuf decoders read it.
    pub fn read(sealed_inner: &'a [u8]) -> Option<Self> {
        let mut envelope: &[u8] = &[];
        let mut first_flight: &[u8] = &[];
        let mut certificate: &[u8] = &[];
        let mut encrypted_payload: &[u8] = &[];
        let mut content_type = 0;
        for field in wire::fields(sealed_inner) {
            match field.ok()? {
                (SESSION_ENVELOPE, Value::Bytes(b)) => envelope = b,
                (FIRST_FLIGHT, Value::Bytes(b)) => first_flight = b,
                (SENDER_CERT_CIPHERTEXT, Value::Bytes(b)) => certificate = b,
                (ENCRYPTED_PAYLOAD, Value::Bytes(b)) => encrypted_payload = b,
                (CONTENT_TYPE, Value::Varint(v)) => content_type = u8::try_from(v).unwrap_or(0),
                _ => {}
            }
        }
        let route = if !envelope.is_empty() {
            SealedRoute::SessionEnvelope(envelope)
        } else if !first_flight.is_empty() {
            SealedRoute::FirstFlight(first_flight)
        } else if !certificate.is_empty() {
            SealedRoute::SenderCertificate(certificate)
        } else {
            return None;
        };
        Some(Self {
            route,
            content_type,
            encrypted_payload,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(sealed_inner: &[u8]) -> Option<SealedRoute<'_>> {
        SealedInner::read(sealed_inner).map(|inner| inner.route)
    }

    fn field(number: u32, bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        wire::write_varint(u64::from(number) << 3 | 2, &mut out);
        wire::write_varint(bytes.len() as u64, &mut out);
        out.extend_from_slice(bytes);
        out
    }

    fn varint_field(number: u32, value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        wire::write_varint(u64::from(number) << 3, &mut out);
        wire::write_varint(value, &mut out);
        out
    }

    #[test]
    fn a_session_envelope_wins_over_the_other_fields() {
        let inner = [
            field(1, b"recipient"),
            field(SENDER_CERT_CIPHERTEXT, b"cert"),
            varint_field(5, 14),
            field(SESSION_ENVELOPE, b"env"),
        ]
        .concat();
        assert_eq!(route(&inner), Some(SealedRoute::SessionEnvelope(b"env")));
    }

    #[test]
    fn a_first_flight_is_its_own_route() {
        let inner = [field(FIRST_FLIGHT, b"ff"), field(SESSION_ENVELOPE, b"")].concat();
        assert_eq!(route(&inner), Some(SealedRoute::FirstFlight(b"ff")));
    }

    #[test]
    fn a_certificate_alone_is_the_certificate_route() {
        let inner = [field(SENDER_CERT_CIPHERTEXT, b"cert"), field(4, b"payload")].concat();
        assert_eq!(route(&inner), Some(SealedRoute::SenderCertificate(b"cert")));
    }

    /// Fields 4 and 5 are pinned by `core/envelope.proto`; the literals keep a wrong const red.
    ///
    /// Mutation: `content_type = v as u8` — 256 + 14 reads as 14.
    #[test]
    fn the_type_and_the_body_beside_a_certificate_are_read() {
        let cert = field(SENDER_CERT_CIPHERTEXT, b"cert");
        let full = [cert.clone(), field(4, b"body"), varint_field(5, 14)].concat();
        let read = SealedInner::read(&full).unwrap();
        assert_eq!(
            (read.content_type, read.encrypted_payload),
            (14, &b"body"[..])
        );

        let bare = SealedInner::read(&cert).unwrap();
        assert_eq!((bare.content_type, bare.encrypted_payload), (0, &[][..]));

        let no_such_type = [cert, varint_field(5, 256 + 14)].concat();
        assert_eq!(SealedInner::read(&no_such_type).unwrap().content_type, 0);
    }

    /// Every field by one rule. Until 0.101.3 the route took the last occurrence and the type and
    /// the body took the first.
    #[test]
    fn the_last_occurrence_of_a_field_counts() {
        let inner = [
            field(SENDER_CERT_CIPHERTEXT, b"first"),
            field(ENCRYPTED_PAYLOAD, b"first"),
            varint_field(CONTENT_TYPE, 1),
            field(SENDER_CERT_CIPHERTEXT, b"last"),
            field(ENCRYPTED_PAYLOAD, b"last"),
            varint_field(CONTENT_TYPE, 2),
        ]
        .concat();
        assert_eq!(
            SealedInner::read(&inner),
            Some(SealedInner {
                route: SealedRoute::SenderCertificate(b"last"),
                content_type: 2,
                encrypted_payload: b"last",
            })
        );
    }

    #[test]
    fn nothing_naming_a_writer_or_garbage_is_no_route() {
        assert_eq!(route(&field(1, b"recipient")), None);
        assert_eq!(route(&[]), None);
        assert_eq!(route(&[0xff, 0xff]), None);
    }
}
