use super::error::CryptoError;

/// A first flight opened by `OrchestratorCore::open_first_flight`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstFlightOpened {
    pub certificate: Vec<u8>,
    pub wire_payload: Vec<u8>,
}

/// A session envelope opened by `OrchestratorCore::open_envelope`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeOpened {
    /// The device whose pair matched — who wrote it.
    pub contact_id: String,
    /// The session of that pair; pass it on as `MessageReceived::envelope_session`.
    pub session_id: String,
    pub kind: EnvelopeKind,
    pub body: Vec<u8>,
    /// The pair's ratchet state is gone here: a ratchet body will not decrypt, and is answered
    /// with a DECRYPTION_ERROR along the same pair.
    pub retired: bool,
}

/// A sealed delivery opened by `OrchestratorCore::open_sealed` — UDL `[Enum] interface OpenedSealed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenedSealed {
    SessionEnvelope {
        writer_device: String,
        session_id: String,
        body: Vec<u8>,
        kind: EnvelopeKind,
        retired: bool,
    },
    FirstFlight {
        writer_account: String,
        writer_device: String,
        certificate: SenderCertificate,
        trust: CertificateVerdict,
        first_flight_payload: Vec<u8>,
        content_type: u8,
    },
    CertSealed {
        writer_account: String,
        writer_device: String,
        certificate: SenderCertificate,
        trust: CertificateVerdict,
        content_type: u8,
        encrypted_payload: Vec<u8>,
    },
}

impl From<crate::orchestration::SealedOpen> for OpenedSealed {
    fn from(open: crate::orchestration::SealedOpen) -> Self {
        use crate::orchestration::SealedOpen::*;
        match open {
            SessionEnvelope {
                writer_device,
                session_id,
                body,
                kind,
                retired,
            } => OpenedSealed::SessionEnvelope {
                writer_device,
                session_id,
                body,
                kind,
                retired,
            },
            FirstFlight {
                writer_account,
                writer_device,
                certificate,
                trust,
                first_flight_payload,
                content_type,
            } => OpenedSealed::FirstFlight {
                writer_account,
                writer_device,
                certificate,
                trust,
                first_flight_payload,
                content_type,
            },
            CertSealed {
                writer_account,
                writer_device,
                certificate,
                trust,
                content_type,
                encrypted_payload,
            } => OpenedSealed::CertSealed {
                writer_account,
                writer_device,
                certificate,
                trust,
                content_type,
                encrypted_payload,
            },
        }
    }
}

/// UDL `enum CertificateVerdict`.
pub use crate::crypto::sealed_sender::CertificateVerdict;
/// The sender certificate as a platform unsealed it. UDL `dictionary SenderCertificate`.
pub use crate::crypto::sealed_sender::SenderCertificate;
/// What a session envelope's body is — UDL `enum EnvelopeKind`.
pub use crate::crypto::sealed_sender::envelope::EnvelopeKind;

/// What a sealed copy is called. UDL `dictionary SealedCopyName`.
pub use crate::crypto::sealed_sender::SealedCopyName;

/// The delivery tag and the message id of the sealed copy that carries `message`.
pub fn sealed_copy_name(message: Vec<u8>) -> Result<SealedCopyName, CryptoError> {
    SealedCopyName::of(&message).map_err(|e| CryptoError::EncryptionFailed {
        detail: e.to_string(),
    })
}

pub fn sealed_seal_sender_cert(
    cert_bytes: Vec<u8>,
    recipient_identity_key: Vec<u8>,
) -> Result<Vec<u8>, CryptoError> {
    crate::crypto::sealed_sender::seal_to_x25519_public(&cert_bytes, &recipient_identity_key)
        .map_err(|e| CryptoError::EncryptionFailed {
            detail: e.to_string(),
        })
}

/// Seal a device's own metadata to one of its account's devices.
///
/// Same box and the same implementation as `sealed_seal_sender_cert` — deliberately, because
/// the format is bit-compatible with the CryptoKit code on iOS and a second copy that drifted
/// would produce boxes that open on one platform and not the other. Two names because there
/// are two purposes, and a name that describes one of them is wrong on the other.
///
/// The account has no shared key: every device holds its own X25519 identity pair and nothing
/// is established between them at link time. So a device's metadata is sealed once per sibling
/// and the copies are stored together. That costs a copy per device — units of them — and buys
/// the property a shared key could not: a revoked device stops being sealed to on the next
/// re-seal, rather than keeping the ability to read until someone rotates a key.
pub fn seal_to_device_key(
    plaintext: Vec<u8>,
    device_identity_public: Vec<u8>,
) -> Result<Vec<u8>, CryptoError> {
    crate::crypto::sealed_sender::seal_to_x25519_public(&plaintext, &device_identity_public)
        .map_err(|e| CryptoError::EncryptionFailed {
            detail: e.to_string(),
        })
}

#[allow(clippy::too_many_arguments)]
pub fn sealed_verify_sender_cert(
    user_id: String,
    domain: String,
    identity_key: Vec<u8>,
    device_id: String,
    issued_at: i64,
    expires_at: i64,
    signature: Vec<u8>,
    server_verifying_key: Vec<u8>,
) -> bool {
    crate::crypto::sealed_sender::verify_sender_cert(
        &user_id,
        &domain,
        &identity_key,
        &device_id,
        issued_at,
        expires_at,
        &signature,
        &server_verifying_key,
    )
}
