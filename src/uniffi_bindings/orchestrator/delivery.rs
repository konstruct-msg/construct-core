use super::super::error::CryptoError;
use super::super::sealed::{EnvelopeOpened, FirstFlightOpened, OpenedSealed};

use super::OrchestratorCore;

/// Mirror of the UDL `DeliveryAudience` enum (must match UDL name exactly).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryAudience {
    Recipient,
    OwnReplica,
}

/// Mirror of the UDL `DeliveryTarget` dictionary.
#[derive(Debug, Clone)]
pub struct DeliveryTarget {
    pub device_id: String,
    pub audience: DeliveryAudience,
}

impl From<crate::orchestration::DeliveryAudience> for DeliveryAudience {
    fn from(a: crate::orchestration::DeliveryAudience) -> Self {
        match a {
            crate::orchestration::DeliveryAudience::Recipient => DeliveryAudience::Recipient,
            crate::orchestration::DeliveryAudience::OwnReplica => DeliveryAudience::OwnReplica,
        }
    }
}

/// Who gets a copy of an outgoing message — the one implementation every client asks.
pub fn plan_send(
    recipient_device_ids: Vec<String>,
    own_device_ids: Vec<String>,
    our_device_id: String,
    recipient_is_self: bool,
) -> Vec<DeliveryTarget> {
    crate::orchestration::plan_send(
        &recipient_device_ids,
        &own_device_ids,
        &our_device_id,
        recipient_is_self,
    )
    .into_iter()
    .map(|t| DeliveryTarget {
        device_id: t.device_id,
        audience: t.audience.into(),
    })
    .collect()
}

impl OrchestratorCore {
    /// See `Orchestrator::seal_envelope`.
    pub fn seal_envelope(&self, contact_id: String, wire_payload: Vec<u8>) -> Option<Vec<u8>> {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.seal_envelope(&contact_id, &wire_payload)
    }

    /// See `Orchestrator::open_envelope`.
    pub fn open_envelope(&self, envelope: Vec<u8>) -> Option<EnvelopeOpened> {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.open_envelope(&envelope).map(|o| EnvelopeOpened {
            contact_id: o.device,
            session_id: o.session_id,
            kind: o.kind,
            body: o.body,
            retired: o.retired,
        })
    }

    /// See `Orchestrator::seal_first_flight`.
    pub fn seal_first_flight(
        &self,
        contact_id: String,
        recipient_identity: Vec<u8>,
        wire_payload: Vec<u8>,
        certificate: Vec<u8>,
    ) -> Result<Option<Vec<u8>>, CryptoError> {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.seal_first_flight(
            &contact_id,
            &recipient_identity,
            &wire_payload,
            &certificate,
        )
        .map_err(|message| CryptoError::EncryptionFailed { detail: message })
    }

    /// See `Orchestrator::open_first_flight`.
    pub fn open_first_flight(&self, sealed: Vec<u8>) -> Result<FirstFlightOpened, CryptoError> {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.open_first_flight(&sealed)
            .map(|o| FirstFlightOpened {
                certificate: o.certificate,
                wire_payload: o.wire_payload,
            })
            .map_err(|message| CryptoError::DecryptionFailed { detail: message })
    }

    /// See `Orchestrator::open_sealed`.
    pub fn open_sealed(&self, sealed_inner: Vec<u8>) -> Result<OpenedSealed, CryptoError> {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.open_sealed(&sealed_inner)
            .map(OpenedSealed::from)
            .map_err(|message| CryptoError::DecryptionFailed { detail: message })
    }

    pub fn device_copy_tag(
        &self,
        base_message_id: String,
        target_device_id: String,
        peer_identity_public: Vec<u8>,
    ) -> Result<String, CryptoError> {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        // InvalidKeyData, as the free function: the only failure is key material of the wrong size.
        orch.device_copy_tag(&base_message_id, &target_device_id, &peer_identity_public)
            .map_err(|_| CryptoError::InvalidKeyData)
    }

    pub fn device_copy_tag_matches(
        &self,
        tag: String,
        base_message_id: String,
        peer_identity_public: Vec<u8>,
    ) -> bool {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.device_copy_tag_matches(&tag, &base_message_id, &peer_identity_public)
    }
}
