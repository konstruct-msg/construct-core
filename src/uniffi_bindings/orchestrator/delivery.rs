use super::super::error::CryptoError;
use super::super::sealed::{EnvelopeOpened, FirstFlightOpened, OpenedSealed};

use super::OrchestratorCore;

/// Get recommended send delay based on priority and battery
pub fn recommended_send_delay_ms(is_high_priority: bool, battery_level: f32) -> u64 {
    crate::traffic_protection::recommended_send_delay(is_high_priority, battery_level).as_millis()
        as u64
}

pub struct RustAckStore {
    inner: std::sync::Mutex<crate::orchestration::AckStore>,
}

impl Default for RustAckStore {
    fn default() -> Self {
        Self::new()
    }
}

impl RustAckStore {
    pub fn new() -> Self {
        Self {
            inner: std::sync::Mutex::new(crate::orchestration::AckStore::default()),
        }
    }

    pub fn is_processed(&self, message_id: String) -> AckCheckResult {
        let store = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        match store.is_processed(&message_id) {
            crate::orchestration::AckCheckResult::InCache => AckCheckResult::InCache,
            crate::orchestration::AckCheckResult::NeedDbCheck => AckCheckResult::NeedDbCheck,
            crate::orchestration::AckCheckResult::NotProcessed => AckCheckResult::NotProcessed,
        }
    }

    pub fn mark_processed(&self, message_id: String) {
        let mut store = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let _ = store.mark_processed(&message_id);
    }

    pub fn prune_expired(&self) {
        let store = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let _ = store.prune_expired();
    }

    pub fn cache_len(&self) -> u64 {
        let store = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        store.cache_len() as u64
    }
}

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

/// Mirror of the UDL `AckCheckResult` enum (must match UDL name exactly).
pub enum AckCheckResult {
    InCache,
    NeedDbCheck,
    NotProcessed,
}

impl OrchestratorCore {
    pub fn ack_is_processed(&self, message_id: String) -> AckCheckResult {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        match orch.ack_is_processed(&message_id) {
            crate::orchestration::AckCheckResult::InCache => AckCheckResult::InCache,
            crate::orchestration::AckCheckResult::NeedDbCheck => AckCheckResult::NeedDbCheck,
            crate::orchestration::AckCheckResult::NotProcessed => AckCheckResult::NotProcessed,
        }
    }

    pub fn ack_mark_processed(&self, message_id: String) {
        let mut orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let _ = orch.ack_mark_processed(&message_id);
    }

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
