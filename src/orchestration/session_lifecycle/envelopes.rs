//! Sealed envelopes: what goes out under a session's own keys, and who wrote what comes in.

use super::SessionLifecycleManager;
use crate::crypto::decryption_error::DecryptionError;
use crate::crypto::sealed_sender::book::OpenedEnvelope;
use crate::crypto::sealed_sender::envelope::EnvelopeKind;
use crate::crypto::sealed_sender::first_flight::{self, FirstFlightKey, OpenedFirstFlight};
use crate::utils::diagnostics::id_prefix;

impl SessionLifecycleManager {
    /// Reply on the envelope pair that carried the unread message, even if it is retired.
    pub(in crate::orchestration) fn seal_decryption_error_reply(
        &self,
        session_id: &str,
        error: &DecryptionError,
    ) -> Result<Vec<u8>, String> {
        self.envelopes
            .seal_reply(session_id, &error.encode()?)
            .map_err(|e| e.to_string())
    }

    /// Seal on the current state's pair, once it no longer sends first flights.
    pub(in crate::orchestration) fn seal_envelope(
        &self,
        contact_id: &str,
        wire_payload: &[u8],
    ) -> Option<Vec<u8>> {
        let session = self.current.get(contact_id)?;
        if session.is_sending_first_flights() {
            return None;
        }
        self.envelopes
            .seal(session.session_id(), EnvelopeKind::Ratchet, wire_payload)
            .ok()
    }

    pub(in crate::orchestration) fn open_envelope(
        &self,
        envelope: &[u8],
    ) -> Option<OpenedEnvelope> {
        self.envelopes.open(envelope)
    }

    /// Seal a first flight only on the current state whose handshake it names.
    pub(in crate::orchestration) fn seal_first_flight(
        &self,
        contact_id: &str,
        recipient_identity: &[u8],
        wire_payload: &[u8],
        certificate: &[u8],
    ) -> Result<Option<Vec<u8>>, String> {
        if crate::device_id::derive_device_id(recipient_identity) != contact_id {
            return Err(format!(
                "FIRST_FLIGHT_WRONG_KEY: the identity key given does not derive to {}",
                id_prefix(contact_id)
            ));
        }
        let Some(handshake) = first_flight::handshake_of_wire(wire_payload) else {
            return Ok(None);
        };
        let session = self
            .current
            .get(contact_id)
            .ok_or_else(|| format!("FIRST_FLIGHT_NO_SESSION: {}", contact_id))?;
        let filed = self
            .envelopes
            .first_flight_of_session(session.session_id())
            .ok_or_else(|| {
                "FIRST_FLIGHT_NO_KEY: the session has no first-flight key — answered, or made by \
                 a core older than 0.27"
                    .to_string()
            })?;
        if handshake.ciphertext_hash() != filed.ciphertext_hash {
            return Err(
                "FIRST_FLIGHT_OTHER_HANDSHAKE: the payload was written on another state".into(),
            );
        }
        first_flight::seal(&filed.key, recipient_identity, wire_payload, certificate)
            .map(Some)
            .map_err(|e| e.to_string())
    }

    /// Open a first-flight box with the filed handshake key or its exact Kyber prekey.
    pub(in crate::orchestration) fn open_first_flight(
        &self,
        sealed: &[u8],
    ) -> Result<OpenedFirstFlight, String> {
        let handshake = first_flight::handshake_of_box(sealed).map_err(|e| e.to_string())?;
        let key = match self
            .envelopes
            .first_flight_by_handshake(&handshake.ciphertext_hash())
        {
            Some(key) => key.clone(),
            None => {
                let shared = self
                    .keys
                    .decapsulate_named_kyber_prekey(
                        handshake.kyber_prekey_id,
                        handshake.kem_ciphertext,
                    )?
                    .ok_or_else(|| {
                        format!(
                            "FIRST_FLIGHT_KEY_UNAVAILABLE: Kyber prekey {} is not held",
                            handshake.kyber_prekey_id
                        )
                    })?;
                FirstFlightKey::from_kem_secret(shared.expose())
            }
        };
        first_flight::open(&key, self.keys.identity_secret_key().as_ref(), sealed)
            .map_err(|e| e.to_string())
    }

    /// Forget the first-flight key once the current state no longer needs it.
    pub(super) fn close_first_flights(&mut self, contact_id: &str) {
        if let Some(session) = self.current.get(contact_id)
            && !session.needs_first_flight_key()
        {
            self.envelopes.clear_first_flight(session.session_id());
        }
    }
}
