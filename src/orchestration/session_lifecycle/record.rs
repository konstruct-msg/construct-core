//! What is saved and loaded: the record of a device's sessions, and the coordination state that
//! must be loaded before any of them.

use super::{HeldSession, PreviousState, SessionLifecycleManager};
use crate::crypto::messaging::double_ratchet::verify_record_identity;
use crate::crypto::sealed_sender::book::EnvelopeBook;
use crate::utils::diagnostics::id_prefix;

/// The error prefix for a stored session made by a core older than the session envelope
/// (construct-core 0.26). The platform treats the session as absent.
pub const SESSION_PREDATES_ENVELOPE: &str = "SESSION_PREDATES_ENVELOPE";

impl SessionLifecycleManager {
    /// Export the full orchestrator coordination state (pins) as a CFE binary blob — msg_type 0x05.
    ///
    /// The caller should persist the blob under `SecureStoreSlot::OrchestratorState`
    /// via `SaveToSecureStore` after every significant state change.
    ///
    /// What was processed is not here: the store that keeps opened messages has it
    /// (`Action::MarkProcessed`).
    pub fn export_orchestrator_state_cfe(&self) -> Result<Vec<u8>, String> {
        use crate::cfe::{CfeMessageType, CfeOrchestratorStateV1};

        let state = CfeOrchestratorStateV1 {
            ver: 1,
            // Keep the field on disk; importing this record never sets the live identity.
            my_user_id: self.my_user_id().to_owned(),
            processed_ids: Vec::new(),
            init_locks: Vec::new(),
            hybrid_identity_pins: self
                .hybrid_identity_pins
                .iter()
                .map(|(device, fp)| crate::cfe::CfeHybridPinV1 {
                    device_id: device.clone(),
                    fingerprint: serde_bytes::ByteBuf::from(fp.to_vec()),
                })
                .collect(),
            kem_identity_pins: self
                .kem_identity_pins
                .iter()
                .map(|(device, fp)| crate::cfe::CfeHybridPinV1 {
                    device_id: device.clone(),
                    fingerprint: serde_bytes::ByteBuf::from(fp.to_vec()),
                })
                .collect(),
            envelope_book: self.envelopes.to_cfe(),
            spk_epochs: self
                .spk_epochs
                .iter()
                .map(|(device, epoch)| crate::cfe::CfeSpkEpochV1 {
                    device_id: device.clone(),
                    epoch: *epoch,
                })
                .collect(),
        };

        crate::cfe::encode(CfeMessageType::OrchestratorState, &state).map_err(|e| e.to_string())
    }

    /// Restore the orchestrator coordination state from a CFE binary blob.
    pub fn import_orchestrator_state_cfe(&mut self, data: &[u8]) -> Result<(), String> {
        use crate::cfe::{CfeMessageType, CfeOrchestratorStateV1};

        let state = crate::cfe::decode_as::<CfeOrchestratorStateV1>(
            data,
            CfeMessageType::OrchestratorState,
        )
        .map_err(|e| e.to_string())?;
        if state.ver != 1 {
            // A later core wrote a layout this one does not know; reading it as v1 would keep
            // the fields it recognises and silently drop the rest.
            return Err(format!(
                "orchestrator state version {} is not supported (this core reads 1)",
                state.ver
            ));
        }

        // A pin that is not 32 bytes cannot be compared with anything; dropping it re-pins on the
        // next session, which is where a device with no pin starts anyway.
        let pins = |pins: Vec<crate::cfe::CfeHybridPinV1>| {
            pins.into_iter()
                .filter_map(|p| {
                    <[u8; 32]>::try_from(p.fingerprint.as_slice())
                        .ok()
                        .map(|fp| (p.device_id, fp))
                })
                .collect()
        };
        self.hybrid_identity_pins = pins(state.hybrid_identity_pins);
        self.kem_identity_pins = pins(state.kem_identity_pins);
        self.spk_epochs = state
            .spk_epochs
            .into_iter()
            .filter(|e| e.epoch > 0)
            .map(|e| (e.device_id, e.epoch))
            .collect();
        // Replaced whole by the saved entries still usable now.
        self.envelopes = EnvelopeBook::from_cfe(&state.envelope_book);
        self.envelopes.prune(self.clock.now_secs());

        Ok(())
    }

    /// Export the session as a CFE binary blob (MessagePack, no JSON intermediate).
    /// Prefer this to JSON wherever bytes are needed.
    pub fn export_session_bytes_for(&self, contact_id: &str) -> Result<Vec<u8>, String> {
        let previous: &[PreviousState] = self.previous.get(contact_id).map_or(&[], Vec::as_slice);
        // No current state: the newest previous one stands at the top of the record, marked
        // retired, so a record the peer's decryption error emptied survives a restart.
        let (mut cfe_state, rest) = match self.current.get(contact_id) {
            Some(session) => (session.to_record()?, previous),
            None => {
                let (newest, rest) = previous
                    .split_first()
                    .ok_or_else(|| format!("Session not found: {}", contact_id))?;
                let mut top = newest.session.to_record()?;
                top.retired = Some(crate::cfe::CfeRetiredMarkV1 {
                    retired_at: newest.retired_at,
                    held_back: newest.held_back,
                });
                (top, rest)
            }
        };
        for state in rest {
            cfe_state.previous.push(crate::cfe::CfePreviousStateV1 {
                retired_at: state.retired_at,
                state: state.session.to_record()?,
                held_back: state.held_back,
            });
        }
        crate::cfe::encode(crate::cfe::CfeMessageType::SessionState, &cfe_state)
            .map_err(|e| e.to_string())
    }

    /// Import a session from CFE binary bytes.
    pub fn import_session_bytes(&mut self, contact_id: &str, data: &[u8]) -> Result<(), String> {
        use crate::cfe::{CfeMessageType, decode_as};
        let mut record =
            decode_as::<crate::cfe::CfeSessionStateV1>(data, CfeMessageType::SessionState)
                .map_err(|e| format!("decode_as: {}", e))?;
        let now = self.now_secs();
        let previous = std::mem::take(&mut record.previous);
        let retired = record.retired.take();

        // Check the names in every restored state before installing any of them. Otherwise a
        // record loaded under the wrong name fails later as a permanent AEAD error.
        verify_record_identity(&record, contact_id, &self.my_user_id)?;
        let mut states = Vec::with_capacity(previous.len());
        for entry in previous {
            // A previous state of the retired epoch-granular PQ ratchet reads nothing a peer on
            // this build still sends; it is dropped rather than failing the current state with it.
            if u16::from(entry.state.suite_id) == crate::crypto::SuiteID::RETIRED_PQ_RATCHET_V1 {
                tracing::warn!(
                    target: "crypto::session",
                    contact_id = %contact_id,
                    "dropping a previous suite-3 state from the record (suite retired)"
                );
                continue;
            }
            verify_record_identity(&entry.state, contact_id, &self.my_user_id)?;
            let ratchet = HeldSession::from_record(entry.state, now)
                .map_err(|e| format!("from_record (previous): {}", e))?;
            // Made by a core older than the envelope: nothing can be sealed on it, and what the
            // peer writes on it arrives as an envelope it cannot be found by. Dropped, as a
            // retired suite's states are.
            if !self.envelopes.has_session(ratchet.session_id()) {
                tracing::warn!(
                    target: "crypto::session",
                    contact_id = %contact_id,
                    "dropping a previous state with no envelope keys (predates the envelope)"
                );
                continue;
            }
            states.push(PreviousState {
                session: ratchet,
                retired_at: entry.retired_at,
                held_back: entry.held_back,
            });
        }

        let ratchet =
            HeldSession::from_record(record, now).map_err(|e| format!("from_record: {}", e))?;
        // Refuse an unusable top state (current or retired): the platform will open a new one.
        let session_id = ratchet.session_id();
        let missing = if !self.envelopes.has_session(session_id) {
            Some("has no envelope keys")
        } else if ratchet.needs_first_flight_key()
            && self.envelopes.first_flight_of_session(session_id).is_none()
        {
            Some("is in its first flights and has no first-flight key")
        } else {
            None
        };
        if let Some(reason) = missing {
            return Err(format!(
                "{SESSION_PREDATES_ENVELOPE}: session {} {reason}",
                id_prefix(session_id)
            ));
        }
        match retired {
            // The top of the record is a retired state, not a current one.
            Some(mark) => {
                self.current.remove(contact_id);
                states.insert(
                    0,
                    PreviousState {
                        session: ratchet,
                        retired_at: mark.retired_at,
                        held_back: mark.held_back,
                    },
                );
            }
            None => {
                self.current.insert(contact_id.to_string(), ratchet);
            }
        }
        if states.is_empty() {
            self.previous.remove(contact_id);
        } else {
            self.previous.insert(contact_id.to_string(), states);
            self.prune_previous(contact_id);
        }
        Ok(())
    }
}
