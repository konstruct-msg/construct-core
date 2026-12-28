use std::sync::Arc;

use super::error::CryptoError;
use super::keys::keys_from_record;

mod account_key;
mod delivery;
mod device_keys;
mod events;
mod group;
mod history;
mod opened;
mod peek;
mod sessions;

pub use delivery::*;
pub use events::{
    CfeAction, CfeIncomingEvent, CfeSecureStoreSlot, ControlType, EnvelopeFacts, MessagePart,
};
#[cfg(test)]
pub(super) use opened::DISK_IS_FULL;
pub use peek::*;

pub use sessions::ReceivingOpenResult;

pub struct OrchestratorCore {
    inner: std::sync::Mutex<crate::orchestration::Orchestrator>,
    /// Locked after `inner`, never before it.
    opened: std::sync::Mutex<opened::Opened>,
}

/// Create an OrchestratorCore from CFE binary key bytes.
pub fn create_orchestrator_core_from_keys(
    keys_data: Vec<u8>,
    my_user_id: String,
) -> Result<Arc<OrchestratorCore>, CryptoError> {
    let keys = keys_from_record(&keys_data, "create_orchestrator_core_from_keys/decode")?;

    let orchestrator = crate::orchestration::Orchestrator::new(keys, my_user_id);
    Ok(Arc::new(OrchestratorCore {
        inner: std::sync::Mutex::new(orchestrator),
        opened: std::sync::Mutex::default(),
    }))
}

impl OrchestratorCore {
    /// Export the full orchestrator coordination state (identity pins, envelope book)
    /// as a CFE binary blob.
    ///
    /// Persist under `SecureStoreSlot::OrchestratorState` via
    /// `SaveToSecureStore`.  Import at app startup to restore all queues.
    pub fn export_orchestrator_state(&self) -> Result<Vec<u8>, CryptoError> {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.export_orchestrator_state_cfe()
            .map_err(|e| CryptoError::SessionInitializationFailed { detail: e })
    }

    /// Restore the full orchestrator coordination state from a CFE blob produced
    /// by `export_orchestrator_state`.  Call at app start before processing any
    /// messages to avoid duplicate-processing and lost healing records.
    pub fn import_orchestrator_state(&self, data: Vec<u8>) -> Result<(), CryptoError> {
        let mut orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.import_orchestrator_state_cfe(&data)
            .map_err(|e| CryptoError::SessionInitializationFailed { detail: e })
    }

    #[cfg(test)]
    pub(super) fn with_test_orchestrator<T>(
        &self,
        f: impl FnOnce(&crate::orchestration::Orchestrator) -> T,
    ) -> T {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        f(&orch)
    }
}
