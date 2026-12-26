use super::super::error::CryptoError;
use super::OrchestratorCore;
use crate::local_store_bindings::{LocalStore, LocalStoreError};
#[cfg(test)]
pub(crate) use crate::orchestration::opened::DISK_IS_FULL;
use crate::orchestration::opened::InboxStore;
pub(super) use crate::orchestration::opened::{Late, Opened};
use crate::orchestration::{Action, IncomingEvent, Orchestrator};
use std::sync::{Arc, MutexGuard};

fn unavailable(detail: String) -> CryptoError {
    CryptoError::StoreUnavailable { detail }
}

impl From<LocalStoreError> for CryptoError {
    fn from(e: LocalStoreError) -> Self {
        unavailable(e.to_string())
    }
}

impl OrchestratorCore {
    /// Keep opened messages and the record of processed ones in `store` from now on. Called once,
    /// before the first event.
    pub fn keep_opened_in(&self, store: Arc<LocalStore>) {
        // In the order every call takes the two, so none is halfway through.
        let _orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        *self.opened() = Opened::kept_in(Arc::new(InboxStore::Platform(store)));
    }

    /// The platform handled `message_id`: what it had to write is written.
    pub fn opened_handled(&self, message_id: String) -> Result<(), CryptoError> {
        self.opened().handled(&message_id).map_err(unavailable)
    }

    pub(super) fn opened(&self) -> MutexGuard<'_, Opened> {
        self.opened.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The orchestrator, once nothing it opened waits to be written. What gives out a session or
    /// prekeys, or spends a sending key, takes it from here.
    pub(super) fn settled(&self) -> Result<MutexGuard<'_, Orchestrator>, CryptoError> {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        self.opened().settle().map_err(unavailable)?;
        Ok(orch)
    }

    /// `event`, and everything its answer needs written.
    pub(super) fn carry_out(&self, event: IncomingEvent) -> Result<Vec<Action>, CryptoError> {
        let mut orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        self.opened()
            .handle_event(&mut orch, event)
            .map_err(unavailable)
    }

    /// `actions` the orchestrator answered outside an event. `orch` comes from `settled`.
    pub(super) fn answer(
        &self,
        orch: &mut Orchestrator,
        actions: Vec<Action>,
        late: Late,
    ) -> Result<Vec<Action>, CryptoError> {
        self.opened()
            .answer(orch, actions, late)
            .map_err(unavailable)
    }
}
