use std::sync::Arc;

use super::super::mls::MlsStore;

use super::OrchestratorCore;

impl OrchestratorCore {
    pub fn open_mls_store(&self, store: Arc<crate::LocalStore>) -> Arc<MlsStore> {
        let (private, public) = self
            .inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .mls_signer();
        Arc::new(MlsStore::open(store, private, public))
    }
}
