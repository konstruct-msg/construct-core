use std::sync::Arc;

use crate::group::MlsError;

use super::super::mls::{MlsStore, import_mls_store_cfe};

use super::OrchestratorCore;

impl OrchestratorCore {
    pub fn new_mls_store(&self) -> Result<Arc<MlsStore>, MlsError> {
        let (private, public) = self.mls_signer()?;
        Ok(Arc::new(MlsStore::new(private, public)))
    }

    pub fn import_mls_store(&self, data: Vec<u8>) -> Result<Arc<MlsStore>, MlsError> {
        let (private, public) = self.mls_signer()?;
        import_mls_store_cfe(data, private, public)
    }

    fn mls_signer(&self) -> Result<(Vec<u8>, Vec<u8>), MlsError> {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.mls_signer()
            .map_err(|e| MlsError::CryptoError(e.to_string()))
    }
}
