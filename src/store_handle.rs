//! The local store as the core holds it.

use construct_store::Store;
use std::sync::Arc;

/// The Rust client owns its store directly. Mobile bindings hold a wipeable handle.
pub(crate) enum StoreHandle {
    Native(Arc<Store>),
    #[cfg(any(feature = "ios", feature = "mac", feature = "android"))]
    Platform(Arc<crate::LocalStore>),
}

impl StoreHandle {
    pub(crate) fn with<T>(
        &self,
        f: impl FnOnce(&Store) -> Result<T, construct_store::StoreError>,
    ) -> Result<T, String> {
        match self {
            Self::Native(store) => f(store).map_err(|e| e.to_string()),
            #[cfg(any(feature = "ios", feature = "mac", feature = "android"))]
            Self::Platform(store) => store.with(f).map_err(|e| e.to_string()),
        }
    }
}

#[cfg(test)]
thread_local! {
    /// A store that takes no write, for the tests of this thread.
    pub(crate) static DISK_IS_FULL: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}
