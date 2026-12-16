//! The clock the orchestration layer asks, injected so that a test can move time.
//!
//! Every expiry it decides (previous states, held messages, ACKs) goes through this trait. It is
//! the wall clock, because the moments are persisted and outlive the process; a jump of the system
//! time moves the expiries with it.

use std::sync::Arc;

pub trait Clock: Send + Sync {
    /// Milliseconds since Unix epoch (wall clock — suitable for persisted
    /// timestamps that must survive app restarts).
    fn now_ms(&self) -> u64;

    /// Seconds since Unix epoch.
    fn now_secs(&self) -> u64 {
        self.now_ms() / 1_000
    }
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        crate::utils::time::now_ms()
    }
}

#[cfg(test)]
pub struct MockClock(std::sync::atomic::AtomicU64);

#[cfg(test)]
impl MockClock {
    pub fn new(initial_ms: u64) -> Self {
        Self(std::sync::atomic::AtomicU64::new(initial_ms))
    }

    /// Advance the clock by `delta_ms` milliseconds.
    pub fn advance_ms(&self, delta_ms: u64) {
        self.0
            .fetch_add(delta_ms, std::sync::atomic::Ordering::Relaxed);
    }

    /// Set the clock to an absolute value.
    pub fn set_ms(&self, ms: u64) {
        self.0.store(ms, std::sync::atomic::Ordering::Relaxed);
    }
}

#[cfg(test)]
impl Clock for MockClock {
    fn now_ms(&self) -> u64 {
        self.0.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// Convenience: create a `SystemClock` wrapped in `Arc<dyn Clock>`.
pub fn system_clock() -> Arc<dyn Clock> {
    Arc::new(SystemClock)
}
