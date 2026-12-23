//! The wall clock: the one place in the crate that reads it.
//!
//! Only the edges ask it. `crypto` takes the moment as an argument, as libsignal's
//! `message_encrypt` and `process_prekey_bundle` do; the orchestration layer passes the time of
//! its injected `orchestration::clock::Clock`, whose production implementation reads this one; a
//! binding with no orchestrator behind it reads it itself. `tests/crypto_reads_no_clock_test.rs`
//! keeps it so.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Time since the Unix epoch; zero when the system clock stands before it.
fn since_epoch() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

/// Seconds since the Unix epoch.
pub fn now() -> u64 {
    since_epoch().as_secs()
}

/// The moment tests happen at when any will do; a test about age adds to it.
#[cfg(test)]
pub(crate) const NOW: u64 = 1_800_000_000;

/// Milliseconds since the Unix epoch.
pub fn now_ms() -> u64 {
    since_epoch().as_millis() as u64
}
