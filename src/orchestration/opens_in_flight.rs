//! The lock on a session open in flight.
//!
//! Opening by sending takes two steps: the core asks the platform for the peer's bundle, and opens
//! once it has it. Between them nothing else may open with the same device — a second open spends
//! another of the peer's one-time prekeys for a state nobody will use.
//!
//! This is all that is left of the session state machine (`session-is-one-state-machine.md`).
//! Two sides opening at once, a late or stale message and a refused open need no phase: a record
//! keeps its previous states, and a decryption error names the state it is about
//! (`sessions-renew-by-sending.md`).
//!
//! In memory only: the fetch dies with the process, and a lock restored by the next one would hold
//! messages behind an open nobody runs.

use std::collections::HashMap;
use std::sync::Arc;

use crate::orchestration::clock::Clock;

/// How long an open holds its lock. A bundle fetch that died with the network is never answered,
/// and would otherwise hold every later message.
const OPENING_TTL_MS: u64 = 30_000;

/// Devices a session is being opened with, and since when.
pub(crate) struct OpensInFlight {
    since_ms: HashMap<String, u64>,
    clock: Arc<dyn Clock>,
}

impl OpensInFlight {
    pub(crate) fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            since_ms: HashMap::new(),
            clock,
        }
    }

    /// Take the lock for `device_id`. `false`: an open is already in flight, wait behind it.
    #[must_use]
    pub(crate) fn begin(&mut self, device_id: &str) -> bool {
        if self.contains(device_id) {
            return false;
        }
        self.since_ms
            .insert(device_id.to_string(), self.clock.now_ms());
        true
    }

    /// The open ended, whatever came of it. Nothing happens if none was in flight.
    pub(crate) fn end(&mut self, device_id: &str) {
        self.since_ms.remove(device_id);
    }

    pub(crate) fn contains(&self, device_id: &str) -> bool {
        let now = self.clock.now_ms();
        self.since_ms
            .get(device_id)
            .is_some_and(|since| is_live(*since, now))
    }

    /// Drop the opens past their TTL. Memory hygiene: `contains` already ignores them.
    pub(crate) fn prune_expired(&mut self) {
        let now = self.clock.now_ms();
        self.since_ms.retain(|_, since| is_live(*since, now));
    }
}

fn is_live(since_ms: u64, now_ms: u64) -> bool {
    now_ms.saturating_sub(since_ms) < OPENING_TTL_MS
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::orchestration::clock::MockClock;

    fn opens() -> (OpensInFlight, Arc<MockClock>) {
        let clock = Arc::new(MockClock::new(1_000));
        (OpensInFlight::new(clock.clone()), clock)
    }

    /// The first caller opens, the second waits behind it, and another device is not held.
    ///
    /// Mutations: `begin` always answers `true`; it locks every device.
    #[test]
    fn one_open_at_a_time_per_device() {
        let (mut o, _) = opens();
        assert!(o.begin("dev"));
        assert!(!o.begin("dev"));
        assert!(o.begin("other"));
    }

    /// Mutation: empty `end`.
    #[test]
    fn an_open_that_ended_holds_nothing() {
        let (mut o, _) = opens();
        assert!(o.begin("dev"));
        o.end("dev");
        assert!(!o.contains("dev"));
        assert!(o.begin("dev"));
    }

    /// An open nobody answered holds through its TTL's last millisecond and is gone at the TTL.
    ///
    /// Mutation: `<` → `<=` in `is_live`.
    #[test]
    fn an_unanswered_open_holds_for_exactly_its_ttl() {
        let (mut o, clock) = opens();
        assert!(o.begin("dev"));
        clock.advance_ms(OPENING_TTL_MS - 1);
        assert!(!o.begin("dev"));
        clock.advance_ms(1);
        assert!(o.begin("dev"));
    }

    /// Mutations: empty `prune_expired`; it drops everything.
    #[test]
    fn pruning_forgets_exactly_the_expired_opens() {
        let (mut o, clock) = opens();
        assert!(o.begin("old"));
        clock.advance_ms(1);
        assert!(o.begin("young"));
        clock.advance_ms(OPENING_TTL_MS - 1);

        o.prune_expired();
        let held: Vec<&String> = o.since_ms.keys().collect();
        assert_eq!(held, ["young"]);
    }
}
