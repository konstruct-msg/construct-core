//! Whether to open a session with a device right now.
//!
//! Decided here because two clients must answer it alike: one that opens a session with nothing to
//! put in it spends a one-time prekey of the peer, and the peer may be opening its own at the same
//! moment. Measured 2026-09-04: such an opening after a restart cost 32 seconds of silence and
//! seven prekeys between two devices.
//!
//! Two peers who both have something to send still both open. Each keeps both states, and the first
//! message either side reads settles on one (`construct-docs/decisions/sessions-renew-by-sending.md`).

/// What to do about opening a session with one device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitiationDecision {
    /// Open a fresh session as INITIATOR now.
    Initiate,
    /// One of ours is already in flight. Join it — do not start a second.
    ///
    /// A second init is not a retry: it derives a new root key and spends another one-time
    /// prekey for a state that will not be used.
    JoinInFlight,
    /// The peer's handshake is in hand: open from it rather than build a second state.
    YieldToPeer,
    /// Nothing to send and no init in the air. Opening here spends a prekey on a session that
    /// carries nothing, and doubles the chance of colliding with the peer's next one.
    Wait,
}

impl InitiationDecision {
    /// Stable wire spelling, so a client can log and compare it without re-deriving the names.
    pub fn as_wire(&self) -> &'static str {
        match self {
            InitiationDecision::Initiate => "Initiate",
            InitiationDecision::JoinInFlight => "JoinInFlight",
            InitiationDecision::YieldToPeer => "YieldToPeer",
            InitiationDecision::Wait => "Wait",
        }
    }
}

/// What the caller knows at the moment it wants a session.
///
/// Every field is something only the caller can see — the network, the outbox, the UI. The
/// decision over them is made here so that two clients make the same one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitiationContext {
    /// We are opening a session with this device right now (bundle fetch and init).
    pub our_init_in_flight: bool,
    /// We have the peer's init in hand — received, not yet completed.
    pub peer_init_in_flight: bool,
    /// Something is waiting to be sent to this device: a typed message, a queued one, a receipt
    /// the user can see the absence of. Not "the app would like a warm session".
    pub have_outbound_work: bool,
}

/// Decide whether to open a session with `peer_device_id` right now.
///
/// The order of the arms is the content:
///
/// 1. **Ours is in flight** — join it. A second prekey spent for nothing.
/// 2. **Theirs is in hand** — open from it. Initiating as well would be harmless — both states are
///    kept and one wins on the first read — but it spends a prekey for a state that loses.
/// 3. **We have something to send** — initiate.
/// 4. **Otherwise** — wait: whatever is sent later is the reason to open, and it opens then.
pub fn plan_initiation(ctx: &InitiationContext) -> InitiationDecision {
    if ctx.our_init_in_flight {
        return InitiationDecision::JoinInFlight;
    }
    if ctx.peer_init_in_flight {
        return InitiationDecision::YieldToPeer;
    }
    if ctx.have_outbound_work {
        return InitiationDecision::Initiate;
    }
    InitiationDecision::Wait
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> InitiationContext {
        InitiationContext {
            our_init_in_flight: false,
            peer_init_in_flight: false,
            have_outbound_work: false,
        }
    }

    // ── The initiation that caused the outage ────────────────────────────────

    /// **B at 12:30:11.** No session after a restart, nothing to send, no init in the air. The
    /// old behaviour opened one anyway and collided with A thirty-three seconds later.
    #[test]
    fn a_restart_with_nothing_to_say_does_not_open_a_session() {
        assert_eq!(plan_initiation(&ctx()), InitiationDecision::Wait);
    }

    /// **A at 12:30:44.** Its user typed. Waiting here would be the opposite defect — a message
    /// the user believes they sent, sitting behind a session nobody opened.
    #[test]
    fn something_to_send_opens_a_session() {
        let mut c = ctx();
        c.have_outbound_work = true;
        assert_eq!(plan_initiation(&c), InitiationDecision::Initiate);
    }

    // ── Our own init already in flight ───────────────────────────────────────

    /// The plan's first item, stated: a second init spends a second prekey for a state that will
    /// not be used. Outbound work does not override it — the work goes into the session that is
    /// already opening.
    #[test]
    fn a_second_init_is_never_started_while_ours_is_in_flight() {
        let mut c = ctx();
        c.our_init_in_flight = true;
        assert_eq!(plan_initiation(&c), InitiationDecision::JoinInFlight);

        c.have_outbound_work = true;
        assert_eq!(plan_initiation(&c), InitiationDecision::JoinInFlight);

        // Even against an inbound init: ours went first, and the record keeps both.
        c.peer_init_in_flight = true;
        assert_eq!(plan_initiation(&c), InitiationDecision::JoinInFlight);
    }

    // ── Their handshake in hand ──────────────────────────────────────────────

    /// Both sides open from the other's handshake instead of each building its own. Until
    /// 2026-09-27 the pair was ranked and the higher id initiated; a record that keeps its
    /// previous states converges without the ranking.
    ///
    /// Mutation: initiate when `have_outbound_work` even with the peer's handshake in hand — the
    /// second assertion reddens.
    #[test]
    fn the_peers_handshake_is_opened_from() {
        let mut c = ctx();
        c.peer_init_in_flight = true;
        assert_eq!(plan_initiation(&c), InitiationDecision::YieldToPeer);
        c.have_outbound_work = true;
        assert_eq!(plan_initiation(&c), InitiationDecision::YieldToPeer);
    }

    /// The wire spellings are compared across clients and printed into logs; pin them.
    #[test]
    fn the_wire_spellings_are_stable() {
        assert_eq!(InitiationDecision::Initiate.as_wire(), "Initiate");
        assert_eq!(InitiationDecision::JoinInFlight.as_wire(), "JoinInFlight");
        assert_eq!(InitiationDecision::YieldToPeer.as_wire(), "YieldToPeer");
        assert_eq!(InitiationDecision::Wait.as_wire(), "Wait");
    }
}
