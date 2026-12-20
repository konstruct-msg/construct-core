//! Which front to ask the server by, and for what.
//!
//! A client asks for a ticket by a front's address and gets one for it, with others beside it.
//! Three clients chose the front each their own way, and each got stuck on one the server had
//! retired: it always needs a ticket, so it was always the one asked by, and the others were not
//! renewed (2026-12-19). Two things let go of it here:
//!
//! - the server answers NOT_FOUND for a front it does not have. Such a front is *unknown*: it is
//!   not asked by and not counted as a spare, for the life of the process;
//! - an ask that brought no ticket, whatever the reason, puts the front behind the others.
//!
//! A front that answered with another key is asked by whatever else is held: its new key comes only
//! from the server, under signature (`veil_fronts`). On 2026-12-20 a phone that met the new key of
//! a rebuilt front did not ask, because two others passed for spares, one of them long switched off.
//!
//! An unknown front is neither deleted nor kept from being dialled: the server could otherwise
//! cut a device off from every front with one answer (construct-docs
//! `decisions/short-wait-only-with-somewhere-to-go.md`).

/// A ticket is renewed this long before it ends. A voucher's lasts 45 minutes and is due at once.
pub const RENEW_BEFORE_S: i64 = 14 * 24 * 3_600;
/// Fronts to keep that could be dialled now, so that losing one leaves another.
pub const SPARE_FLOOR: usize = 2;

/// A front this device holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldFront {
    pub address: String,
    /// When the bearer ticket ends, Unix seconds. `None`: none held, or it does not read.
    pub bearer_until_s: Option<i64>,
    /// The same of the ticket bound to this device's key.
    pub key_bound_until_s: Option<i64>,
    /// It carries the traffic now.
    pub in_use: bool,
    /// The last dial to it failed, or met another key.
    pub failing: bool,
    /// A dial met another key than its pin (`veil_fronts`).
    pub disputed: bool,
    /// The server answered NOT_FOUND for it, and has issued no ticket for it since.
    pub unknown: bool,
    /// Asks by it since the last that brought a ticket. Of this process.
    pub asked_in_vain: u32,
}

impl HeldFront {
    fn live(&self, now_s: i64) -> bool {
        let live = |until: Option<i64>| until.is_some_and(|t| t > now_s);
        live(self.bearer_until_s) || live(self.key_bound_until_s)
    }

    /// The ticket it needs. The bearer one only opens the way to the key-bound one, which relays
    /// prefer; with that held and fresh nothing is due.
    fn due(&self, now_s: i64) -> Option<Ticket> {
        if !self.live(now_s) {
            return Some(Ticket::Bearer);
        }
        let fresh = self
            .key_bound_until_s
            .is_some_and(|t| t - now_s >= RENEW_BEFORE_S);
        (!fresh).then_some(Ticket::KeyBound)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ticket {
    /// No ticket of any kind lives: the one anybody signed in may have.
    Bearer,
    /// The one bound to this device's key is missing or ends soon.
    KeyBound,
    /// No ticket is due; wanted are the others that come with the answer, or the front's new key.
    Spares,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ask {
    By {
        address: String,
        ticket: Ticket,
    },
    /// There is no front to name: what a device that holds none does.
    Unnamed,
    NoneDue,
}

/// Whether there is a front to go to: one with a live ticket. An unknown one counts, since it is
/// dialled like any other.
pub fn ready_to_dial(fronts: &[HeldFront], now_s: i64) -> bool {
    fronts.iter().any(|f| f.live(now_s))
}

/// What to ask the server for now. `fronts`: newest first. How often to ask is the client's.
pub fn next_ask(fronts: &[HeldFront], now_s: i64) -> Ask {
    let known = || fronts.iter().filter(|f| !f.unknown);
    if known().next().is_none() {
        return Ask::Unnamed;
    }
    // `min_by_key` takes the first of equals, which is the newest.
    let due = known()
        .filter_map(|f| f.due(now_s).map(|ticket| (f, ticket)))
        .min_by_key(|(f, _)| (f.asked_in_vain, !f.in_use));
    if let Some((front, ticket)) = due {
        return Ask::By {
            address: front.address.clone(),
            ticket,
        };
    }
    if let Some(front) = known()
        .filter(|f| f.disputed)
        .min_by_key(|f| f.asked_in_vain)
    {
        return Ask::By {
            address: front.address.clone(),
            ticket: Ticket::Spares,
        };
    }
    let spares = known().filter(|f| f.live(now_s) && !f.failing).count();
    if spares >= SPARE_FLOOR {
        return Ask::NoneDue;
    }
    known()
        .min_by_key(|f| (f.asked_in_vain, f.failing))
        .map_or(Ask::Unnamed, |f| Ask::By {
            address: f.address.clone(),
            ticket: Ticket::Spares,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;
    const DAY: i64 = 24 * 3_600;

    /// A front with nothing due: both tickets, sixty days.
    fn front(address: &str) -> HeldFront {
        HeldFront {
            address: address.into(),
            bearer_until_s: Some(NOW + 60 * DAY),
            key_bound_until_s: Some(NOW + 60 * DAY),
            in_use: false,
            failing: false,
            disputed: false,
            unknown: false,
            asked_in_vain: 0,
        }
    }

    fn bare(address: &str) -> HeldFront {
        HeldFront {
            bearer_until_s: None,
            key_bound_until_s: None,
            ..front(address)
        }
    }

    fn by(address: &str, ticket: Ticket) -> Ask {
        Ask::By {
            address: address.into(),
            ticket,
        }
    }

    /// The owner's phone, 2026-12-19: the retired front came first and needed a ticket for ever.
    #[test]
    fn a_retired_front_does_not_hold_up_the_one_that_lives() {
        let ends_soon = HeldFront {
            key_bound_until_s: Some(NOW + 3 * DAY),
            ..front("live")
        };
        let mut retired = bare("retired");
        let ask = |retired: &HeldFront| next_ask(&[retired.clone(), ends_soon.clone()], NOW);
        assert_eq!(ask(&retired), by("retired", Ticket::Bearer));
        retired.unknown = true;
        assert_eq!(ask(&retired), by("live", Ticket::KeyBound));
        // A server that does not say NOT_FOUND yet: the ask in vain is enough to move on.
        retired.unknown = false;
        retired.asked_in_vain = 1;
        assert_eq!(ask(&retired), by("live", Ticket::KeyBound));
    }

    #[test]
    fn a_retired_front_with_a_live_ticket_is_not_a_spare_and_not_asked_by() {
        let retired = HeldFront {
            unknown: true,
            ..front("retired")
        };
        assert_eq!(
            next_ask(&[retired, front("live")], NOW),
            by("live", Ticket::Spares)
        );
    }

    #[test]
    fn with_no_front_the_server_knows_it_asks_as_a_device_that_holds_none() {
        let retired = HeldFront {
            unknown: true,
            ..bare("retired")
        };
        assert_eq!(next_ask(&[], NOW), Ask::Unnamed);
        assert_eq!(next_ask(&[retired], NOW), Ask::Unnamed);
    }

    #[test]
    fn what_is_due_follows_the_tickets_held() {
        let held = |bearer, key_bound| HeldFront {
            bearer_until_s: bearer,
            key_bound_until_s: key_bound,
            ..front("a")
        };
        let due = |bearer, key_bound| held(bearer, key_bound).due(NOW);
        let long = Some(NOW + 60 * DAY);
        assert_eq!(due(None, None), Some(Ticket::Bearer));
        assert_eq!(due(Some(NOW), Some(NOW)), Some(Ticket::Bearer), "ended");
        assert_eq!(due(Some(NOW + 1), None), Some(Ticket::KeyBound));
        assert_eq!(due(long, Some(NOW)), Some(Ticket::KeyBound));
        let window = Some(NOW + RENEW_BEFORE_S - 1);
        assert_eq!(due(long, window), Some(Ticket::KeyBound));
        assert_eq!(due(long, Some(NOW + RENEW_BEFORE_S)), None);
        assert_eq!(due(None, long), None, "the key-bound one is enough");
    }

    #[test]
    fn the_front_in_use_is_first_then_the_newest() {
        let in_use = HeldFront {
            in_use: true,
            ..bare("in use")
        };
        assert_eq!(
            next_ask(&[bare("new"), bare("old"), in_use.clone()], NOW),
            by("in use", Ticket::Bearer)
        );
        assert_eq!(
            next_ask(&[bare("new"), bare("old")], NOW),
            by("new", Ticket::Bearer)
        );
        // Each ask in vain puts it behind, the one in use as well.
        let tired = HeldFront {
            asked_in_vain: 2,
            ..in_use
        };
        let once = HeldFront {
            asked_in_vain: 1,
            ..bare("new")
        };
        assert_eq!(next_ask(&[tired, once], NOW), by("new", Ticket::Bearer));
    }

    #[test]
    fn two_fronts_to_dial_are_enough_and_a_failing_one_is_not_one() {
        let failing = HeldFront {
            failing: true,
            in_use: true,
            ..front("failing")
        };
        let (a, b) = (front("a"), front("b"));
        assert_eq!(next_ask(&[a.clone(), b.clone()], NOW), Ask::NoneDue);
        assert_eq!(
            next_ask(std::slice::from_ref(&a), NOW),
            by("a", Ticket::Spares)
        );
        assert_eq!(
            next_ask(&[failing.clone(), a.clone()], NOW),
            by("a", Ticket::Spares),
            "by the one that answers"
        );
        assert_eq!(
            next_ask(std::slice::from_ref(&failing), NOW),
            by("failing", Ticket::Spares),
            "the name is only a name: the request goes by whatever path is up"
        );
        assert_eq!(next_ask(&[failing, a, b], NOW), Ask::NoneDue);
    }

    /// The iPhone of 2026-12-20: two others held, so the new key was never asked for.
    #[test]
    fn a_front_that_answers_with_another_key_is_asked_by_with_spares_enough() {
        let changed = HeldFront {
            disputed: true,
            failing: true,
            ..front("changed")
        };
        let (a, b) = (front("a"), front("b"));
        let held = [a.clone(), b, changed.clone()];
        assert_eq!(next_ask(&held, NOW), by("changed", Ticket::Spares));
        // A ticket that is due comes first, and a front the server does not have is left alone.
        let due = bare("due");
        assert_eq!(
            next_ask(&[changed.clone(), due], NOW),
            by("due", Ticket::Bearer)
        );
        let retired = HeldFront {
            unknown: true,
            ..changed.clone()
        };
        assert_eq!(next_ask(&[retired, a], NOW), by("a", Ticket::Spares));
        let tired = HeldFront {
            asked_in_vain: 1,
            ..changed.clone()
        };
        let other = HeldFront {
            address: "other".into(),
            ..changed
        };
        assert_eq!(next_ask(&[tired, other], NOW), by("other", Ticket::Spares));
    }

    #[test]
    fn asks_for_spares_go_round_the_fronts_too() {
        let tired = HeldFront {
            asked_in_vain: 1,
            ..front("a")
        };
        let failing = HeldFront {
            failing: true,
            ..front("b")
        };
        assert_eq!(next_ask(&[tired, failing], NOW), by("b", Ticket::Spares));
    }

    #[test]
    fn a_front_is_ready_while_any_ticket_of_it_lives() {
        let only = |f: HeldFront| ready_to_dial(&[f], NOW);
        assert!(!ready_to_dial(&[], NOW));
        assert!(!only(bare("a")));
        for (bearer, key_bound) in [(Some(NOW + 1), None), (None, Some(NOW + 1))] {
            assert!(only(HeldFront {
                bearer_until_s: bearer,
                key_bound_until_s: key_bound,
                unknown: true,
                ..bare("a")
            }));
        }
        assert!(!only(HeldFront {
            bearer_until_s: Some(NOW),
            ..bare("a")
        }));
    }
}
