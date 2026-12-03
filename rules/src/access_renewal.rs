//! When a client renews its access token, and what a call does when the server refuses the token
//! it carried. A renewal is always a sign-in with the device key: there are no refresh tokens
//! (construct-docs `decisions/access-renews-by-device-signature.md`).
//!
//! Three clients wrote this three times, and differently. iOS renewed no sooner than 5 s ahead and
//! signed in again for every refused call; Android held a second sign-in within a minute on the
//! same channels; construct-client signed in only when its stream was refused, and after a failed
//! sign-in tried nothing until the stream was refused again. A token the server refuses while the
//! client still holds it as valid is how server #202 broke every mobile client (construct-docs
//! "Выкат 2026-12-02"). One rule now, Android's: the one two incidents shaped (todo 173, 174).
//!
//! The minute is time, not an address, and that is deliberate: a refusal names nothing the client
//! could tell apart. It bounds sign-ins when the server refuses every token, including one it has
//! just issued; a new route (VEIL coming up, the tunnel replaced) is a new chance at once.

/// How long before its stated expiry a token is renewed.
pub const RENEW_AHEAD_SECS: i64 = 5 * 60;

/// After a sign-in, the least time before another on the same route; also when a failed one is
/// tried again.
pub const RETRY_SECS: i64 = 60;

/// gRPC `UNAUTHENTICATED`: the status a refused token gets.
const UNAUTHENTICATED: u32 = 16;

/// Seconds until the held token should be renewed: [`RENEW_AHEAD_SECS`] before `expires_at`
/// (Unix seconds), now when that is past or the expiry is not known. A token saved before its
/// expiry was kept renews at once: the answer states it.
pub fn renew_in_secs(expires_at: Option<i64>, now: i64) -> u64 {
    match expires_at {
        Some(expires_at) => (expires_at.saturating_sub(RENEW_AHEAD_SECS) - now).max(0) as u64,
        None => 0,
    }
}

/// A renewal timer is for the token it was set for. Each sign-in sets its own, so the timer of a
/// token a sign-in has since replaced does nothing: without this, every sign-in a refused call
/// made left one more timer running (construct-client until #62).
pub fn timer_is_for_held_token(timer_expires_at: i64, held_expires_at: Option<i64>) -> bool {
    held_expires_at == Some(timer_expires_at)
}

/// A call that failed, as a platform reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallFailure {
    /// The gRPC status the server (or a relay for it) answered with; `None` when no answer came.
    pub status: Option<u32>,
    /// The call carried an access token.
    pub carried_token: bool,
    /// The call is the device-key sign-in (`AuthenticateDevice`). It is how a new token is got;
    /// asking it for one would wait on itself.
    pub is_sign_in: bool,
    /// The call already went once more after a sign-in.
    pub retried: bool,
}

/// What a failed call does about its token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AfterCallFailure {
    /// The failure is the caller's, as it came.
    Return,
    /// The server refused the token: renew it ([`Renewal::ask`]), and once a new one is in place,
    /// call once more.
    RenewThenRetry,
}

/// What `failure` calls for. Only a refusal of the token the call carried, once, and never for the
/// sign-in itself.
pub fn after_call_failure(failure: CallFailure) -> AfterCallFailure {
    let refused = failure.status == Some(UNAUTHENTICATED);
    if refused && failure.carried_token && !failure.is_sign_in && !failure.retried {
        AfterCallFailure::RenewThenRetry
    } else {
        AfterCallFailure::Return
    }
}

/// What asking for a renewal comes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ask {
    /// A sign-in replaced the refused token meanwhile: call again with the one held now.
    AlreadyReplaced,
    /// Start the sign-in; report it with [`Renewal::landed`].
    Start,
    /// A sign-in is running: wait for it.
    Join,
    /// One was made on this route less than [`RETRY_SECS`] ago: the failure stands.
    Hold,
}

/// One sign-in at a time, and at most one a minute on the same route. Not kept: a new process
/// starts with none made.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Renewal {
    running: bool,
    /// When the last sign-in started (Unix ms), and on which route generation.
    last_start: Option<(i64, u64)>,
}

impl Renewal {
    /// A renewal is wanted: a refused call or a due timer. `held_is_the_refused` — the token held
    /// now is the one the server refused, or the one the timer was set for; false when a sign-in
    /// has replaced it since. `route` is the platform's route generation: it changes when the
    /// path does.
    pub fn ask(&mut self, held_is_the_refused: bool, now_ms: i64, route: u64) -> Ask {
        if !held_is_the_refused {
            return Ask::AlreadyReplaced;
        }
        if self.running {
            return Ask::Join;
        }
        if let Some((at, on)) = self.last_start
            && on == route
            && now_ms.saturating_sub(at) < RETRY_SECS * 1000
        {
            return Ask::Hold;
        }
        self.running = true;
        self.last_start = Some((now_ms, route));
        Ask::Start
    }

    /// The sign-in that [`Ask::Start`] began has landed, whatever its outcome.
    pub fn landed(&mut self) {
        self.running = false;
    }

    /// Whether a sign-in is running.
    pub fn is_running(&self) -> bool {
        self.running
    }
}

/// How a sign-in ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignInOutcome {
    /// A new token, expiring at this Unix second.
    Renewed { expires_at: i64 },
    /// The server removed this device (`device_refusal::erases_device`): nothing more to renew.
    Erased,
    /// Anything else — no answer, a refusal that does not erase. The tokens held stay.
    Failed,
}

/// Seconds until the next renewal after `outcome`, or `None` when there is none to make.
pub fn next_renewal_in_secs(outcome: SignInOutcome, now: i64) -> Option<u64> {
    match outcome {
        SignInOutcome::Renewed { expires_at } => Some(renew_in_secs(Some(expires_at), now)),
        SignInOutcome::Failed => Some(RETRY_SECS as u64),
        SignInOutcome::Erased => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEND: CallFailure = CallFailure {
        status: Some(16),
        carried_token: true,
        is_sign_in: false,
        retried: false,
    };

    /// Mutations that redden it: renew at expiry; never when past it; wait on an unknown expiry.
    #[test]
    fn a_token_renews_five_minutes_ahead_and_at_once_when_late_or_unknown() {
        assert_eq!(renew_in_secs(Some(10_000 + 3_600), 10_000), 3_600 - 300);
        assert_eq!(renew_in_secs(Some(10_000 + 200), 10_000), 0);
        assert_eq!(renew_in_secs(Some(5_000), 10_000), 0);
        assert_eq!(renew_in_secs(None, 10_000), 0);
    }

    /// Mutation that reddens it: ignore the expiry the timer was set for.
    #[test]
    fn a_timer_is_for_the_token_it_was_set_for() {
        assert!(timer_is_for_held_token(100, Some(100)));
        assert!(
            !timer_is_for_held_token(100, Some(200)),
            "a sign-in replaced it"
        );
        assert!(!timer_is_for_held_token(100, None), "signed out");
    }

    /// Mutations that redden it: renew on another status, on no answer, for a call without a
    /// token, for the sign-in itself, or a second time.
    #[test]
    fn only_a_refused_token_renews_and_only_once() {
        assert_eq!(after_call_failure(SEND), AfterCallFailure::RenewThenRetry);
        for failure in [
            CallFailure {
                status: Some(7),
                ..SEND
            },
            CallFailure {
                status: Some(14),
                ..SEND
            },
            CallFailure {
                status: None,
                ..SEND
            },
            CallFailure {
                carried_token: false,
                ..SEND
            },
            CallFailure {
                is_sign_in: true,
                ..SEND
            },
            CallFailure {
                retried: true,
                ..SEND
            },
        ] {
            assert_eq!(
                after_call_failure(failure),
                AfterCallFailure::Return,
                "{failure:?}"
            );
        }
    }

    /// Mutations that redden it: start a second sign-in while one runs; sign in when the token
    /// was already replaced; stay running after it landed.
    #[test]
    fn one_sign_in_at_a_time() {
        let mut renewal = Renewal::default();
        assert_eq!(renewal.ask(false, 0, 1), Ask::AlreadyReplaced);
        assert!(!renewal.is_running(), "a replaced token starts nothing");
        assert_eq!(renewal.ask(true, 0, 1), Ask::Start);
        assert_eq!(renewal.ask(true, 10, 1), Ask::Join);
        assert_eq!(renewal.ask(false, 20, 1), Ask::AlreadyReplaced);
        renewal.landed();
        assert!(!renewal.is_running());
    }

    /// Mutations that redden it: no hold; hold forever; hold across a route change; measure the
    /// minute from the landing instead of the start.
    #[test]
    fn at_most_one_sign_in_a_minute_on_one_route() {
        let mut renewal = Renewal::default();
        assert_eq!(renewal.ask(true, 1_000, 1), Ask::Start);
        renewal.landed();
        assert_eq!(renewal.ask(true, 1_000 + 59_999, 1), Ask::Hold);
        assert_eq!(
            renewal.ask(true, 1_000 + 30_000, 2),
            Ask::Start,
            "a new route may try at once"
        );
        renewal.landed();
        assert_eq!(
            renewal.ask(true, 31_000 + 60_000, 2),
            Ask::Start,
            "a minute after the start"
        );
    }

    /// Mutations that redden it: no retry after a failure; renew at once after one; renew again
    /// after the device was erased.
    #[test]
    fn after_a_sign_in() {
        assert_eq!(
            next_renewal_in_secs(
                SignInOutcome::Renewed {
                    expires_at: 10_000 + 86_400
                },
                10_000
            ),
            Some(86_400 - 300)
        );
        assert_eq!(
            next_renewal_in_secs(SignInOutcome::Failed, 10_000),
            Some(60)
        );
        assert_eq!(next_renewal_in_secs(SignInOutcome::Erased, 10_000), None);
    }
}
