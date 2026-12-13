//! When a client asks the issuer for Privacy Pass tokens, and what a sealed envelope pays with.
//!
//! A token goes with every sealed envelope that carries no credential the recipient issued
//! (construct-docs `decisions/sealed-sender-anti-abuse-economics.md`,
//! `decisions/contact-traffic-is-vouched-not-purchased.md`). Under the server's `enforce` an
//! envelope with neither is refused, so the wallet is a bank kept ahead of demand, not a handful
//! pulled when one runs out.
//!
//! Three clients wrote this three times (construct-docs todo 378, B2). The numbers agreed; the
//! behaviour did not. construct-client did not wait for a batch already on its way and sent past it
//! without a token (iOS measured that on 2026-08-04: 93 of 271 in one hour), filled a warm wallet
//! with no pause below 60, did not send a refused paid envelope again, and kept a paid unit with no
//! age. Android had no unit at all, so an album paid once per envelope — about 30 tokens, a young
//! account's whole hour. One rule now, iOS's: the one the measurements shaped.
//!
//! The token itself never leaves the core: the wallet, the issuance batch and the pinned issuer key
//! are `construct_core::privacy_pass`. What lives here decides when and with what.
//!
//! Pacing and back-off are time, not an address, and that is deliberate: they are the issuer's
//! hourly rate, which the server counts by the UTC hour, and our politeness toward it. A refusal
//! that names its state is a refusal of one envelope (`refusal_label`), and that one is answered
//! by paying, once.

use crate::grpc_status::UNAVAILABLE;

/// Blinded points a call: the server's bound on one `IssueTokens`.
pub const BATCH: u32 = 20;
/// The wallet is filled toward this: one hour of a mature account's issuance (120/h).
///
/// It was 20 on iOS until 2026-08-19, and 20 is why the wallet ran dry under load: that day an
/// account sent 1900 sealed messages against a daily budget of 2880 and still sent 1306 of them
/// without a token. The cap is a rate, not a quota; a buffer this deep is what a burst draws down
/// instead of racing the rate limiter.
pub const BANK: u32 = 120;
/// Below this the wallet is cold — first start, or a wallet cleared — and fills toward [`BANK`] at
/// once, batch after batch, without our pacing. Only a cold start may skip it.
pub const COLD: u32 = 10;
/// Never held more than this.
pub const MAX: u32 = 500;
/// Between two successful batches: our own politeness toward the issuer.
pub const PACING_MS: i64 = 90_000;
/// After a transport failure or a refused access token: a blip must not cost an hour.
pub const TRANSIENT_RETRY_MS: i64 = 120_000;
/// After the issuer said it is not configured, or a batch did not verify: these do not recover
/// because a clock struck.
pub const REFUSED_RETRY_MS: i64 = 3_600_000;
/// How long a send with an empty wallet waits for a batch already on its way. Under `enforce` a
/// send without a token is refused and costs a round trip anyway; paid at most once a batch, and
/// never while the issuer is backing off.
pub const TOKEN_WAIT_MS: i64 = 2_000;
/// How long a paid unit covers later envelopes of its message. The server keeps the unit 2 h
/// (`SPEND_UNIT_TTL`); half an hour less leaves room for a fast clock and the gap between attaching
/// the token and the server writing the unit. Retries come within minutes.
pub const UNIT_COVERS_MS: i64 = 90 * 60 * 1000;

const HOUR_MS: i64 = 3_600_000;

/// gRPC statuses this rule reads.
const FAILED_PRECONDITION: u32 = 9;
const RESOURCE_EXHAUSTED: u32 = 8;
const UNAUTHENTICATED: u32 = 16;

/// The prefix of the server's refusal of an envelope's payment: `privacy_pass:<label>`
/// (`missing_token`, `invalid_token`, `double_spent`, `decrypt_failed`, …).
const REFUSAL_PREFIX: &str = "privacy_pass:";

/// How an issuance ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// This many tokens came back finalized.
    Issued(u32),
    /// The hourly cap (RESOURCE_EXHAUSTED).
    RateLimited,
    /// Issuance is not configured on the server.
    Disabled,
    /// The access token was refused.
    Unauthenticated,
    /// The batch did not verify against the pinned issuer key, or the answer cannot be finalized.
    Rejected,
    /// No answer, or one that says the path failed.
    Transport,
}

/// What an `IssueTokens` call that failed with `status` (`None`: no answer came) and `message` was.
pub fn outcome_of_status(status: Option<u32>, message: &str) -> Outcome {
    match status {
        Some(RESOURCE_EXHAUSTED) => Outcome::RateLimited,
        Some(UNAUTHENTICATED) => Outcome::Unauthenticated,
        // The server: UNAVAILABLE "privacy pass: token issuance not configured".
        Some(UNAVAILABLE) => {
            let m = message.to_lowercase();
            if m.contains("not configured") || m.contains("token issuance") {
                Outcome::Disabled
            } else {
                Outcome::Transport
            }
        }
        _ => Outcome::Transport,
    }
}

/// When to ask the issuer again after `outcome` (Unix ms); `now_ms` after a success.
pub fn retry_at(outcome: Outcome, now_ms: i64) -> i64 {
    match outcome {
        Outcome::Issued(_) => now_ms,
        Outcome::Transport | Outcome::Unauthenticated => now_ms + TRANSIENT_RETRY_MS,
        // The issuer counts by the UTC hour (`timestamp / 3600`): a cap hit at 14:55 opens at
        // 15:00, not 15:55. Strictly after now: a refusal on the boundary is the new hour's.
        Outcome::RateLimited => (now_ms.div_euclid(HOUR_MS) + 1) * HOUR_MS,
        Outcome::Disabled | Outcome::Rejected => now_ms + REFUSED_RETRY_MS,
    }
}

/// What a client may do about the wallet right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    /// Start a batch of [`Issuance::batch_size`].
    Start,
    /// One is on its way: a send that needs a token waits for it, up to [`TOKEN_WAIT_MS`].
    WaitForInFlight,
    /// The issuer refused; asking inside the back-off cannot succeed, and waiting only adds delay.
    BlockedByBackoff,
    /// The wallet is low, not empty, and we are pacing successful batches. Nothing is at stake.
    BlockedByPacing,
    /// The wallet holds [`BANK`] or more.
    Banked,
}

/// What an app trigger (start, foreground, reconnect, background fetch) does about the wallet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bootstrap {
    /// Banked, a batch is on its way, or the issuer refused.
    Skip,
    /// Cold: fill toward [`BANK`] now, up to this many batches, without our pacing. Stop at a batch
    /// that adds nothing ([`cold_fill_continues`]): that is the issuer saying the hour is full.
    ColdStart { batches: u32 },
    /// Below the bank, not cold: one batch, at the usual pace ([`Issuance::gate`]).
    Bank,
}

/// The issuer as this device last heard from it. Not kept: a new process asks afresh.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Issuance {
    in_flight: bool,
    /// Our pacing of successful batches, Unix ms.
    pacing_until_ms: Option<i64>,
    /// The issuer refused: not asked again before this, Unix ms.
    backoff_until_ms: Option<i64>,
}

impl Issuance {
    /// What to do now, holding `balance` tokens. An empty wallet outranks our own pacing: the pacing
    /// is politeness toward an issuer that says no when it means no, and being polite with an empty
    /// wallet costs a refused message. It does not outrank the issuer's no.
    pub fn gate(&self, balance: u32, now_ms: i64) -> Gate {
        if self.in_flight {
            return Gate::WaitForInFlight;
        }
        if self.backoff_until_ms.is_some_and(|t| t > now_ms) {
            return Gate::BlockedByBackoff;
        }
        if balance >= BANK {
            return Gate::Banked;
        }
        if balance == 0 {
            return Gate::Start;
        }
        if self.pacing_until_ms.is_some_and(|t| t > now_ms) {
            return Gate::BlockedByPacing;
        }
        Gate::Start
    }

    /// What an app trigger does, holding `balance`.
    pub fn bootstrap(&self, balance: u32, now_ms: i64) -> Bootstrap {
        if self.in_flight || balance >= BANK || self.backoff_until_ms.is_some_and(|t| t > now_ms) {
            return Bootstrap::Skip;
        }
        if balance < COLD {
            Bootstrap::ColdStart {
                batches: (BANK - balance).div_ceil(BATCH),
            }
        } else {
            Bootstrap::Bank
        }
    }

    /// How many points to ask for, holding `balance`: a batch, or the room left below the bank.
    /// Never zero: a forced batch over a banked wallet still asks for one.
    pub fn batch_size(balance: u32) -> u32 {
        BANK.saturating_sub(balance).clamp(1, BATCH)
    }

    /// A batch was started.
    pub fn started(&mut self) {
        self.in_flight = true;
    }

    /// A batch of a cold fill is about to start: the one fill that skips our pacing.
    pub fn cold_batch(&mut self) {
        self.pacing_until_ms = None;
        self.in_flight = true;
    }

    /// The batch that [`started`](Self::started) ended with `outcome`.
    pub fn ended(&mut self, outcome: Outcome, now_ms: i64) {
        self.in_flight = false;
        match outcome {
            Outcome::Issued(_) => {
                self.pacing_until_ms = Some(now_ms + PACING_MS);
                self.backoff_until_ms = None;
            }
            other => self.backoff_until_ms = Some(retry_at(other, now_ms)),
        }
    }

    /// The server just refused an envelope's payment: whatever pacing or back-off is held is stale
    /// by definition. Clears both; the caller then asks [`gate`](Self::gate) as usual.
    pub fn force(&mut self) {
        self.pacing_until_ms = None;
        self.backoff_until_ms = None;
    }

    /// Whether a batch is on its way.
    pub fn is_in_flight(&self) -> bool {
        self.in_flight
    }
}

/// Whether a cold fill goes on after a batch took the wallet from `before` to `after` tokens: the
/// batch added something, and the bank still has room.
pub fn cold_fill_continues(before: u32, after: u32) -> bool {
    after > before && after < BANK
}

/// The label of the server's refusal of an envelope's payment (`missing_token`, `double_spent`, …),
/// or `None` when the failure is something else. Sealed sends are unary calls: the status is all.
pub fn refusal_label(status: Option<u32>, message: &str) -> Option<&str> {
    if status != Some(FAILED_PRECONDITION) {
        return None;
    }
    message.strip_prefix(REFUSAL_PREFIX)
}

/// What a sealed envelope pays with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Payment {
    /// The recipient's intake credential: no token owed.
    Credential,
    /// A token from the wallet, with the message's spend id. Without one in the wallet (or no
    /// server key to seal it to) it goes without; the certificate seal still hides the sender.
    Token,
    /// Another envelope of the same message to the same account already paid: the spend id alone.
    Covered,
}

/// What an envelope pays with. `has_credential`: the recipient's intake credential is held for it.
/// `unit_paid`: an envelope of the same message to the same account carried a token, within
/// [`UNIT_COVERS_MS`] ([`unit_covers`]). `after_refusal`: the server refused this envelope's payment
/// once already ([`refusal_label`]).
///
/// A refusal is proof that what was presented was not honoured — the credential, or the unit the
/// server no longer holds — so the envelope sent again pays. Offered again it buys the same refusal:
/// iOS measured that loop on 2026-09-14, the wallet growing 178 → 198 between two identical
/// `missing_token` refusals and the message marked failed at the end. Never an identified send: a
/// server that could force one by refusing could name any sender on demand.
pub fn payment(has_credential: bool, unit_paid: bool, after_refusal: bool) -> Payment {
    if after_refusal {
        Payment::Token
    } else if has_credential {
        Payment::Credential
    } else if unit_paid {
        Payment::Covered
    } else {
        Payment::Token
    }
}

/// Whether a unit paid at `paid_at_ms` still covers an envelope sent at `now_ms`. A paid time in the
/// future means the clock went back, and the age is unknown rather than small: pay.
pub fn unit_covers(paid_at_ms: i64, now_ms: i64) -> bool {
    let age = now_ms - paid_at_ms;
    (0..UNIT_COVERS_MS).contains(&age)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_765_000_000_000;

    /// Mutations that redden it: any arm of the classification swapped, the message check dropped,
    /// either phrase unmatched, or the match made case-sensitive.
    #[test]
    fn an_issuance_failure_is_classified_by_status_and_message() {
        assert_eq!(outcome_of_status(Some(8), ""), Outcome::RateLimited);
        assert_eq!(outcome_of_status(Some(16), ""), Outcome::Unauthenticated);
        assert_eq!(
            outcome_of_status(Some(14), "privacy pass: token issuance not configured"),
            Outcome::Disabled
        );
        assert_eq!(
            outcome_of_status(Some(14), "Not Configured"),
            Outcome::Disabled
        );
        assert_eq!(
            outcome_of_status(Some(14), "Token Issuance off"),
            Outcome::Disabled
        );
        assert_eq!(
            outcome_of_status(Some(14), "connection reset"),
            Outcome::Transport
        );
        assert_eq!(
            outcome_of_status(Some(13), "not configured"),
            Outcome::Transport
        );
        assert_eq!(outcome_of_status(None, ""), Outcome::Transport);
    }

    /// Mutations that redden it: the cap waits a flat hour; a blip waits the hour; a refusal waits
    /// two minutes; the boundary belongs to the old hour.
    #[test]
    fn the_cap_waits_for_the_next_utc_hour_and_the_rest_keep_their_own_delay() {
        let at_14_55 = 14 * HOUR_MS + 55 * 60_000;
        assert_eq!(retry_at(Outcome::RateLimited, at_14_55), 15 * HOUR_MS);
        assert_eq!(
            retry_at(Outcome::RateLimited, 15 * HOUR_MS),
            16 * HOUR_MS,
            "a refusal on the boundary is the new hour's"
        );
        assert_eq!(retry_at(Outcome::Transport, NOW), NOW + 120_000);
        assert_eq!(retry_at(Outcome::Unauthenticated, NOW), NOW + 120_000);
        assert_eq!(retry_at(Outcome::Disabled, NOW), NOW + 3_600_000);
        assert_eq!(retry_at(Outcome::Rejected, NOW), NOW + 3_600_000);
        assert_eq!(retry_at(Outcome::Issued(20), NOW), NOW);
    }

    /// The burst iOS measured: an empty wallet with a batch on its way waits for it, and our own
    /// pacing never holds an empty wallet back. Mutations that redden it: pacing checked before the
    /// empty wallet; in-flight not first; back-off ignored; the bank not checked.
    #[test]
    fn an_empty_wallet_outranks_pacing_but_not_the_issuer() {
        let mut issuance = Issuance::default();
        assert_eq!(issuance.gate(0, NOW), Gate::Start);
        issuance.started();
        assert_eq!(issuance.gate(0, NOW), Gate::WaitForInFlight);
        issuance.ended(Outcome::Issued(20), NOW);
        assert_eq!(issuance.gate(20, NOW + 1), Gate::BlockedByPacing);
        assert_eq!(issuance.gate(0, NOW + 1), Gate::Start, "empty beats pacing");
        assert_eq!(issuance.gate(20, NOW + PACING_MS), Gate::Start);
        assert_eq!(issuance.gate(BANK, NOW + PACING_MS), Gate::Banked);
        assert_eq!(issuance.gate(BANK - 1, NOW + PACING_MS), Gate::Start);

        issuance.started();
        issuance.ended(Outcome::RateLimited, NOW);
        assert_eq!(issuance.gate(0, NOW + 1), Gate::BlockedByBackoff);
        assert_eq!(
            issuance.gate(0, retry_at(Outcome::RateLimited, NOW)),
            Gate::Start
        );
    }

    /// Mutations that redden it: a success keeps the back-off; a failure clears pacing or arms none.
    #[test]
    fn a_success_paces_and_clears_the_back_off_and_a_failure_backs_off() {
        let mut issuance = Issuance::default();
        issuance.started();
        issuance.ended(Outcome::Transport, NOW);
        assert_eq!(issuance.gate(5, NOW + 119_999), Gate::BlockedByBackoff);
        assert_eq!(issuance.gate(5, NOW + 120_000), Gate::Start);
        issuance.started();
        issuance.ended(Outcome::Issued(20), NOW + 120_000);
        assert!(!issuance.is_in_flight());
        assert_eq!(issuance.gate(25, NOW + 120_001), Gate::BlockedByPacing);

        // A batch that lands inside a back-off (one started before the refusal was heard, or a
        // cold fill) clears it.
        issuance.started();
        issuance.ended(Outcome::Disabled, NOW);
        issuance.started();
        issuance.ended(Outcome::Issued(20), NOW + 1);
        assert_eq!(issuance.gate(25, NOW + 2), Gate::BlockedByPacing);
    }

    /// Mutations that redden it: force keeps either deadline.
    #[test]
    fn a_refused_payment_clears_pacing_and_back_off() {
        let mut issuance = Issuance::default();
        issuance.started();
        issuance.ended(Outcome::Disabled, NOW);
        issuance.force();
        assert_eq!(issuance.gate(5, NOW + 1), Gate::Start);
        issuance.started();
        issuance.ended(Outcome::Issued(20), NOW);
        issuance.force();
        assert_eq!(issuance.gate(25, NOW + 1), Gate::Start);
    }

    /// Mutations that redden it: cold below another mark; the batch count rounded down; a banked or
    /// backed-off or in-flight wallet not skipped.
    #[test]
    fn a_cold_wallet_fills_in_as_many_batches_as_the_bank_has_room_for() {
        let issuance = Issuance::default();
        assert_eq!(
            issuance.bootstrap(0, NOW),
            Bootstrap::ColdStart { batches: 6 }
        );
        assert_eq!(
            issuance.bootstrap(9, NOW),
            Bootstrap::ColdStart { batches: 6 },
            "111 tokens of room: six batches"
        );
        assert_eq!(issuance.bootstrap(COLD, NOW), Bootstrap::Bank);
        assert_eq!(issuance.bootstrap(BANK - 1, NOW), Bootstrap::Bank);
        assert_eq!(issuance.bootstrap(BANK, NOW), Bootstrap::Skip);

        let mut busy = Issuance::default();
        busy.started();
        assert_eq!(busy.bootstrap(0, NOW), Bootstrap::Skip);
        let mut refused = Issuance::default();
        refused.started();
        refused.ended(Outcome::Disabled, NOW);
        assert_eq!(refused.bootstrap(0, NOW + 1), Bootstrap::Skip);
    }

    /// Mutations that redden it: a cold batch keeps pacing or is not in flight; the fill goes on
    /// after a batch that added nothing or past the bank.
    #[test]
    fn a_cold_fill_skips_pacing_and_stops_at_a_batch_that_adds_nothing() {
        let mut issuance = Issuance::default();
        issuance.started();
        issuance.ended(Outcome::Issued(20), NOW);
        assert_eq!(issuance.gate(5, NOW + 1), Gate::BlockedByPacing);
        issuance.cold_batch();
        assert!(issuance.is_in_flight());
        assert_eq!(issuance.pacing_until_ms, None);

        assert!(cold_fill_continues(20, 40));
        assert!(!cold_fill_continues(20, 20), "the hour is full");
        assert!(!cold_fill_continues(100, BANK));
        assert!(cold_fill_continues(100, BANK - 1));
    }

    /// Mutations that redden it: the room ignored; the batch not capped; zero asked.
    #[test]
    fn a_batch_asks_for_the_room_below_the_bank_and_never_for_nothing() {
        assert_eq!(Issuance::batch_size(0), BATCH);
        assert_eq!(Issuance::batch_size(110), 10);
        assert_eq!(Issuance::batch_size(BANK), 1);
        assert_eq!(Issuance::batch_size(MAX), 1);
    }

    /// Mutations that redden it: another status read as a refusal; the prefix not checked.
    #[test]
    fn a_payment_refusal_is_failed_precondition_with_the_prefix() {
        assert_eq!(
            refusal_label(Some(9), "privacy_pass:double_spent"),
            Some("double_spent")
        );
        assert_eq!(refusal_label(Some(9), "privacy_pass:"), Some(""));
        assert_eq!(refusal_label(Some(9), "sealed sender off"), None);
        assert_eq!(refusal_label(Some(7), "privacy_pass:missing_token"), None);
        assert_eq!(refusal_label(None, "privacy_pass:missing_token"), None);
    }

    /// Mutations that redden it: a refusal offers the credential or the unit again; a credential
    /// pays; a paid unit pays again.
    #[test]
    fn an_envelope_pays_once_a_message_and_always_after_a_refusal() {
        assert_eq!(payment(true, false, false), Payment::Credential);
        assert_eq!(payment(true, true, false), Payment::Credential);
        assert_eq!(payment(false, true, false), Payment::Covered);
        assert_eq!(payment(false, false, false), Payment::Token);
        assert_eq!(payment(true, false, true), Payment::Token);
        assert_eq!(payment(false, true, true), Payment::Token);
    }

    /// Mutations that redden it: the window as long as the server's, unbounded, or a future paid
    /// time taken as fresh.
    #[test]
    fn a_paid_unit_covers_for_ninety_minutes_and_not_across_a_clock_gone_back() {
        assert!(unit_covers(NOW, NOW));
        assert!(unit_covers(NOW, NOW + UNIT_COVERS_MS - 1));
        assert!(!unit_covers(NOW, NOW + UNIT_COVERS_MS));
        assert!(!unit_covers(NOW, NOW + 2 * HOUR_MS));
        assert!(unit_covers(NOW, NOW + 89 * 60_000));
        assert!(
            !unit_covers(NOW, NOW + 90 * 60_000),
            "half an hour inside the server's 2 h"
        );
        assert!(!unit_covers(NOW + 1, NOW));
    }
}
