//! When to ask the server for the delegations of its signing keys (`ServerTrustService`).
//!
//! A certificate signed with a delegated key opens nothing until its delegation is held. iOS asked
//! by the age of another key, which arrived by itself every day and kept the delegations from
//! being asked for; Android asked only at launch; and neither asked when one was missing
//! (construct-docs todo 479).
//!
//! The shape is the one key sets are fetched with everywhere: a held set is good for a while, an
//! unfamiliar key id is a reason to ask at once, and a short pause after an answer keeps a stream
//! of unfamiliar ids from becoming a stream of requests (OpenID Connect Core 10.1.1;
//! `createRemoteJWKSet` of `jose`). The pause counts from the last *answer*: an ask that failed
//! holds back nothing. One ask at a time is the caller's to keep.

/// How long an answer is good for while nothing is missing. A delegation is published two weeks
/// before the one it follows ends.
pub const GOOD_FOR_S: i64 = 24 * 3_600;
/// How long after an answer a missing key is not asked for again. `jose` waits as long.
pub const PAUSE_S: i64 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustNeed {
    /// The connection is up, and nothing is known to be missing.
    Routine,
    /// The core could not check a signature for want of the key: `awaiting_server_key` of a
    /// receiving open, or the verdict `Unavailable` on a transparency proof.
    KeyMissing,
}

/// Whether to ask now. `answered_at_s`: when the server last answered, whatever it held; `None`:
/// never. An answer from the future is a clock set back and says nothing.
pub fn ask_due(need: TrustNeed, answered_at_s: Option<i64>, now_s: i64) -> bool {
    let holds = match need {
        TrustNeed::Routine => GOOD_FOR_S,
        TrustNeed::KeyMissing => PAUSE_S,
    };
    !answered_at_s.is_some_and(|at| at <= now_s && now_s.saturating_sub(at) < holds)
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: i64 = 1_800_000_000;

    #[test]
    fn never_answered_is_due_whatever_the_need() {
        assert!(ask_due(TrustNeed::Routine, None, T));
        assert!(ask_due(TrustNeed::KeyMissing, None, T));
    }

    /// The defect of todo 479: an answer an hour old held no such key, and nothing asked again.
    #[test]
    fn a_missing_key_is_asked_for_though_the_last_answer_is_fresh() {
        let answered = Some(T - 3_600);
        assert!(!ask_due(TrustNeed::Routine, answered, T));
        assert!(ask_due(TrustNeed::KeyMissing, answered, T));
    }

    #[test]
    fn each_need_waits_its_own_time_after_an_answer() {
        for (need, holds) in [
            (TrustNeed::Routine, GOOD_FOR_S),
            (TrustNeed::KeyMissing, PAUSE_S),
        ] {
            assert!(!ask_due(need, Some(T), T), "{need:?}");
            assert!(!ask_due(need, Some(T), T + holds - 1), "{need:?}");
            assert!(ask_due(need, Some(T), T + holds), "{need:?}");
        }
    }

    /// Otherwise a clock that was ahead when the server answered silences the client until then.
    #[test]
    fn an_answer_from_the_future_does_not_hold_it_back() {
        assert!(ask_due(TrustNeed::Routine, Some(T + 1), T));
        assert!(ask_due(TrustNeed::KeyMissing, Some(T + 1), T));
    }
}
