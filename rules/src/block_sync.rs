//! A block's server row, kept in step with the person's wish.
//!
//! A block lives in two places: the flag in the account's store, which drops what arrives from the
//! person, and the server's `user_blocks` row, which refuses a call and carries the block to the
//! account's other devices and across a reinstall. The row used to be sent once, best-effort, and
//! a lost unblock left it behind for good: the person shown as unblocked could not be called
//! (construct-docs todo 170). So the wanted state is kept per person and sent until the server
//! answers, and the server's list is read back once nothing waits.
//!
//! iOS, Android and construct-client each carried this (construct-docs todo 378, B4). They agreed
//! on all of it but one thing: which failures keep a wish. iOS dropped it on `UNKNOWN`, `ABORTED`,
//! `RESOURCE_EXHAUSTED` and on any failure it could not classify — a lost unblock, the defect the
//! queue exists for. Here the failures of the path keep it, as Android and construct-client did.
//!
//! When to run a pass, and how a platform waits for its path (iOS waits for the VEIL tunnel), stay
//! with the platform.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::send_failure::SendError;

/// What the person wants the server to hold for one account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Intent {
    pub blocked: bool,
    pub reason: Option<String>,
}

/// The wishes waiting for the server, by account. Kept as the map itself, so what construct-client
/// kept before this was the core's reads as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Wishes(BTreeMap<String, Intent>);

impl Wishes {
    /// The person's latest wish for `account`, replacing one still waiting. An empty id is nobody.
    pub fn record(&mut self, account: &str, blocked: bool, reason: Option<&str>) {
        if account.is_empty() {
            return;
        }
        self.0.insert(
            account.to_owned(),
            Intent {
                blocked,
                reason: reason.map(str::to_owned),
            },
        );
    }

    /// The server answered for `sent` — or refused it for good. The wish leaves unless a newer one
    /// came in while it was in flight: that one stays for the next pass.
    pub fn settled(&mut self, account: &str, sent: &Intent) {
        if self.0.get(account) == Some(sent) {
            self.0.remove(account);
        }
    }

    /// What is waiting, in account order.
    pub fn pending(&self) -> impl Iterator<Item = (&str, &Intent)> {
        self.0.iter().map(|(a, i)| (a.as_str(), i))
    }

    pub fn get(&self, account: &str) -> Option<&Intent> {
        self.0.get(account)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Server rows this device does not show, to be shown: the person sees what the server
    /// enforces and can lift it. Never unblocked blindly — the row is also what carries a block
    /// across a reinstall. A person with a wish still waiting is left to it; an empty id and a
    /// repeat are nobody new.
    pub fn to_adopt(
        &self,
        server_blocked: &[String],
        is_blocked_here: impl Fn(&str) -> bool,
    ) -> Vec<String> {
        let mut seen = std::collections::BTreeSet::new();
        server_blocked
            .iter()
            .filter(|id| {
                !id.is_empty()
                    && !self.0.contains_key(id.as_str())
                    && !is_blocked_here(id)
                    && seen.insert(id.as_str())
            })
            .cloned()
            .collect()
    }
}

/// What becomes of a wish whose send failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    /// The path failed, or the session is being renewed: the pass stops and is tried again.
    Retry,
    /// The server refused it (an account that is gone, an id it rejects): it would be refused
    /// every time. The wish leaves.
    Drop,
}

/// gRPC codes that are the path's, not the server's verdict on the wish.
const CANCELLED: u32 = 1;
const UNKNOWN: u32 = 2;
const DEADLINE_EXCEEDED: u32 = 4;
const RESOURCE_EXHAUSTED: u32 = 8;
const ABORTED: u32 = 10;
const UNAVAILABLE: u32 = 14;
const UNAUTHENTICATED: u32 = 16;

/// The wish after a failed send. A platform maps a failure it cannot name to `NoAnswer`: dropping
/// a wish on a failure nobody understood is how an unblock is lost.
pub fn disposition(error: SendError) -> Disposition {
    match error {
        SendError::NoAnswer
        | SendError::Status(
            CANCELLED | UNKNOWN | DEADLINE_EXCEEDED | RESOURCE_EXHAUSTED | ABORTED | UNAVAILABLE
            | UNAUTHENTICATED,
        ) => Disposition::Retry,
        SendError::Status(_) => Disposition::Drop,
    }
}

/// The waits between attempts of one pass that found the path down. After the last the pass ends;
/// the platform's next trigger (a request, the foreground, a start) begins another.
pub const BACKOFF_MS: [i64; 4] = [2_000, 10_000, 30_000, 120_000];

/// The wait after failed attempt `attempt` (from 0), or `None`: the pass ends.
pub fn backoff_ms(attempt: u32) -> Option<i64> {
    BACKOFF_MS.get(attempt as usize).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn intent(blocked: bool, reason: Option<&str>) -> Intent {
        Intent {
            blocked,
            reason: reason.map(str::to_owned),
        }
    }

    /// Mutations that redden it: a later wish not replacing an earlier one; a wish settled that
    /// was not the one sent; an empty id recorded.
    #[test]
    fn a_wish_is_replaced_by_a_later_one_and_leaves_only_when_it_was_the_one_sent() {
        let mut w = Wishes::default();
        w.record("bob", true, Some("spam"));
        let first = w.get("bob").cloned().unwrap();
        assert_eq!(first, intent(true, Some("spam")));

        // The person changed their mind while the block was in flight.
        w.record("bob", false, None);
        w.settled("bob", &first);
        assert_eq!(
            w.get("bob"),
            Some(&intent(false, None)),
            "the unblock stays"
        );

        let second = w.get("bob").cloned().unwrap();
        w.settled("bob", &second);
        assert!(w.is_empty());

        w.record("", true, None);
        assert!(w.is_empty(), "an empty id is nobody");
    }

    /// Mutations that redden it: a wish left to the server's old row; a block shown here adopted
    /// again; an empty id or a repeat adopted.
    #[test]
    fn the_servers_blocks_are_adopted_unless_shown_or_still_wished() {
        let server = ["a", "b", "c", "a", ""].map(String::from);
        let blocked_here = |id: &str| id == "b";
        assert_eq!(
            Wishes::default().to_adopt(&server, blocked_here),
            ["a", "c"]
        );

        let mut w = Wishes::default();
        w.record("c", false, None);
        assert_eq!(
            w.to_adopt(&server, blocked_here),
            ["a"],
            "c has a wish waiting: the queue decides, not the server's old row"
        );
    }

    /// The path's failures keep the wish; the server's refusals do not. iOS dropped it on 2, 8, 10
    /// and on any failure it could not name. Mutations that redden it: any of the codes dropped,
    /// no answer dropped, a refusal kept.
    #[test]
    fn a_path_failure_keeps_the_wish_and_a_refusal_does_not() {
        assert_eq!(disposition(SendError::NoAnswer), Disposition::Retry);
        for code in [1, 2, 4, 8, 10, 14, 16] {
            assert_eq!(
                disposition(SendError::Status(code)),
                Disposition::Retry,
                "code {code}"
            );
        }
        for code in [3, 5, 6, 7, 9, 11, 12, 13, 15] {
            assert_eq!(
                disposition(SendError::Status(code)),
                Disposition::Drop,
                "code {code}"
            );
        }
    }

    /// Mutations that redden it: a wait changed; a fifth wait.
    #[test]
    fn a_pass_waits_four_times_then_ends() {
        let waits: Vec<i64> = (0..).map_while(backoff_ms).collect();
        assert_eq!(waits, [2_000, 10_000, 30_000, 120_000]);
    }

    /// The map itself is what is kept: construct-client kept `HashMap<String, Intent>`.
    #[test]
    fn the_wishes_serialize_as_the_map() {
        let mut w = Wishes::default();
        w.record("bob", true, Some("spam"));
        let json = serde_json::to_string(&w).unwrap();
        assert_eq!(json, r#"{"bob":{"blocked":true,"reason":"spam"}}"#);
        let earlier: std::collections::HashMap<String, Intent> =
            serde_json::from_str(&json).unwrap();
        assert_eq!(earlier["bob"], intent(true, Some("spam")));
    }
}
