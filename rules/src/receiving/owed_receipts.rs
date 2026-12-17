//! Delivery receipts this device owes: which messages one receipt names, when it leaves, and what
//! happens to one the server did not take.
//!
//! A receipt per message and per device runs into the server's limit on sealed envelopes: eighteen
//! messages that had waited for a phone, from a person with two devices, made thirty-six receipts;
//! the server refused six and three messages stayed "sent" for good (construct-docs todo 426, the
//! stand of 2026-12-17). The wire has always taken a list.
//!
//! **When.** On the direct path the receipts wait for a quiet half-second, at most three: what
//! came while the phone was away is named together, and nobody sees a checkmark come half a second
//! later. On a path someone may be watching they leave only on the instants of a grid whose phase
//! the client draws once per launch. "Message in, receipt out" is a reflex no person has, and a
//! delay counted from the message still points at it; a grid says only which cell it came in
//! (construct-docs `decisions/veil-external-transport-review-2026-09.md` §2.1).
//!
//! **A receipt not taken** is sent again, to the devices that missed it only, for a day. The
//! attempt is spent before it is made, so a client that dies in the middle sends once more rather
//! than never; the same receipt twice changes nothing for the person who gets it. Signal does both
//! (`SendDeliveryReceiptJob`: retried on a rate limit, a day's life; `ReceiptSender`: kept on disk).
//!
//! Whether a receipt may go at all — the switch in Settings, a person blocked since — the client
//! asks when it sends, and settles the receipt without sending it.

use serde::{Deserialize, Serialize};

/// Ids in one receipt: it stays one ordinary envelope.
pub const MAX_IDS_PER_RECEIPT: usize = 64;

/// No message from anyone for this long, and the receipts leave.
pub const QUIET_MS: i64 = 500;

/// A person whose messages keep coming waits no longer than this for theirs.
pub const MAX_WAIT_MS: i64 = 3_000;

/// The distance between the instants receipts leave on a watched path.
pub const GRID_MS: i64 = 20_000;

/// The server's limit is counted over a minute: sooner would be refused again.
pub const BASE_BACKOFF_MS: i64 = 60_000;
pub const MAX_BACKOFF_MS: i64 = 15 * 60_000;

/// A receipt refused this long is given up.
pub const RETENTION_MS: i64 = 24 * 60 * 60 * 1000;

/// Ids kept in all; past it the oldest go. The messages are other people's, so they set the number.
pub const MAX_HELD: usize = 2_048;

/// Messages of one person no receipt names yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Waiting {
    peer_id: String,
    message_ids: Vec<String>,
    first_at_ms: i64,
    last_at_ms: i64,
}

/// One receipt to send.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    /// What `settled` names it by.
    pub id: u64,
    /// The account it goes to.
    pub peer_id: String,
    pub message_ids: Vec<String>,
    /// Empty: every device `plan_control` names. Otherwise the ones an earlier attempt missed.
    pub only_devices: Vec<String>,
    attempts: u32,
    next_attempt_at_ms: i64,
    made_at_ms: i64,
}

/// The receipts a client owes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwedReceipts {
    #[serde(default)]
    waiting: Vec<Waiting>,
    #[serde(default)]
    receipts: Vec<Receipt>,
    #[serde(default)]
    next_id: u64,
}

impl OwedReceipts {
    /// Account `peer_id` is owed a receipt for `message_id`. False when one is already on its way.
    pub fn owe(&mut self, peer_id: &str, message_id: &str, now_ms: i64) -> bool {
        if peer_id.is_empty() || message_id.is_empty() || self.names(peer_id, message_id) {
            return false;
        }
        if self.held() >= MAX_HELD {
            self.drop_oldest();
        }
        match self.waiting.iter_mut().find(|w| w.peer_id == peer_id) {
            Some(waiting) => {
                waiting.message_ids.push(message_id.to_string());
                waiting.last_at_ms = now_ms;
            }
            None => self.waiting.push(Waiting {
                peer_id: peer_id.to_string(),
                message_ids: vec![message_id.to_string()],
                first_at_ms: now_ms,
                last_at_ms: now_ms,
            }),
        }
        true
    }

    /// The receipts to send now. `grid_phase_ms` on a watched path: the phase drawn at launch.
    /// Each is `settled` afterwards; one that never is comes back when its wait is over.
    pub fn take_due(&mut self, now_ms: i64, grid_phase_ms: Option<i64>) -> Vec<Receipt> {
        self.receipts
            .retain(|r| now_ms.saturating_sub(r.made_at_ms) < RETENTION_MS);
        let (leaving, staying) = std::mem::take(&mut self.waiting)
            .into_iter()
            .partition(|w| leaves_at(w, now_ms, grid_phase_ms) <= now_ms);
        self.waiting = staying;
        self.make_receipts(leaving, now_ms);
        self.take(now_ms, |r| r.next_attempt_at_ms <= now_ms)
    }

    /// The receipts to send beside a message the person is sending to `peer_id` right now: next to
    /// it they say nothing it does not say itself. What others are owed keeps waiting, and so does
    /// a receipt already refused.
    pub fn take_for(&mut self, peer_id: &str, now_ms: i64) -> Vec<Receipt> {
        let (leaving, staying) = std::mem::take(&mut self.waiting)
            .into_iter()
            .partition(|w| w.peer_id == peer_id);
        self.waiting = staying;
        let before = self.next_id;
        self.make_receipts(leaving, now_ms);
        self.take(now_ms, |r| r.id >= before)
    }

    /// The receipt `id` was sent, and `missed` of its devices did not take it: they get it again
    /// later. Nobody missed it, or it is not to be sent at all: it is gone.
    pub fn settled(&mut self, id: u64, missed: Vec<String>) {
        if missed.is_empty() {
            self.receipts.retain(|r| r.id != id);
        } else if let Some(receipt) = self.receipts.iter_mut().find(|r| r.id == id) {
            receipt.only_devices = missed;
        }
    }

    /// When to ask `take_due` next; `None` when nothing is owed.
    pub fn next_due(&self, now_ms: i64, grid_phase_ms: Option<i64>) -> Option<i64> {
        let waiting = self
            .waiting
            .iter()
            .map(|w| leaves_at(w, now_ms, grid_phase_ms));
        let again = self.receipts.iter().map(|r| r.next_attempt_at_ms);
        waiting.chain(again).min()
    }

    pub fn is_empty(&self) -> bool {
        self.waiting.is_empty() && self.receipts.is_empty()
    }

    fn names(&self, peer_id: &str, message_id: &str) -> bool {
        let waiting = self.waiting.iter().map(|w| (&w.peer_id, &w.message_ids));
        let made = self.receipts.iter().map(|r| (&r.peer_id, &r.message_ids));
        waiting
            .chain(made)
            .any(|(peer, ids)| peer == peer_id && ids.iter().any(|i| i == message_id))
    }

    fn held(&self) -> usize {
        let waiting = self.waiting.iter().map(|w| w.message_ids.len());
        let made = self.receipts.iter().map(|r| r.message_ids.len());
        waiting.chain(made).sum()
    }

    /// The oldest refused receipt, else the first id still waiting.
    fn drop_oldest(&mut self) {
        if !self.receipts.is_empty() {
            self.receipts.remove(0);
        } else if let Some(waiting) = self.waiting.first_mut() {
            waiting.message_ids.remove(0);
            if waiting.message_ids.is_empty() {
                self.waiting.remove(0);
            }
        }
    }

    fn make_receipts(&mut self, leaving: Vec<Waiting>, now_ms: i64) {
        for waiting in leaving {
            for ids in waiting.message_ids.chunks(MAX_IDS_PER_RECEIPT) {
                self.receipts.push(Receipt {
                    id: self.next_id,
                    peer_id: waiting.peer_id.clone(),
                    message_ids: ids.to_vec(),
                    only_devices: Vec::new(),
                    attempts: 0,
                    next_attempt_at_ms: now_ms,
                    made_at_ms: now_ms,
                });
                self.next_id += 1;
            }
        }
    }

    /// Spend one attempt of each receipt `which` names, and hand it out.
    fn take(&mut self, now_ms: i64, which: impl Fn(&Receipt) -> bool) -> Vec<Receipt> {
        self.receipts
            .iter_mut()
            .filter(|r| which(r))
            .map(|receipt| {
                receipt.next_attempt_at_ms = now_ms.saturating_add(backoff_ms(receipt.attempts));
                receipt.attempts += 1;
                receipt.clone()
            })
            .collect()
    }
}

/// The wait after attempt `attempts` (from 0): a minute, doubling to a quarter of an hour.
fn backoff_ms(attempts: u32) -> i64 {
    BASE_BACKOFF_MS
        .saturating_mul(1 << attempts.min(8))
        .min(MAX_BACKOFF_MS)
}

/// When what waits for one person leaves. A clock set back since does not hold it: it leaves now.
fn leaves_at(waiting: &Waiting, now_ms: i64, grid_phase_ms: Option<i64>) -> i64 {
    if waiting.first_at_ms > now_ms {
        return now_ms;
    }
    match grid_phase_ms {
        Some(phase) => next_instant(waiting.first_at_ms, phase),
        None => waiting
            .last_at_ms
            .saturating_add(QUIET_MS)
            .min(waiting.first_at_ms.saturating_add(MAX_WAIT_MS)),
    }
}

/// The grid's first instant after `at_ms`. Arriving on an instant waits for the next one, or it
/// would leave sooner than every other arrival.
fn next_instant(at_ms: i64, phase_ms: i64) -> i64 {
    let into_cell = at_ms.saturating_sub(phase_ms).rem_euclid(GRID_MS);
    at_ms.saturating_add(GRID_MS - into_cell)
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: i64 = 1_000_000_000;

    fn ids(receipts: &[Receipt]) -> Vec<(&str, usize)> {
        receipts
            .iter()
            .map(|r| (r.peer_id.as_str(), r.message_ids.len()))
            .collect()
    }

    /// The stand: eighteen messages that had waited for the phone are one receipt, not eighteen.
    /// Mutations: leave `QUIET_MS` after the first message; one id to a receipt.
    #[test]
    fn what_comes_together_is_named_together() {
        let mut owed = OwedReceipts::default();
        for n in 0..18 {
            assert!(owed.owe("bob", &format!("m{n}"), T + n * 100));
            assert!(owed.take_due(T + n * 100, None).is_empty());
        }
        let last = T + 1_700;
        assert_eq!(owed.next_due(last, None), Some(last + QUIET_MS));
        assert!(owed.take_due(last + QUIET_MS - 1, None).is_empty());

        let due = owed.take_due(last + QUIET_MS, None);
        assert_eq!(ids(&due), [("bob", 18)]);
        assert_eq!(due[0].message_ids[0], "m0");
        assert!(due[0].only_devices.is_empty());
    }

    /// Messages that never pause do not hold the checkmark. Mutation: drop `MAX_WAIT_MS`.
    #[test]
    fn a_stream_without_a_pause_waits_three_seconds() {
        let mut owed = OwedReceipts::default();
        for n in 0..40 {
            owed.owe("bob", &format!("m{n}"), T + n * 100);
        }
        assert_eq!(owed.next_due(T + 2_900, None), Some(T + MAX_WAIT_MS));
        assert_eq!(ids(&owed.take_due(T + MAX_WAIT_MS, None)), [("bob", 40)]);
    }

    /// One person's ids never go to another, and a long list is split. Mutations: one entry for
    /// everyone; no split.
    #[test]
    fn each_person_gets_their_own_and_a_long_list_is_split() {
        let mut owed = OwedReceipts::default();
        for n in 0..MAX_IDS_PER_RECEIPT + 1 {
            owed.owe("bob", &format!("m{n}"), T);
        }
        owed.owe("eve", "m0", T);
        let due = owed.take_due(T + QUIET_MS, None);
        assert_eq!(ids(&due), [("bob", 64), ("bob", 1), ("eve", 1)]);
        let mut names: Vec<u64> = due.iter().map(|r| r.id).collect();
        names.dedup();
        assert_eq!(names.len(), 3, "each is settled on its own");
    }

    /// The same message twice is owed once, while it waits and while its receipt is not settled;
    /// after that a redelivery is owed again. Mutations: look only at what waits; settle everyone's.
    #[test]
    fn a_message_is_owed_once_at_a_time() {
        let mut owed = OwedReceipts::default();
        assert!(owed.owe("bob", "m", T));
        assert!(!owed.owe("bob", "m", T));
        assert!(owed.owe("eve", "m", T));
        let due = owed.take_due(T + QUIET_MS, None);
        assert!(!owed.owe("bob", "m", T + QUIET_MS));
        owed.settled(due[0].id, vec![]);
        assert!(owed.owe("bob", "m", T + QUIET_MS));
        assert!(
            !owed.owe("eve", "m", T + QUIET_MS),
            "hers is not answered for"
        );
        assert!(!owed.owe("", "m", T) && !owed.owe("bob", "", T));
    }

    /// A refused receipt goes again after a minute, to the device that missed it only, then less
    /// and less often. Mutations: forget it; send it to everyone again; no doubling; no ceiling.
    #[test]
    fn a_refused_receipt_goes_again_to_who_missed_it() {
        let mut owed = OwedReceipts::default();
        owed.owe("bob", "m", T);
        let mut now = T + QUIET_MS;
        let first = owed.take_due(now, None).remove(0);
        assert!(owed.take_due(now, None).is_empty(), "handed out once");
        owed.settled(first.id, vec!["tablet".into()]);

        let mut waits = Vec::new();
        for _ in 0..6 {
            let next = owed.next_due(now, None).unwrap();
            waits.push((next - now) / 60_000);
            now = next;
            assert!(owed.take_due(now - 1, None).is_empty());
            let again = owed.take_due(now, None).remove(0);
            assert_eq!(
                (again.id, again.only_devices),
                (first.id, vec!["tablet".into()])
            );
        }
        assert_eq!(waits, [1, 2, 4, 8, 15, 15]);
        owed.settled(first.id, vec![]);
        assert!(owed.is_empty());
        assert_eq!(owed.next_due(now, None), None);
    }

    /// The client died between taking a receipt and answering for it: kept, it goes again.
    /// Mutation: remove a receipt when it is handed out.
    #[test]
    fn a_receipt_nobody_answered_for_goes_again() {
        let mut owed = OwedReceipts::default();
        owed.owe("bob", "m", T);
        owed.take_due(T + QUIET_MS, None);
        let due = owed.take_due(T + QUIET_MS + BASE_BACKOFF_MS, None);
        assert_eq!(ids(&due), [("bob", 1)]);
    }

    /// Mutation: count the day from the last attempt — it never ends.
    #[test]
    fn a_receipt_refused_for_a_day_is_given_up() {
        let mut owed = OwedReceipts::default();
        owed.owe("bob", "m", T);
        let made = T + QUIET_MS;
        let id = owed.take_due(made, None)[0].id;
        owed.settled(id, vec!["tablet".into()]);
        assert_eq!(owed.take_due(made + RETENTION_MS - 1, None).len(), 1);
        assert!(owed.take_due(made + RETENTION_MS, None).is_empty());
        assert!(owed.is_empty());
    }

    /// On a watched path everything that came within one cell leaves at one instant, so the instant
    /// does not say when in the cell it came. Mutations: count the wait from the message; let one
    /// that comes on an instant leave at once; ignore the phase.
    #[test]
    fn on_a_watched_path_receipts_leave_on_the_grid() {
        let phase = 7_000;
        let tick = T + 7_000; // T is a multiple of GRID_MS
        let leaves = |at: i64| {
            let mut owed = OwedReceipts::default();
            owed.owe("bob", "m", at);
            owed.next_due(at, Some(phase)).unwrap()
        };
        assert_eq!(T % GRID_MS, 0);
        for at in [tick, tick + 1, tick + 9_000, tick + GRID_MS - 1] {
            assert_eq!(leaves(at), tick + GRID_MS);
        }
        assert_eq!(leaves(tick - 1), tick);

        let mut owed = OwedReceipts::default();
        owed.owe("bob", "m", tick + 1);
        assert!(owed.take_due(tick + GRID_MS - 1, Some(phase)).is_empty());
        assert_eq!(owed.take_due(tick + GRID_MS, Some(phase)).len(), 1);
    }

    /// Beside a message to Bob go Bob's receipts: not Eve's, and not one of his the server refused
    /// a moment ago. Mutations: take everyone's; take the refused one too.
    #[test]
    fn a_message_takes_along_what_its_person_is_owed() {
        let mut owed = OwedReceipts::default();
        owed.owe("bob", "old", T);
        let refused = owed.take_due(T + QUIET_MS, None)[0].id;
        owed.settled(refused, vec!["tablet".into()]);
        let now = T + 1_000;
        owed.owe("bob", "new", now);
        owed.owe("eve", "m", now);

        let beside = owed.take_for("bob", now);
        assert_eq!(beside.len(), 1);
        assert_eq!(beside[0].message_ids, ["new"]);
        assert!(owed.take_for("bob", now).is_empty());
        assert_eq!(ids(&owed.take_due(now + QUIET_MS, None)), [("eve", 1)]);
    }

    /// Mutation: never drop — the list grows as long as someone writes.
    #[test]
    fn only_so_many_are_kept_and_the_oldest_go() {
        let mut owed = OwedReceipts::default();
        for n in 0..MAX_HELD + 5 {
            owed.owe("bob", &format!("m{n}"), T);
        }
        assert_eq!(owed.held(), MAX_HELD);
        let due = owed.take_due(T + QUIET_MS, None);
        assert_eq!(due[0].message_ids[0], "m5");
        owed.owe("eve", "m", T + QUIET_MS);
        assert!(owed.held() <= MAX_HELD);
        assert!(!owed.names("bob", "m5") && owed.names("eve", "m"));
    }

    /// The clock was set back while receipts waited. Mutation: drop that check — they wait for the
    /// clock to catch up.
    #[test]
    fn a_clock_set_back_does_not_hold_them() {
        for phase in [None, Some(0)] {
            let mut owed = OwedReceipts::default();
            owed.owe("bob", "m", T);
            let earlier = T - 3_600_000;
            assert_eq!(owed.next_due(earlier, phase), Some(earlier));
            assert_eq!(owed.take_due(earlier, phase).len(), 1);
        }
    }
}
