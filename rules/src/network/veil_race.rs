//! In what order the VEIL fronts are dialled, and when the next one starts.
//!
//! Two clients tried them one after another, each written on its own. A front that says nothing
//! holds its place for 8 s of native TLS and 5 s of rustls, so with the first one down every start
//! of VEIL took 13 s more, for everyone who had it first (2026-12-20). Now the next front starts
//! beside the last after a second of silence, and the first handshake that meets the pinned key
//! wins (construct-docs `decisions/the-next-front-does-not-wait-for-the-last.md`).
//!
//! The platform holds the sockets. It asks [`next_dial`] after every dial that ended and at the
//! time it was told to wait until; on the first that came up it closes the others before they
//! authenticate, and asks [`results`] what to remember of each front.

/// Silence after which the next front is dialled beside the last.
pub const SILENCE_MS: i64 = 1_000;
/// What one native handshake gets. A front that answers nobody is given up after this.
pub const HANDSHAKE_MS: i64 = 8_000;
/// A handshake that comes up nearly always does within this (field exports of 2026-11: 188 of 192),
/// and one silent longer is mostly dead while a new one beside it passes (iPhone, 2026-12-20: 74 of
/// 195 came up only by the second dial, half of those within 0.8 s). So a dial silent this long
/// holds no place any more, though it may still win, and one with less left is not begun.
pub const ANSWERS_WITHIN_MS: i64 = 3_000;
/// Native dials at once that still hold a place: one start does not show the network every front a
/// device has.
pub const AT_ONCE: usize = 2;
/// Native dials under way at once, those that hold no place included.
pub const AT_MOST: usize = 4;
/// Fronts tried in one start. The next start begins with the others, which have failed less.
pub const FRONTS_PER_START: usize = 3;

/// A front that could be dialled now: it has a live ticket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub address: String,
    /// The pin held for it. Two fronts of one key are one machine under two names.
    pub spki: String,
    /// Failures since it last came up, on this network. Of this process.
    pub failures: u32,
    /// It was still silent when another front won, and has not come up since. Of this process.
    pub silent: bool,
    /// A dial met another key (`veil_fronts`).
    pub disputed: bool,
}

/// The fronts of one start, first to dial first. `fronts`: newest first.
///
/// The second name of a machine goes after every other machine: were it down, its two names would
/// hold both places of [`AT_ONCE`], and a live front would wait [`HANDSHAKE_MS`] for one.
pub fn dial_order(fronts: &[Candidate]) -> Vec<String> {
    let mut order: Vec<&Candidate> = fronts.iter().collect();
    // Stable: the newest leads among equals.
    order.sort_by_key(|f| (f.disputed, f.failures, f.silent));
    let (machines, second_names): (Vec<_>, Vec<_>) = order
        .iter()
        .enumerate()
        .partition(|(i, f)| !order[..*i].iter().any(|before| before.spki == f.spki));
    machines
        .into_iter()
        .chain(second_names)
        .take(FRONTS_PER_START)
        .map(|(_, f)| f.address.clone())
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// The platform's own TLS.
    Native,
    /// rustls, whose hello stands out: only once no front came up natively.
    Fallback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// Refused, broken off, or silent for all the time it had.
    Failed,
    /// It answered with another key than the pinned one.
    AnotherKey,
}

/// A dial of this start, under way or ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dial {
    pub address: String,
    pub way: Way,
    pub started_ms: i64,
    /// `None`: under way.
    pub ended: Option<End>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    /// Start this dial, give it up after `timeout_ms`, and ask again at once.
    Native { address: String, timeout_ms: u32 },
    /// Try this front through rustls, which bounds itself, and ask again when it ended.
    Fallback { address: String },
    /// Ask again when a dial ends, or at `until_ms` if that comes first.
    Wait { until_ms: Option<i64> },
    /// Every front was tried and none came up.
    AllFailed,
}

/// What to do now. `order`: what [`dial_order`] gave. `dials`: those of this start, oldest first.
/// `now_ms` and `started_ms` are of one clock that does not go back.
///
/// Every front is dialled once, then those still silent a second time, each dial a second after the
/// last or at once when that one ended.
pub fn next_dial(order: &[String], dials: &[Dial], now_ms: i64) -> Next {
    let running: Vec<&Dial> = dials.iter().filter(|d| d.ended.is_none()).collect();
    let tried =
        |address: &str, way: Way| dials.iter().any(|d| d.address == address && d.way == way);
    let native_dials = |address: &str| {
        dials
            .iter()
            .filter(|d| d.address == address && d.way == Way::Native)
            .count()
    };

    let next = order
        .iter()
        .find(|a| native_dials(a) == 0)
        .map(|a| (a, HANDSHAKE_MS))
        .or_else(|| {
            order.iter().find_map(|a| {
                let first = running
                    .iter()
                    .find(|d| d.address == *a && d.way == Way::Native)?;
                // Both end together: a second dial is no reason to wait longer.
                let left = first.started_ms + HANDSHAKE_MS - now_ms;
                (native_dials(a) == 1 && left >= ANSWERS_WITHIN_MS).then_some((a, left))
            })
        });
    if let Some((address, timeout)) = next {
        if running.len() >= AT_MOST {
            return Next::Wait { until_ms: None };
        }
        let last_is_silent_at = dials
            .last()
            .filter(|last| last.ended.is_none())
            .map(|last| last.started_ms + SILENCE_MS);
        let place_free_at = running
            .iter()
            .rev()
            .nth(AT_ONCE - 1)
            .map(|d| d.started_ms + ANSWERS_WITHIN_MS);
        return match last_is_silent_at.max(place_free_at) {
            Some(at) if now_ms < at => Next::Wait { until_ms: Some(at) },
            _ => Next::Native {
                address: address.clone(),
                timeout_ms: to_timeout(timeout),
            },
        };
    }
    if !running.is_empty() {
        return Next::Wait { until_ms: None };
    }

    let another_key = |address: &str| {
        dials
            .iter()
            .any(|d| d.address == address && d.ended == Some(End::AnotherKey))
    };
    order
        .iter()
        // rustls would meet the same key.
        .find(|a| !tried(a, Way::Fallback) && !another_key(a))
        .map_or(Next::AllFailed, |a| Next::Fallback { address: a.clone() })
}

fn to_timeout(ms: i64) -> u32 {
    u32::try_from(ms).unwrap_or(0)
}

/// What a start showed of a front.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// It carries the traffic: no failures, not silent.
    CameUp,
    /// One failure more.
    Failed,
    /// Still silent when another came up. Not a failure: it was closed by us.
    Silent,
}

/// What to remember of each front dialled, in the order they were, once a start has come up on
/// `won` or failed on every one. A start the client stopped itself says nothing of its fronts.
/// A front closed before it had a second to answer is not named.
pub fn results(dials: &[Dial], won: Option<&str>, now_ms: i64) -> Vec<(String, Standing)> {
    let mut seen: Vec<(String, Standing)> = Vec::new();
    for dial in dials {
        if seen.iter().any(|(address, _)| *address == dial.address) {
            continue;
        }
        let mut of_front = dials.iter().filter(|d| d.address == dial.address);
        let standing = if won == Some(dial.address.as_str()) {
            Standing::CameUp
        } else if of_front.clone().all(|d| d.ended.is_some()) {
            Standing::Failed
        } else if of_front.any(|d| d.ended.is_none() && now_ms - d.started_ms >= SILENCE_MS) {
            Standing::Silent
        } else {
            continue;
        };
        seen.push((dial.address.clone(), standing));
    }
    seen
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How a front behaves: what its native handshake does and when, and whether rustls gets in.
    #[derive(Clone, Copy)]
    struct Front {
        native: (i64, Answer),
        rustls: (i64, bool),
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Answer {
        Up,
        Refused,
        AnotherKey,
    }

    const NEVER: i64 = i64::MAX;
    const DEAD: Front = Front {
        native: (NEVER, Answer::Refused),
        rustls: (5_000, false),
    };
    const OTHER_KEY: Front = Front {
        native: (200, Answer::AnotherKey),
        rustls: (5_000, false),
    };

    fn up_after(ms: i64) -> Front {
        Front {
            native: (ms, Answer::Up),
            rustls: (ms, true),
        }
    }

    #[derive(Debug, PartialEq)]
    struct Outcome {
        won: Option<&'static str>,
        at_ms: i64,
        /// Address, way and start of every dial.
        dials: Vec<(&'static str, Way, i64)>,
        results: Vec<(&'static str, Standing)>,
    }

    const NAMES: [&str; 5] = ["a", "b", "c", "d", "e"];

    /// A platform that does what it is told, on a clock of its own.
    fn run(fronts: &[Front]) -> Outcome {
        let name = |a: &str| *NAMES.iter().find(|n| **n == a).unwrap();
        let front = |a: &str| fronts[NAMES.iter().position(|n| *n == a).unwrap()];
        let order: Vec<String> = NAMES[..fronts.len()].iter().map(|n| (*n).into()).collect();
        let mut dials: Vec<Dial> = Vec::new();
        // When each ends, and how: `None` came up.
        let mut ends: Vec<(i64, Option<End>)> = Vec::new();
        let mut now = 0;
        let finish = |dials: &[Dial], won: Option<&str>, at_ms| Outcome {
            won: won.map(name),
            at_ms,
            dials: dials
                .iter()
                .map(|d| (name(&d.address), d.way, d.started_ms))
                .collect(),
            results: results(dials, won, at_ms)
                .into_iter()
                .map(|(a, s)| (name(&a), s))
                .collect(),
        };
        for _ in 0..100 {
            let (address, way, end) = match next_dial(&order, &dials, now) {
                Next::Native {
                    address,
                    timeout_ms,
                } => {
                    let (takes, answer) = front(&address).native;
                    let how = match answer {
                        _ if takes >= i64::from(timeout_ms) => Some(End::Failed),
                        Answer::Up => None,
                        Answer::Refused => Some(End::Failed),
                        Answer::AnotherKey => Some(End::AnotherKey),
                    };
                    let takes = takes.min(i64::from(timeout_ms));
                    (address, Way::Native, (now + takes, how))
                }
                Next::Fallback { address } => {
                    let (takes, gets_in) = front(&address).rustls;
                    let how = (!gets_in).then_some(End::Failed);
                    (address, Way::Fallback, (now + takes, how))
                }
                Next::AllFailed => return finish(&dials, None, now),
                Next::Wait { until_ms } => {
                    let next_end = (0..dials.len())
                        .filter(|i| dials[*i].ended.is_none())
                        .min_by_key(|i| ends[*i].0)
                        .expect("waiting with nothing under way");
                    let (at, how) = ends[next_end];
                    if let Some(until) = until_ms.filter(|until| *until < at) {
                        now = until;
                        continue;
                    }
                    now = at;
                    if how.is_none() {
                        let won = dials[next_end].address.clone();
                        return finish(&dials, Some(&won), now);
                    }
                    dials[next_end].ended = how;
                    continue;
                }
            };
            dials.push(Dial {
                address,
                way,
                started_ms: now,
                ended: None,
            });
            ends.push(end);
        }
        panic!("no end to it: {dials:?}");
    }

    /// The iPhone of 2026-12-20: 13 s on the first front, which was down, before the second.
    #[test]
    fn a_dead_first_front_costs_one_second() {
        let o = run(&[DEAD, up_after(300)]);
        assert_eq!((o.won, o.at_ms), (Some("b"), 1_300));
        assert_eq!(
            o.results,
            [("a", Standing::Silent), ("b", Standing::CameUp)]
        );
    }

    #[test]
    fn a_front_that_answers_in_time_is_the_only_one_dialled() {
        let o = run(&[up_after(900), up_after(100)]);
        assert_eq!((o.won, o.at_ms), (Some("a"), 900));
        assert_eq!(o.dials, [("a", Way::Native, 0)]);
    }

    /// The second was dialled, but had no second of its own to answer: nothing is said of it.
    #[test]
    fn a_slow_first_front_still_wins_if_it_is_first() {
        let o = run(&[up_after(1_200), up_after(900)]);
        assert_eq!((o.won, o.at_ms), (Some("a"), 1_200));
        assert_eq!(o.results, [("a", Standing::CameUp)]);
    }

    #[test]
    fn a_refusal_starts_the_next_at_once() {
        let refuses = Front {
            native: (50, Answer::Refused),
            ..DEAD
        };
        let o = run(&[refuses, OTHER_KEY, up_after(100)]);
        assert_eq!((o.won, o.at_ms), (Some("c"), 350));
        assert_eq!(
            o.results,
            [
                ("a", Standing::Failed),
                ("b", Standing::Failed),
                ("c", Standing::CameUp)
            ]
        );
    }

    /// iPhone, 2026-12-20: the first two were silent for all their 8 s and held both places, and
    /// the third was not dialled. Now neither holds a place after three seconds.
    #[test]
    fn two_silent_fronts_do_not_hold_the_third() {
        let o = run(&[DEAD, DEAD, up_after(100)]);
        assert_eq!((o.won, o.at_ms), (Some("c"), 3_100));
        assert_eq!(
            o.dials,
            [
                ("a", Way::Native, 0),
                ("b", Way::Native, 1_000),
                ("c", Way::Native, 3_000)
            ]
        );
    }

    /// The same start with the third front answering with another key: its end lets the silent
    /// ones be dialled again, and a new connection passes where the old one is stuck.
    #[test]
    fn silent_fronts_are_dialled_again_once_every_front_was() {
        let refuses_late = Front {
            native: (2_000, Answer::AnotherKey),
            ..DEAD
        };
        let o = run(&[DEAD, DEAD, refuses_late]);
        assert_eq!(
            o.dials[..5],
            [
                ("a", Way::Native, 0),
                ("b", Way::Native, 1_000),
                ("c", Way::Native, 3_000),
                ("a", Way::Native, 4_000),
                ("b", Way::Native, 5_000)
            ]
        );
    }

    #[test]
    fn never_more_than_four_at_once() {
        let o = run(&[DEAD, DEAD, DEAD]);
        assert_eq!(
            o.dials[..4],
            [
                ("a", Way::Native, 0),
                ("b", Way::Native, 1_000),
                ("c", Way::Native, 3_000),
                ("a", Way::Native, 4_000)
            ]
        );
        // The places are free again only when the first has ended. By then the second has too
        // little left for another dial.
        assert_eq!(o.dials[4], ("c", Way::Native, 8_000));
        assert_eq!(o.dials[5], ("a", Way::Fallback, 11_000));
    }

    /// A front that fails while the last one is still in its first second does not cut it short.
    #[test]
    fn the_last_front_keeps_its_second_when_an_older_one_fails() {
        let refuses_late = Front {
            native: (1_200, Answer::Refused),
            ..DEAD
        };
        let o = run(&[refuses_late, up_after(950), up_after(1)]);
        assert_eq!((o.won, o.at_ms), (Some("b"), 1_950));
        assert_eq!(o.dials.len(), 2);
    }

    #[test]
    fn the_only_front_is_dialled_again_after_a_second_and_given_up_on_time() {
        let o = run(&[DEAD]);
        assert_eq!(
            o.dials,
            [
                ("a", Way::Native, 0),
                ("a", Way::Native, 1_000),
                ("a", Way::Fallback, 8_000)
            ]
        );
        assert_eq!((o.won, o.at_ms), (None, 13_000));
        assert_eq!(o.results, [("a", Standing::Failed)]);
    }

    /// The other front is no way out, so the silent one gets its second dial.
    #[test]
    fn the_only_front_left_is_dialled_again() {
        let o = run(&[OTHER_KEY, DEAD]);
        assert_eq!(
            o.dials,
            [
                ("a", Way::Native, 0),
                ("b", Way::Native, 200),
                ("b", Way::Native, 1_200),
                ("b", Way::Fallback, 8_200)
            ],
            "and rustls is not tried where the key was another"
        );
    }

    #[test]
    fn two_silent_fronts_are_dialled_twice_each_and_given_up_on_time() {
        let o = run(&[DEAD, DEAD]);
        assert_eq!(
            o.dials,
            [
                ("a", Way::Native, 0),
                ("b", Way::Native, 1_000),
                ("a", Way::Native, 3_000),
                ("b", Way::Native, 4_000),
                ("a", Way::Fallback, 9_000),
                ("b", Way::Fallback, 14_000)
            ]
        );
        assert_eq!(o.won, None);
    }

    /// Where the native hello is what the network blocks, rustls still gets in.
    #[test]
    fn rustls_comes_after_every_native_dial() {
        let native_blocked = Front {
            rustls: (400, true),
            ..DEAD
        };
        let o = run(&[native_blocked, DEAD]);
        assert_eq!(o.won, Some("a"));
        assert_eq!(o.dials.last(), Some(&("a", Way::Fallback, 9_000)));
        assert_eq!(
            o.results,
            [("a", Standing::CameUp), ("b", Standing::Failed)]
        );
    }

    #[test]
    fn with_no_front_there_is_nothing_to_do() {
        assert_eq!(next_dial(&[], &[], 0), Next::AllFailed);
        assert_eq!(dial_order(&[]), Vec::<String>::new());
    }

    fn candidate(address: &str) -> Candidate {
        Candidate {
            address: address.into(),
            spki: format!("key of {address}"),
            failures: 0,
            silent: false,
            disputed: false,
        }
    }

    #[test]
    fn the_newest_leads_and_what_went_wrong_moves_a_front_back() {
        let (a, b) = (candidate("a"), candidate("b"));
        assert_eq!(dial_order(&[a.clone(), b.clone()]), ["a", "b"]);
        let silent = Candidate {
            silent: true,
            ..a.clone()
        };
        assert_eq!(dial_order(&[silent.clone(), b.clone()]), ["b", "a"]);
        let failed = Candidate {
            failures: 1,
            ..b.clone()
        };
        assert_eq!(dial_order(&[silent, failed.clone()]), ["a", "b"]);
        let disputed = Candidate {
            disputed: true,
            ..a
        };
        assert_eq!(dial_order(&[disputed, failed]), ["b", "a"]);
    }

    /// One server answers to two names since 2026-12-20.
    #[test]
    fn the_second_name_of_a_machine_goes_after_the_other_machines() {
        let named = |address: &str, spki: &str| Candidate {
            spki: spki.into(),
            ..candidate(address)
        };
        let (a, b, c) = (named("a", "one"), named("b", "one"), named("c", "other"));
        assert_eq!(
            dial_order(&[a.clone(), b.clone(), c.clone()]),
            ["a", "c", "b"]
        );
        let failed = Candidate { failures: 3, ..c };
        assert_eq!(dial_order(&[a.clone(), b.clone(), failed]), ["a", "c", "b"]);
        assert_eq!(dial_order(&[a, b]), ["a", "b"]);
    }

    #[test]
    fn one_start_tries_no_more_than_three_fronts() {
        let fronts: Vec<Candidate> = NAMES.iter().map(|n| candidate(n)).collect();
        assert_eq!(dial_order(&fronts), ["a", "b", "c"]);
    }
}
