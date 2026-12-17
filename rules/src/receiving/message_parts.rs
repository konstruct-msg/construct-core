//! What a part of a split message does to the parts already held.
//!
//! A message longer than one frame is sent as several (`construct_core::knst`), each its own
//! envelope. Reading one spends its ratchet key, so a part cannot be read twice: it is kept on the
//! device until the rest arrive, or the message is lost (construct-docs
//! `decisions/durable-chunk-reassembly.md`). `construct-store` keeps the parts and applies this in
//! one transaction (`Store::accept_message_part`).
//!
//! iOS and Android each had this, and they had drifted: only Android noticed parts that disagree
//! about their message, and it counted the age of every part where iOS counted the oldest.

/// How long parts wait for the rest, from the first that came. The server holds an envelope for
/// seven days (`MAILBOX_MAX_AGE_DAYS`), so a part may still be on its way that long; until
/// 2026-12-17 both clients gave up after one.
pub const RETENTION_MS: i64 = 7 * 24 * 60 * 60 * 1000;

/// What every part of one sending of a message says alike.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Whole {
    pub content_type: u8,
    pub total: u16,
    /// The message's length in bytes.
    pub length: u32,
}

/// One part, without its bytes. Those held are of one sender and one message id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Part {
    pub of: Whole,
    pub index: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The message came in one part; nothing is kept. Parts held of an earlier sending of it stay
    /// until they are given up.
    TakeWhole,
    /// Keep it; others are still to come. One already held keeps the copy held.
    Keep,
    /// What is held is another sending of the message, which can never be joined with this one:
    /// drop it and keep this part. A resend after a lost session may be encoded anew.
    StartOver,
    /// With this one every part is here: join them by index.
    Join,
    /// No message has such a part.
    Refuse,
}

/// What `part` does, arriving over the `held` ones.
pub fn accept(part: Part, held: &[Part]) -> Step {
    let total = part.of.total;
    if part.index >= total {
        return Step::Refuse;
    }
    if total == 1 {
        return Step::TakeWhole;
    }
    if held.iter().any(|h| h.of != part.of) {
        return Step::StartOver;
    }
    let here = |index| index == part.index || held.iter().any(|h| h.index == index);
    if (0..total).all(here) {
        Step::Join
    } else {
        Step::Keep
    }
}

/// A message whose first part came before this is given up (Unix ms).
pub fn given_up_before_ms(now_ms: i64) -> i64 {
    now_ms.saturating_sub(RETENTION_MS)
}

#[cfg(test)]
mod tests {
    use super::*;

    const OF: Whole = Whole {
        content_type: 1,
        total: 3,
        length: 8_000,
    };

    fn part(index: u16) -> Part {
        Part { of: OF, index }
    }

    /// Mutations that redden it: join on a count of rows alone; forget the arriving part.
    #[test]
    fn a_message_is_joined_when_every_index_is_here_in_any_order() {
        assert_eq!(accept(part(2), &[]), Step::Keep);
        assert_eq!(accept(part(0), &[part(2)]), Step::Keep);
        assert_eq!(accept(part(1), &[part(2), part(0)]), Step::Join);
        // A redelivery adds nothing.
        assert_eq!(accept(part(2), &[part(2), part(0)]), Step::Keep);
        // A row no message can have does not stand in for a missing one.
        assert_eq!(accept(part(0), &[part(2), part(7)]), Step::Keep);
        // All here already, the last join interrupted: any of them again finishes it.
        assert_eq!(accept(part(1), &[part(0), part(1), part(2)]), Step::Join);
    }

    /// Mutation that reddens it: compare one field fewer.
    #[test]
    fn parts_that_disagree_about_the_message_start_it_over() {
        for of in [
            Whole {
                content_type: 23,
                ..OF
            },
            Whole { total: 2, ..OF },
            Whole {
                length: 8_001,
                ..OF
            },
        ] {
            assert_eq!(
                accept(Part { of, index: 1 }, &[part(0)]),
                Step::StartOver,
                "{of:?}"
            );
        }
    }

    /// Mutations that redden it: `>` for `>=`; look at what is held before the count.
    #[test]
    fn a_whole_message_is_taken_and_an_impossible_part_refused() {
        let of = |total| Whole { total, ..OF };
        let at = |total, index| Part {
            of: of(total),
            index,
        };
        assert_eq!(accept(at(1, 0), &[]), Step::TakeWhole);
        assert_eq!(accept(at(1, 0), &[part(0)]), Step::TakeWhole);
        for impossible in [at(0, 0), at(1, 1), at(3, 3)] {
            assert_eq!(accept(impossible, &[]), Step::Refuse, "{impossible:?}");
        }
    }

    #[test]
    fn parts_wait_as_long_as_the_server_holds_the_rest() {
        assert_eq!(given_up_before_ms(RETENTION_MS + 5), 5);
        assert_eq!(RETENTION_MS / 86_400_000, 7);
    }
}
