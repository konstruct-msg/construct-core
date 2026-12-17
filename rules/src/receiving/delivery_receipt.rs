//! What a delivery receipt does to the message it names.
//!
//! A receipt goes to every device of the person it answers, and so does a copy of what that person
//! wrote on another device. The two come from different senders, so a receipt may arrive first: the
//! row it names is not there yet. Dropped, it left the message "sent" for good on that device
//! (construct-docs todo 422, seen on the stand 2026-12-17). It is held until the copy arrives, as
//! Signal does (`EarlyMessageManager`, `EarlyDeliveryReceiptCache`). `construct-store` keeps those
//! held and applies this in one transaction (`Store::record_delivery_receipt`).

/// How long a receipt waits for its message. The server holds the copy for seven days
/// (`MAILBOX_MAX_AGE_DAYS`), so it may still be on its way that long.
pub const RETENTION_MS: i64 = 7 * 24 * 60 * 60 * 1000;

/// How many receipts of one person are held; past it the oldest go. The ids are the sender's word,
/// so without a limit a contact could fill the disk with messages that never were.
pub const MAX_HELD_PER_PEER: u32 = 1_000;

/// The message a receipt names, as this device holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Named<'a> {
    pub sent_by_me: bool,
    /// The account it was sent to.
    pub to: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The person has it.
    Deliver,
    /// Not here yet: keep the receipt until it is.
    Hold,
    /// Says nothing about a delivery: the message is not ours, went to someone else, or cannot be.
    Ignore,
}

/// What the receipt of account `from` for `message_id` does; `named` is that message, when held.
pub fn read(from: &str, message_id: &str, named: Option<Named<'_>>) -> Step {
    match named {
        Some(m) if m.sent_by_me && m.to.eq_ignore_ascii_case(from) => Step::Deliver,
        Some(_) => Step::Ignore,
        None if is_message_id(message_id) => Step::Hold,
        None => Step::Ignore,
    }
}

/// A receipt that came before this is forgotten (Unix ms).
pub fn forgotten_before_ms(now_ms: i64) -> i64 {
    now_ms.saturating_sub(RETENTION_MS)
}

/// Message ids are UUIDs in text (the frame carries their 16 bytes).
fn is_message_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "6822f099-b9cc-404b-bff8-750b553f1c5d";

    fn ours(to: &str) -> Option<Named<'_>> {
        Some(Named {
            sent_by_me: true,
            to,
        })
    }

    /// Mutations that redden it: drop `sent_by_me`; drop the comparison with `from`; compare case.
    #[test]
    fn only_the_person_it_went_to_says_our_message_arrived() {
        assert_eq!(read("bob", ID, ours("bob")), Step::Deliver);
        assert_eq!(read("BOB", ID, ours("bob")), Step::Deliver);
        assert_eq!(read("eve", ID, ours("bob")), Step::Ignore);
        let theirs = Named {
            sent_by_me: false,
            to: "bob",
        };
        assert_eq!(read("bob", ID, Some(theirs)), Step::Ignore);
    }

    /// Mutations that redden it: ignore a missing message; hold any id; drop the length check.
    #[test]
    fn a_receipt_ahead_of_its_message_is_held_if_such_a_message_can_be() {
        assert_eq!(read("bob", ID, None), Step::Hold);
        assert_eq!(read("bob", &ID.to_uppercase(), None), Step::Hold);
        let long = format!("{ID}0");
        for id in ["", "not-a-message", &long, &ID.replace('-', "0")] {
            assert_eq!(read("bob", id, None), Step::Ignore, "{id}");
        }
    }
}
