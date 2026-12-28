//! The client rules (`construct-rules`) and the bytes their state is kept as.
//!
//! A rule owns its state and transitions; the format is the core's, the one every persisted state
//! has: a CFE envelope with the rule's own message type (rule 6 of
//! `decisions/rules-from-the-first-year.md`). iOS and Android reach this through
//! `rules_bindings`; a Rust client (construct-client) calls it directly.
//!
//! What a client does with a kept blob that does not read is a rule too, so it is decided here:
//! the state starts empty and the reason goes to the log. A notice nobody can read is a notice
//! nobody can show; refusing to start over it would only keep the person from seeing the next one.

pub use construct_rules::{account, calls, chat, contacts, media, network, receiving, sending};

use crate::cfe::{self, CfeError, CfeMessageType};

/// The notice as bytes to keep.
pub fn encode_mailbox_gap(notice: &receiving::mailbox_gap::Notice) -> Result<Vec<u8>, CfeError> {
    cfe::encode(CfeMessageType::MailboxGapNotice, notice)
}

/// The notice that was kept, or an empty one when the bytes are not a notice.
pub fn decode_mailbox_gap(kept: &[u8]) -> receiving::mailbox_gap::Notice {
    cfe::decode_as(kept, CfeMessageType::MailboxGapNotice).unwrap_or_else(|e| {
        tracing::warn!(target: "rules", "kept mailbox-gap notice does not read, starting empty: {e}");
        receiving::mailbox_gap::Notice::default()
    })
}

/// The owed copies as bytes to keep.
pub fn encode_fanout_retry(queue: &sending::fanout_retry::Queue) -> Result<Vec<u8>, CfeError> {
    cfe::encode(CfeMessageType::FanoutRetryQueue, queue)
}

/// The owed copies that were kept, or none when the bytes are not that queue. A copy lost so is
/// one device without a message the others have — the same as before the queue existed.
pub fn decode_fanout_retry(kept: &[u8]) -> sending::fanout_retry::Queue {
    cfe::decode_as(kept, CfeMessageType::FanoutRetryQueue).unwrap_or_else(|e| {
        tracing::warn!(target: "rules", "kept fan-out retry queue does not read, starting empty: {e}");
        sending::fanout_retry::Queue::default()
    })
}

/// The owed receipts as bytes to keep.
pub fn encode_owed_receipts(
    owed: &receiving::owed_receipts::OwedReceipts,
) -> Result<Vec<u8>, CfeError> {
    cfe::encode(CfeMessageType::OwedReceipts, owed)
}

/// The owed receipts that were kept, or none: those messages stay "sent" for the people who wrote
/// them, as before receipts were kept at all.
pub fn decode_owed_receipts(kept: &[u8]) -> receiving::owed_receipts::OwedReceipts {
    cfe::decode_as(kept, CfeMessageType::OwedReceipts).unwrap_or_else(|e| {
        tracing::warn!(target: "rules", "kept owed receipts do not read, starting empty: {e}");
        receiving::owed_receipts::OwedReceipts::default()
    })
}

/// Read sync as bytes to keep.
pub fn encode_read_sync(state: &chat::read_sync::State) -> Result<Vec<u8>, CfeError> {
    cfe::encode(CfeMessageType::ReadSyncState, state)
}

/// The read state that was kept, or an empty one: unread counts stay this device's own until the
/// next marker.
pub fn decode_read_sync(kept: &[u8]) -> chat::read_sync::State {
    cfe::decode_as(kept, CfeMessageType::ReadSyncState).unwrap_or_else(|e| {
        tracing::warn!(target: "rules", "kept read sync does not read, starting empty: {e}");
        chat::read_sync::State::default()
    })
}

/// The last intake publish as bytes to keep.
pub fn encode_intake_published(
    published: &sending::intake::Published,
) -> Result<Vec<u8>, CfeError> {
    cfe::encode(CfeMessageType::IntakePublished, published)
}

/// The last intake publish, or `None` when the bytes are not one — the next check publishes again,
/// which is cheap.
pub fn decode_intake_published(kept: &[u8]) -> Option<sending::intake::Published> {
    cfe::decode_as(kept, CfeMessageType::IntakePublished)
        .map_err(
            |e| tracing::warn!(target: "rules", "kept intake publish marker does not read: {e}"),
        )
        .ok()
}

/// The block wishes as bytes to keep (CFE `ClientBlockWishes`, the type construct-client kept them
/// under before the rule was the core's).
pub fn encode_block_wishes(wishes: &contacts::block_sync::Wishes) -> Result<Vec<u8>, CfeError> {
    cfe::encode(CfeMessageType::ClientBlockWishes, wishes)
}

/// The block wishes that were kept, or none when the bytes are not that list. A wish lost so is a
/// row the server may still hold: the read-back after the next pass shows it.
pub fn decode_block_wishes(kept: &[u8]) -> contacts::block_sync::Wishes {
    cfe::decode_as(kept, CfeMessageType::ClientBlockWishes).unwrap_or_else(|e| {
        tracing::warn!(target: "rules", "kept block wishes do not read, starting empty: {e}");
        contacts::block_sync::Wishes::default()
    })
}

/// Whether the account is suspended, as bytes to keep.
pub fn encode_suspension(state: &account::suspension::Suspension) -> Result<Vec<u8>, CfeError> {
    cfe::encode(CfeMessageType::AccountSuspension, state)
}

/// What was kept, or not suspended when the bytes do not read: the client asks the server on its
/// next stream anyway, and a person must not be kept from writing over a broken file.
pub fn decode_suspension(kept: &[u8]) -> account::suspension::Suspension {
    cfe::decode_as(kept, CfeMessageType::AccountSuspension).unwrap_or_else(|e| {
        tracing::warn!(target: "rules", "kept account suspension does not read, starting open: {e}");
        account::suspension::Suspension::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use receiving::mailbox_gap::{Notice, Report};

    fn report(after: &str, resumes: &str) -> Report {
        Report {
            after_cursor: after.into(),
            resumes_at: resumes.into(),
        }
    }

    /// What was kept reads back the same, open and closed reports both.
    #[test]
    fn a_notice_reads_back_as_it_was_kept() {
        let mut notice = Notice::default();
        notice.record(report("100-0", "300-0"));
        notice.close();
        notice.record(report("200-0", ""));
        let kept = encode_mailbox_gap(&notice).unwrap();
        assert_eq!(decode_mailbox_gap(&kept), notice);
    }

    /// The bytes are a CFE envelope of this rule's type, not JSON and not another type.
    #[test]
    fn the_notice_is_kept_as_its_own_cfe_type() {
        let kept = encode_mailbox_gap(&Notice::default()).unwrap();
        assert_eq!(
            cfe::decode(&kept).unwrap().msg_type,
            CfeMessageType::MailboxGapNotice
        );
    }

    /// What construct-client kept before the rule was the core's — a `HashMap<String, Intent>`
    /// under `ClientBlockWishes` — reads as the rule's wishes, and the rule's read back the same.
    /// Mutations that redden it: another type; the wishes wrapped in a struct.
    #[test]
    fn the_block_wishes_construct_client_kept_read_as_they_are() {
        let mut earlier = std::collections::HashMap::new();
        earlier.insert(
            "bob".to_owned(),
            contacts::block_sync::Intent {
                blocked: false,
                reason: None,
            },
        );
        let kept = cfe::encode(CfeMessageType::ClientBlockWishes, &earlier).unwrap();
        let wishes = decode_block_wishes(&kept);
        assert_eq!(wishes.get("bob").map(|i| i.blocked), Some(false));
        assert_eq!(wishes.len(), 1);

        let again = encode_block_wishes(&wishes).unwrap();
        assert_eq!(decode_block_wishes(&again), wishes);
        assert!(decode_block_wishes(&encode_mailbox_gap(&Notice::default()).unwrap()).is_empty());
    }

    /// Each state reads back as it was kept, under its own type; anything else starts empty.
    /// Mutation: write one state under another's type.
    #[test]
    fn the_batch_4_states_read_back_under_their_types() {
        let mut queue = sending::fanout_retry::Queue::default();
        queue.enqueue("m1", "bob", "me", vec!["d1".into()], 1_000);
        let kept = encode_fanout_retry(&queue).unwrap();
        assert_eq!(
            cfe::decode(&kept).unwrap().msg_type,
            CfeMessageType::FanoutRetryQueue
        );
        assert_eq!(decode_fanout_retry(&kept), queue);

        let mut read = chat::read_sync::State::default();
        read.note_read("bob", chat::read_sync::Boundary::new(10, "m"));
        read.note_incoming("bob", chat::read_sync::Boundary::new(12, "n"));
        let kept = encode_read_sync(&read).unwrap();
        assert_eq!(
            cfe::decode(&kept).unwrap().msg_type,
            CfeMessageType::ReadSyncState
        );
        assert_eq!(decode_read_sync(&kept), read);

        let published = sending::intake::Published {
            account_id: "me".into(),
            epoch: 10,
            key_id: "k".into(),
        };
        let kept = encode_intake_published(&published).unwrap();
        assert_eq!(
            cfe::decode(&kept).unwrap().msg_type,
            CfeMessageType::IntakePublished
        );
        assert_eq!(decode_intake_published(&kept), Some(published));

        assert_eq!(
            decode_fanout_retry(b"[]"),
            sending::fanout_retry::Queue::default()
        );
        assert_eq!(decode_read_sync(&kept), chat::read_sync::State::default());
        assert_eq!(decode_intake_published(b"7"), None);
    }

    /// Receipts waiting and receipts refused both survive a restart: the wait, the attempts and the
    /// devices missed. Mutation: skip a field of `Receipt` or the waiting list.
    #[test]
    fn owed_receipts_read_back_as_they_were_kept() {
        let mut owed = receiving::owed_receipts::OwedReceipts::default();
        owed.owe("bob", "m1", 1_000);
        let id = owed.take_due(2_000, None)[0].id;
        owed.settled(id, vec!["tablet".into()]);
        owed.owe("eve", "m2", 2_000);

        let kept = encode_owed_receipts(&owed).unwrap();
        assert_eq!(
            cfe::decode(&kept).unwrap().msg_type,
            CfeMessageType::OwedReceipts
        );
        assert_eq!(decode_owed_receipts(&kept), owed);
        assert!(decode_owed_receipts(b"garbage").is_empty());
        assert!(decode_owed_receipts(&encode_mailbox_gap(&Notice::default()).unwrap()).is_empty());
    }

    /// A blob that is not this notice — JSON from an older build, another CFE type, garbage —
    /// starts the notice empty instead of failing.
    #[test]
    fn what_does_not_read_starts_empty() {
        assert_eq!(
            decode_mailbox_gap(br#"{"open":[{"after_cursor":"1-0","resumes_at":""}],"closed":[]}"#),
            Notice::default()
        );
        let other = cfe::encode(CfeMessageType::ClientBlockWishes, &Notice::default()).unwrap();
        assert_eq!(decode_mailbox_gap(&other), Notice::default());
        assert_eq!(decode_mailbox_gap(b"garbage"), Notice::default());
    }
}
