//! A chat that went on with another account of the same person (construct-docs todo 459): where its
//! transcript says so, and what a contact's card can do about it. The joining itself is the
//! store's (`chat_continuations`).

use std::collections::BTreeSet;

/// Where a message stands in its chat: by its key (`message_order`), then by its id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Place<'a> {
    pub order_key: &'a str,
    pub message_id: &'a str,
}

/// Where the "new account" lines of a transcript stand.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountLines {
    /// The rows a line stands before, in order.
    pub before_rows: Vec<u32>,
    /// A line stands after the last row: nothing was said with the account the chat is with now.
    pub at_end: bool,
}

/// The lines of a transcript showing `rows`, oldest first. `starts` is the first message of each
/// next account, the earliest continuation first, `None` where there is none. `ends_with_chat`: the
/// last row shown is the chat's newest.
pub fn lines(rows: &[Place], starts: &[Option<Place>], ends_with_chat: bool) -> AccountLines {
    // The message itself may be a row a person never sees, so it is the first shown from there.
    let mut before: BTreeSet<usize> = starts
        .iter()
        .flatten()
        .map(|start| rows.partition_point(|row| row < start))
        .collect();
    // An account nothing was said with, and another after it: the next one's line says it all.
    if starts.last() == Some(&None) {
        before.insert(rows.len());
    }
    // Above the first row there is nothing a line could divide, or it stands further back.
    before.remove(&0);
    let at_end = before.remove(&rows.len()) && ends_with_chat;
    AccountLines {
        before_rows: before
            .into_iter()
            .map(|row| u32::try_from(row).unwrap_or(u32::MAX))
            .collect(),
        at_end,
    }
}

/// Nothing can be done with the message any more but read, forward and delete it here: the chat's
/// peer is not the account it was exchanged with, or it is a copy a contact handed over, and what we
/// have now never sent or received it. So no edit, no deletion for all, no resend, no answer and no
/// reaction.
pub fn is_closed(past_account: Option<&str>, copied_from: Option<&str>) -> bool {
    past_account.is_some() || copied_from.is_some()
}

/// What the card of one account can do about its chat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    /// The chat is with this account, so it can go on with another.
    pub can_continue: bool,
    /// The past accounts this card can take out: every one in its own chat, or itself in the chat
    /// that went on without it.
    pub separable: Vec<String>,
    /// Whom the chat is with now, when that is another account.
    pub continues_with: Option<String>,
}

/// The offer for `account`, whose chat is with `peer` now and was with `past` before.
pub fn offer(account: &str, peer: &str, past: Vec<String>) -> Offer {
    let is_own = account == peer;
    Offer {
        can_continue: is_own,
        separable: past
            .into_iter()
            .filter(|id| is_own || id == account)
            .collect(),
        continues_with: (!is_own).then(|| peer.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mutation: ask for both.
    #[test]
    fn a_message_of_another_account_is_closed() {
        assert!(!is_closed(None, None));
        assert!(is_closed(Some("old"), None));
        assert!(is_closed(None, Some("anna")));
    }

    fn at(id: &str) -> Place<'_> {
        Place {
            order_key: id,
            message_id: id,
        }
    }

    fn shown(rows: &[&str], starts: &[Option<&str>], ends_with_chat: bool) -> (Vec<u32>, bool) {
        let rows: Vec<_> = rows.iter().map(|id| at(id)).collect();
        let starts: Vec<_> = starts.iter().map(|id| id.map(at)).collect();
        let lines = lines(&rows, &starts, ends_with_chat);
        (lines.before_rows, lines.at_end)
    }

    #[test]
    fn a_line_stands_before_the_first_row_shown_of_the_next_account() {
        let rows = ["a", "b", "c"];
        assert_eq!(shown(&rows, &[Some("b")], true), (vec![1], false));
        // "b2" is a message no row shows.
        assert_eq!(shown(&rows, &[Some("b2")], true), (vec![2], false));
        assert_eq!(
            shown(&rows, &[Some("c"), Some("b")], true),
            (vec![1, 2], false)
        );
        assert_eq!(
            shown(&rows, &[Some("b"), Some("b")], true),
            (vec![1], false)
        );
        assert_eq!(shown(&rows, &[], true), (vec![], false));
    }

    /// The rows shown may begin after the switch, or the whole chat may be the next account's.
    #[test]
    fn no_line_stands_above_the_first_row() {
        assert_eq!(shown(&["b", "c"], &[Some("a")], true), (vec![], false));
        assert_eq!(shown(&["b", "c"], &[Some("b")], true), (vec![], false));
        assert_eq!(shown(&[], &[None], true), (vec![], false));
    }

    #[test]
    fn a_silent_account_is_the_last_line_where_the_chat_ends() {
        let rows = ["a", "b"];
        for starts in [&[None][..], &[Some("z")], &[None, None]] {
            assert_eq!(shown(&rows, starts, true), (vec![], true), "{starts:?}");
            assert_eq!(shown(&rows, starts, false), (vec![], false), "{starts:?}");
        }
        assert_eq!(shown(&rows, &[Some("b"), None], true), (vec![1], true));
        // Nothing was said with the middle one, and the talk goes on with the next.
        assert_eq!(shown(&rows, &[None, Some("b")], true), (vec![1], false));
    }

    #[test]
    fn the_key_orders_and_the_id_tells_one_key_apart() {
        let row = |order_key, message_id| Place {
            order_key,
            message_id,
        };
        let same = [row("k", "a"), row("k", "b")];
        assert_eq!(lines(&same, &[Some(same[1])], true).before_rows, [1]);
        let crossed = [row("1", "z"), row("2", "a")];
        assert_eq!(lines(&crossed, &[Some(crossed[1])], true).before_rows, [1]);
    }

    #[test]
    fn a_card_offers_what_its_account_can_do() {
        let past = || vec!["old".to_owned(), "older".to_owned()];
        assert_eq!(
            offer("new", "new", past()),
            Offer {
                can_continue: true,
                separable: past(),
                continues_with: None
            }
        );
        assert_eq!(
            offer("old", "new", past()),
            Offer {
                can_continue: false,
                separable: vec!["old".to_owned()],
                continues_with: Some("new".to_owned())
            }
        );
    }
}
