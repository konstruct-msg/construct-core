use crate::local_store_bindings::LocalMessagePlace;
use crate::rule_state::chat::continuation;

// Plain records: they cross as they are.
pub use crate::rule_state::chat::continuation::{
    AccountLines as TranscriptAccountLines, Offer as ChatContinuationOffer,
};

fn place(place: &LocalMessagePlace) -> continuation::Place<'_> {
    continuation::Place {
        order_key: &place.order_key,
        message_id: &place.message_id,
    }
}

pub fn transcript_account_lines(
    rows: Vec<LocalMessagePlace>,
    starts: Vec<Option<LocalMessagePlace>>,
    ends_with_chat: bool,
) -> TranscriptAccountLines {
    let rows: Vec<_> = rows.iter().map(place).collect();
    let starts: Vec<_> = starts.iter().map(|s| s.as_ref().map(place)).collect();
    continuation::lines(&rows, &starts, ends_with_chat)
}

pub fn chat_continuation_offer(
    account_id: String,
    peer_id: String,
    past_accounts: Vec<String>,
) -> ChatContinuationOffer {
    continuation::offer(&account_id, &peer_id, past_accounts)
}

pub fn message_is_closed(past_account: Option<String>, copied_from: Option<String>) -> bool {
    continuation::is_closed(past_account.as_deref(), copied_from.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mutations: swap a place's key and id; swap the offer's two accounts.
    #[test]
    fn a_place_and_an_offer_cross_with_every_field_in_place() {
        let at = |order_key: &str, message_id: &str| LocalMessagePlace {
            message_id: message_id.into(),
            order_key: order_key.into(),
        };
        let lines = transcript_account_lines(
            vec![at("1", "z"), at("2", "y"), at("3", "x")],
            vec![Some(at("2", "y")), None],
            true,
        );
        assert_eq!((lines.before_rows, lines.at_end), (vec![1], true));

        let offer = chat_continuation_offer("old".into(), "new".into(), vec!["old".into()]);
        assert_eq!(offer.continues_with.as_deref(), Some("new"));
        assert_eq!(offer.separable, ["old"]);
        assert!(!offer.can_continue);
    }
}
