//! Which chats a person joined because an account was replaced by a new one, held alike by all their
//! devices (construct-docs `decisions/joined-chats-reach-own-devices.md`).
//!
//! What travels between the devices is the state, one record per past account, never the tap. The
//! choice between two records and the cut of a circle are pinned by construct-protos
//! `conformance/knst_chat_joins.json`.

use std::cmp::Reverse;
use std::collections::BTreeMap;

/// What the person last said about an account a chat was with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Join {
    pub past_account: String,
    /// Whom the chat went on with; `None`: the two are separate again.
    pub next_account: Option<String>,
    /// How many times this was changed, from 1.
    pub revision: u32,
    /// When the chat went on, by the clock of the device where it did; 0 when separate. Shown, and
    /// never decides between two records unless they say the same.
    pub continued_at_ms: i64,
}

impl Join {
    fn is_valid(&self) -> bool {
        self.revision > 0
            && !self.past_account.is_empty()
            && self
                .next_account
                .as_ref()
                .is_none_or(|next| !next.is_empty() && *next != self.past_account)
    }

    /// Of two records of one account the greater stands: the later change; then "separate", since
    /// chats left whole can be joined again; then the smaller id, for no reason but that every
    /// device picks the same.
    fn rank(&self) -> impl Ord + '_ {
        (
            self.revision,
            self.next_account.is_none(),
            Reverse(&self.next_account),
            Reverse(self.continued_at_ms),
        )
    }
}

/// The whole list, one record per past account.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Joins(BTreeMap<String, Join>);

impl FromIterator<Join> for Joins {
    /// Of two records of one account the one that stands. A record that says nothing (no account,
    /// revision 0, an account that went on with itself) is left out.
    fn from_iter<T: IntoIterator<Item = Join>>(records: T) -> Self {
        let mut joins = Self::default();
        for record in records {
            joins.keep(record);
        }
        joins
    }
}

impl Joins {
    fn keep(&mut self, record: Join) {
        if record.is_valid()
            && self
                .0
                .get(&record.past_account)
                .is_none_or(|held| record.rank() > held.rank())
        {
            self.0.insert(record.past_account.clone(), record);
        }
    }

    /// By past account.
    pub fn records(&self) -> impl Iterator<Item = &Join> {
        self.0.values()
    }

    pub fn get(&self, past_account: &str) -> Option<&Join> {
        self.0.get(past_account)
    }

    /// Takes what another device of ours holds. Whether that device lacks something of what is held
    /// now: then it is sent this list.
    pub fn take(&mut self, received: &Self) -> bool {
        for record in received.records() {
            self.keep(record.clone());
        }
        self != received
    }

    /// Whom each account went on with. Two devices can each say something true alone that leads
    /// round in a circle together; there the smallest past account counts as separate.
    pub fn went_on(&self) -> BTreeMap<&str, &str> {
        let said: BTreeMap<&str, &str> = self
            .records()
            .filter_map(|j| Some((j.past_account.as_str(), j.next_account.as_deref()?)))
            .collect();
        // From the smallest account of a circle every step goes to a greater one until it closes. The
        // count ends a walk that ran into a circle further on.
        let closes_a_circle = |start: &str| {
            let mut at = start;
            for _ in 0..said.len() {
                match said.get(at) {
                    Some(&next) if next == start => return true,
                    Some(&next) if next > start => at = next,
                    _ => return false,
                }
            }
            false
        };
        let cut: Vec<&str> = said
            .keys()
            .copied()
            .filter(|start| closes_a_circle(start))
            .collect();
        let mut went_on = said;
        went_on.retain(|past, _| !cut.contains(past));
        went_on
    }

    /// The person says `past_account` is `next_account` now. If that one had led back here, it no
    /// longer does: the chat came back to it.
    pub fn go_on(&mut self, past_account: &str, next_account: &str, at_ms: i64) {
        self.settle();
        let leads_back = {
            let went_on = self.went_on();
            std::iter::successors(Some(next_account), |at| went_on.get(at).copied())
                .any(|at| at == past_account)
        };
        if leads_back {
            self.say(next_account, None);
        }
        self.say(past_account, Some((next_account, at_ms)));
    }

    /// The person takes `past_account` out again. What had led to it stays with it.
    pub fn separate(&mut self, past_account: &str) {
        self.settle();
        self.say(past_account, None);
    }

    /// Writes down as separate what only counts as it, or a change to the rest of the circle would
    /// join it again behind the person's back.
    fn settle(&mut self) {
        let went_on = self.went_on();
        let cut: Vec<String> = self
            .records()
            .filter(|j| j.next_account.is_some() && !went_on.contains_key(&*j.past_account))
            .map(|j| j.past_account.clone())
            .collect();
        for past_account in cut {
            self.say(&past_account, None);
        }
    }

    fn say(&mut self, past_account: &str, next: Option<(&str, i64)>) {
        let held = self.get(past_account);
        if held.and_then(|j| j.next_account.as_deref()) == next.map(|(account, _)| account) {
            return;
        }
        let revision = held.map_or(0, |j| j.revision).saturating_add(1);
        self.keep(Join {
            past_account: past_account.to_owned(),
            next_account: next.map(|(account, _)| account.to_owned()),
            revision,
            continued_at_ms: next.map_or(0, |(_, at_ms)| at_ms),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn join(past: &str, next: Option<&str>, revision: u32, at: i64) -> Join {
        Join {
            past_account: past.into(),
            next_account: next.map(Into::into),
            revision,
            continued_at_ms: at,
        }
    }

    fn list(records: &[(&str, Option<&str>, u32)]) -> Joins {
        records
            .iter()
            .map(|&(past, next, revision)| join(past, next, revision, 1))
            .collect()
    }

    fn vectors() -> Value {
        serde_json::from_str(include_str!(
            "../../../tests/conformance/knst_chat_joins.json"
        ))
        .unwrap()
    }

    fn record(v: &Value) -> Join {
        join(
            v[0].as_str().unwrap(),
            v[1].as_str(),
            u32::try_from(v[2].as_u64().unwrap()).unwrap(),
            v[3].as_i64().unwrap(),
        )
    }

    fn cases(part: &str, at_least: usize) -> Vec<Value> {
        let cases = vectors()[part].as_array().unwrap().clone();
        assert!(cases.len() >= at_least, "{part}: {}", cases.len());
        cases
    }

    fn records_of(v: &Value) -> Joins {
        v.as_array().unwrap().iter().map(record).collect()
    }

    #[test]
    fn of_two_records_the_vectors_one_stands_in_either_order() {
        for case in cases("stands", 6) {
            let (one, other) = (record(&case["one"]), record(&case["other"]));
            let expected = record(&case["stands"]);
            for pair in [[one.clone(), other.clone()], [other, one]] {
                let joins: Joins = pair.into_iter().collect();
                assert_eq!(joins.get("a"), Some(&expected), "{}", case["name"]);
            }
        }
    }

    #[test]
    fn a_circle_is_cut_where_the_vectors_cut_it() {
        for case in cases("went_on", 6) {
            let joins = records_of(&case["records"]);
            let expected: BTreeMap<&str, &str> = case["went_on"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(past, next)| (past.as_str(), next.as_str().unwrap()))
                .collect();
            assert_eq!(joins.went_on(), expected, "{}", case["name"]);
        }
    }

    #[test]
    fn what_is_held_and_answered_after_a_list_is_as_the_vectors_say() {
        for case in cases("take", 6) {
            let mut held = records_of(&case["held"]);
            let answers = held.take(&records_of(&case["received"]));
            assert_eq!(held, records_of(&case["after"]), "{}", case["name"]);
            assert_eq!(answers, case["answers"], "{}", case["name"]);
        }
    }

    #[test]
    fn a_record_that_says_nothing_is_left_out() {
        for nothing in [
            join("a", Some("b"), 0, 1),
            join("a", Some("a"), 1, 1),
            join("a", Some(""), 1, 1),
            join("", Some("b"), 1, 1),
        ] {
            assert_eq!(Joins::from_iter([nothing]), Joins::default());
        }
    }

    #[test]
    fn each_change_is_one_more_and_the_same_word_twice_is_none() {
        let mut joins = Joins::default();
        joins.separate("a");
        assert_eq!(joins, Joins::default(), "nothing to take apart");
        joins.go_on("a", "b", 1);
        joins.go_on("a", "b", 2);
        assert_eq!(joins.get("a"), Some(&join("a", Some("b"), 1, 1)));
        joins.separate("a");
        joins.separate("a");
        assert_eq!(joins.get("a"), Some(&join("a", None, 2, 0)));
        joins.go_on("a", "c", 5);
        assert_eq!(joins.get("a"), Some(&join("a", Some("c"), 3, 5)));
    }

    #[test]
    fn a_chat_that_came_back_to_an_account_is_no_circle() {
        let mut joins = list(&[("a", Some("b"), 1), ("b", Some("c"), 1)]);
        joins.go_on("c", "a", 2);
        assert_eq!(
            joins.went_on(),
            BTreeMap::from([("b", "c"), ("c", "a")]),
            "A is whom the chat is with"
        );
        assert_eq!(joins.get("a"), Some(&join("a", None, 2, 0)));
    }

    /// A → B here and B → A there: A counts as separate. Taking B out must not join A to it.
    #[test]
    fn taking_one_side_of_a_circle_out_does_not_join_the_other() {
        let circle = [("a", Some("b"), 1), ("b", Some("a"), 1)];
        let mut joins = list(&circle);
        joins.separate("b");
        assert!(joins.went_on().is_empty(), "{joins:?}");
        let mut joins = list(&circle);
        joins.go_on("b", "c", 2);
        assert_eq!(joins.went_on(), BTreeMap::from([("b", "c")]));
    }

    #[test]
    fn a_join_with_the_last_number_can_be_taken_apart() {
        let mut joins = list(&[("a", Some("b"), u32::MAX)]);
        joins.separate("a");
        assert_eq!(joins.get("a"), Some(&join("a", None, u32::MAX, 0)));
    }
}
