//! Keys of messages the ratchet has passed over, kept for the messages still to come.

use crate::limits;
use std::collections::HashMap;
use std::hash::Hash;
use zeroize::ZeroizeOnDrop;

/// Where a message stands in the classical half: its number on the receiving chain the sender's
/// ratchet key `chain` names. Ordered by number first, which is the order `SkippedKeys` drops keys
/// kept at one time in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) struct ChainPosition {
    pub(super) number: u32,
    pub(super) chain: [u8; 32],
}

/// Where a message stands in the PQ half: the index of its key in the chain of `epoch`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) struct PqPosition {
    pub(super) epoch: u32,
    pub(super) index: u32,
}

/// The keys kept in one half of the ratchet, each with the time it was kept. A key goes when its
/// message arrives, when it is `MAX_SKIPPED_MESSAGE_AGE_SECONDS` old, or as the oldest, to make
/// room for a new one past `MAX_SKIPPED_MESSAGES`.
///
/// A key that leaves wipes itself, whichever way it goes: hence `ZeroizeOnDrop`.
#[derive(Clone)]
pub(super) struct SkippedKeys<At, K: ZeroizeOnDrop> {
    kept: HashMap<At, Kept<K>>,
}

#[derive(Clone)]
struct Kept<K> {
    key: K,
    since: u64,
}

impl<At: Copy + Ord + Hash, K: ZeroizeOnDrop> SkippedKeys<At, K> {
    pub(super) fn new() -> Self {
        Self {
            kept: HashMap::new(),
        }
    }

    pub(super) fn keep(&mut self, at: At, key: K, now: u64) {
        self.kept.insert(at, Kept { key, since: now });
    }

    pub(super) fn take(&mut self, at: At) -> Option<K> {
        self.kept.remove(&at).map(|kept| kept.key)
    }

    /// Make room for `incoming` keys by dropping the oldest: by when they were kept, then by
    /// position.
    ///
    /// libsignal's `store_skipped_key` inserts the new key and drops the oldest of the chain
    /// past `MAX_MESSAGE_KEYS`: a full store costs the oldest lost message, never the one that
    /// arrived. Until 2026-11-12 ours refused the arriving message instead ("Too many skipped
    /// messages"), and every later message with a gap on that state too, until the week-long
    /// age-out (TODO 302). Called before the AEAD check: `decrypt` drops its copy when
    /// the message does not open, so a forged header cannot evict anything.
    pub(super) fn make_room(&mut self, incoming: usize) {
        let max = limits::MAX_SKIPPED_MESSAGES as usize;
        let excess = (self.kept.len() + incoming.min(max)).saturating_sub(max);
        if excess == 0 {
            return;
        }
        let mut oldest: Vec<_> = self.kept.iter().map(|(at, k)| (k.since, *at)).collect();
        oldest.sort_unstable();
        for (_, at) in &oldest[..excess] {
            self.kept.remove(at);
        }
    }

    /// Drop the keys that are too old at `now`; how many went.
    pub(super) fn drop_expired(&mut self, now: u64) -> usize {
        let before = self.kept.len();
        self.kept
            .retain(|_, k| now.saturating_sub(k.since) < limits::MAX_SKIPPED_MESSAGE_AGE_SECONDS);
        before - self.kept.len()
    }

    pub(super) fn len(&self) -> usize {
        self.kept.len()
    }

    /// Every key with its position and the time it was kept, in no particular order.
    pub(super) fn iter(&self) -> impl Iterator<Item = (At, &K, u64)> {
        self.kept.iter().map(|(at, k)| (*at, &k.key, k.since))
    }
}

/// As `iter` gives them: a loaded record's keys, each with the time it was kept.
impl<At: Copy + Ord + Hash, K: ZeroizeOnDrop> FromIterator<(At, K, u64)> for SkippedKeys<At, K> {
    fn from_iter<I: IntoIterator<Item = (At, K, u64)>>(keys: I) -> Self {
        let kept = keys
            .into_iter()
            .map(|(at, key, since)| (at, Kept { key, since }))
            .collect();
        Self { kept }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SecretBytes;
    use crate::utils::time::NOW;

    type Store = SkippedKeys<ChainPosition, SecretBytes>;

    fn at(number: u32, chain: u8) -> ChainPosition {
        ChainPosition {
            number,
            chain: [chain; 32],
        }
    }

    fn key(n: u32) -> SecretBytes {
        SecretBytes::from_slice(&n.to_be_bytes())
    }

    fn positions(store: &Store) -> Vec<ChainPosition> {
        let mut held: Vec<_> = store.iter().map(|(at, _, _)| at).collect();
        held.sort();
        held
    }

    /// Room is made by when a key was kept, then by number, then by chain. The last decides
    /// between two chains passed over in one second; before 2026-12-23 the hash map did, so two
    /// copies of one session could drop different keys.
    ///
    /// Mutation: leave the time out of the order, or compare the chain before the number.
    #[test]
    fn room_is_made_by_time_then_number_then_chain() {
        let max = limits::MAX_SKIPPED_MESSAGES;
        // A later position kept earlier goes first.
        let mut order = vec![at(9_000, 9)];
        order.extend([at(0, 1), at(0, 2), at(1, 1), at(1, 2)]);
        for dropped in 0..=order.len() {
            let mut store = Store::new();
            store.keep(order[0], key(0), NOW - 1);
            for position in &order[1..] {
                store.keep(*position, key(0), NOW);
            }
            for number in store.len() as u32..max {
                store.keep(at(number, 3), key(0), NOW);
            }
            store.make_room(dropped);
            assert_eq!(store.len(), max as usize - dropped);
            let held = positions(&store);
            for (i, position) in order.iter().enumerate() {
                assert_eq!(held.contains(position), i >= dropped, "{dropped}: {i}");
            }
        }
    }

    /// Room for more keys than a store holds empties it; a store with room to spare loses none.
    ///
    /// Mutation: drop the `min(max)`, or count `incoming` off by one.
    #[test]
    fn room_is_made_only_as_far_as_the_bound() {
        let max = limits::MAX_SKIPPED_MESSAGES as usize;
        let ten = || -> Store { (0..10).map(|n| (at(n, 1), key(n), NOW)).collect() };
        for (incoming, left) in [
            (0, 10),
            (max - 10, 10),
            (max - 9, 9),
            (max, 0),
            (max * 3, 0),
        ] {
            let mut store = ten();
            store.make_room(incoming);
            assert_eq!(store.len(), left, "room for {incoming}");
        }
    }

    /// A key is held for its week and not a second longer; one kept by a clock ahead of ours stays.
    ///
    /// Mutation: `<` to `<=`, or a plain subtraction.
    #[test]
    fn a_key_expires_at_its_week() {
        let week = limits::MAX_SKIPPED_MESSAGE_AGE_SECONDS;
        let mut store = Store::new();
        store.keep(at(1, 1), key(1), NOW - week);
        store.keep(at(2, 1), key(2), NOW - week + 1);
        store.keep(at(3, 1), key(3), NOW + 60);
        assert_eq!(store.drop_expired(NOW), 1);
        assert_eq!(positions(&store), [at(2, 1), at(3, 1)]);
    }

    /// A key opens one message: the one at its position on its chain, once.
    ///
    /// Mutation: leave the key behind in `take`, or look it up by the number alone.
    #[test]
    fn a_key_is_taken_once_and_by_its_whole_position() {
        let mut store = Store::new();
        store.keep(at(1, 1), key(11), NOW);
        store.keep(at(1, 2), key(12), NOW);
        assert_eq!(store.take(at(2, 1)), None);
        assert_eq!(store.take(at(1, 2)), Some(key(12)));
        assert_eq!(store.take(at(1, 2)), None);
        assert_eq!(positions(&store), [at(1, 1)]);
    }
}
