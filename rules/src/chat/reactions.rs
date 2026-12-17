//! What a reaction may be, and which of two wins. A reaction is metadata on a target message, never
//! a chat row (construct-docs `decisions/reactions-instagram-model.md`): one per reactor per
//! message, a repeat tap on the same emoji takes it off, and the later `timestamp_ms` wins — a tie
//! keeps what is there, so a redelivery changes nothing.
//!
//! Three clients wrote this three times. iOS (`ReactionReducer`) and Android (`ReactionRules`)
//! agreed line by line; construct-client (`content.rs`) took any non-ASCII text up to 32 bytes as an
//! emoji — "😀😀" or a letter "ж", which the phones drop — and checked nothing on the way out
//! (construct-docs todo 378, A1 and B3). One rule now, the phones'.
//!
//! The Unicode tables are this crate's, so every client reads the same version; iOS and Android
//! read their system's, and an Android 8 phone has ICU 58, Unicode 9.

use unicode_properties::{EmojiStatus, UnicodeEmoji};
use unicode_segmentation::UnicodeSegmentation;

/// Longest reaction taken, in UTF-8 bytes. A family ZWJ sequence with skin tones is 35 bytes; no
/// client offers one, and a bound keeps attacker-chosen bytes out of the transcript.
pub const MAX_EMOJI_UTF8_BYTES: usize = 32;

/// Longest message id a reaction may point at, in characters. Ids are UUIDs, 36.
pub const MAX_TARGET_ID_CHARS: usize = 64;

/// How long a reaction whose message never arrived is kept before it is dropped.
pub const ORPHAN_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1000;

/// The double-tap reaction.
pub const LIKE: &str = "\u{2764}\u{FE0F}";

/// Whether `emoji` is an emoji a reaction may be.
///
/// One grapheme, and one Unicode calls emoji. iOS learned why both halves matter (2026-08-22): a
/// letter typed into the "more reactions" field arrived on the far side as `set(emoji: "H")`, a
/// peer's text drawn into our transcript. Emoji alone is not the test: `0`–`9`, `#` and `*` carry
/// the property because keycap sequences start with them. So a single code point must present as
/// emoji (`Emoji_Presentation`), and a longer cluster — skin tone, ZWJ family, keycap, flag, a
/// text-default symbol with VS16 — counts when its first code point is emoji: 3️⃣ and ❤️ are
/// reactions, a bare 3 is not.
pub fn is_valid_emoji(emoji: &str) -> bool {
    if emoji.is_empty() || emoji.len() > MAX_EMOJI_UTF8_BYTES {
        return false;
    }
    let mut graphemes = emoji.graphemes(true);
    if graphemes.next().is_none() || graphemes.next().is_some() {
        return false;
    }
    let mut chars = emoji.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_emoji_char() {
        return false;
    }
    chars.next().is_some() || presents_as_emoji(first)
}

fn presents_as_emoji(c: char) -> bool {
    matches!(
        c.emoji_status(),
        EmojiStatus::EmojiPresentation
            | EmojiStatus::EmojiPresentationAndModifierBase
            | EmojiStatus::EmojiPresentationAndEmojiComponent
            | EmojiStatus::EmojiPresentationAndModifierAndEmojiComponent
    )
}

/// The message id a reaction points at, as ids are compared: trimmed and lower case; `None` when
/// empty or longer than [`MAX_TARGET_ID_CHARS`]. iOS makes ids upper case (`UUID().uuidString`),
/// Android and construct-client lower; a reaction from one names the row of another only when both
/// sides compare this form.
pub fn target_id(id: &str) -> Option<String> {
    let id = id.trim();
    (!id.is_empty() && id.chars().count() <= MAX_TARGET_ID_CHARS).then(|| id.to_lowercase())
}

/// The clock a reaction is ordered by: its own `timestamp_ms`, or when that is 0 — a peer from
/// before the field — `fallback_ms`, the time it was received. Any clock the reactor sent beats a
/// fallback, since a later tap has a later clock.
pub fn normalize_timestamp(payload_ms: i64, fallback_ms: i64) -> i64 {
    if payload_ms > 0 {
        payload_ms
    } else {
        fallback_ms.max(0)
    }
}

/// A reaction, as it arrives or is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Incoming {
    /// Set the reactor's reaction to `emoji`.
    Add { emoji: String },
    /// Take the reactor's reaction back.
    Remove,
}

/// `ReactionMessage.action` and `emoji`, read. 1 adds, 2 removes; 0 (unspecified) with a valid
/// emoji is an add from a producer that forgot the action. `None` is malformed.
pub fn incoming(action: i32, emoji: &str) -> Option<Incoming> {
    match action {
        0 | 1 if is_valid_emoji(emoji) => Some(Incoming::Add {
            emoji: emoji.to_owned(),
        }),
        2 => Some(Incoming::Remove),
        _ => None,
    }
}

/// The reaction a reactor holds on a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub emoji: String,
    pub timestamp_ms: i64,
}

/// What a reaction does to the one held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Set the reactor's reaction on the target.
    Set { emoji: String, timestamp_ms: i64 },
    /// Delete the reactor's reaction on the target.
    Clear,
    /// Older, a tie, or a remove of nothing: keep what is there.
    KeepExisting,
    /// Malformed. The envelope is still acknowledged, so it cannot come back as a bubble.
    DropInvalid,
}

/// What `incoming`, with clock `timestamp_ms` (already [`normalize_timestamp`]ed), does to
/// `existing` on `target`.
pub fn apply(
    existing: Option<&Row>,
    incoming: Option<&Incoming>,
    timestamp_ms: i64,
    target: &str,
) -> Decision {
    let Some(incoming) = incoming else {
        return Decision::DropInvalid;
    };
    if target_id(target).is_none() || timestamp_ms < 0 {
        return Decision::DropInvalid;
    }
    if existing.is_some_and(|held| timestamp_ms <= held.timestamp_ms) {
        return Decision::KeepExisting;
    }
    match (incoming, existing) {
        (Incoming::Add { emoji }, _) => Decision::Set {
            emoji: emoji.clone(),
            timestamp_ms,
        },
        (Incoming::Remove, Some(_)) => Decision::Clear,
        (Incoming::Remove, None) => Decision::KeepExisting,
    }
}

/// A tap on `tapped` while `current` is held: the same emoji takes it off, any other replaces it.
/// `None` when `tapped` is not a reaction.
pub fn local_toggle(current: Option<&str>, tapped: &str) -> Option<Incoming> {
    if !is_valid_emoji(tapped) {
        return None;
    }
    Some(if current == Some(tapped) {
        Incoming::Remove
    } else {
        Incoming::Add {
            emoji: tapped.to_owned(),
        }
    })
}

/// What a tap sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendPlan {
    /// [`target_id`] of the message reacted to.
    pub target_message_id: String,
    pub incoming: Incoming,
    /// The clock stamped into `ReactionMessage.timestamp_ms` and into the reaction held here.
    pub timestamp_ms: i64,
}

/// A tap on `tapped` on `target`, with `current` held, at `now_ms`. `None` when the target, the
/// clock or the emoji is not one.
pub fn send_plan(
    target: &str,
    current: Option<&str>,
    tapped: &str,
    now_ms: i64,
) -> Option<SendPlan> {
    if now_ms <= 0 {
        return None;
    }
    Some(SendPlan {
        target_message_id: target_id(target)?,
        incoming: local_toggle(current, tapped)?,
        timestamp_ms: now_ms,
    })
}

/// The orphan sweep's cutoff at `now_ms`: a reaction on a message not held, received at or before
/// it, is dropped. A cutoff and not a per-reaction answer, because the stores sweep with one query
/// (`expire_reactions(cutoff)`); until 0.87.0 each client computed it from its own copy of the week.
pub fn orphan_cutoff(now_ms: i64) -> i64 {
    now_ms.saturating_sub(ORPHAN_TTL_MS)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn add(emoji: &str) -> Incoming {
        Incoming::Add {
            emoji: emoji.to_owned(),
        }
    }

    const ID: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";

    /// Mutations that redden it: drop the grapheme count; drop the presentation test; drop the
    /// byte bound; accept a non-emoji first code point.
    #[test]
    fn a_reaction_is_one_grapheme_that_unicode_calls_emoji() {
        for ok in [
            "❤️", // text-default heart with VS16
            "😂", // emoji presentation
            "👍🏽", // skin tone
            "3️⃣", // keycap
            "🇦🇲", // flag
            "👩‍💻", // ZWJ sequence
            "🔥",
        ] {
            assert!(is_valid_emoji(ok), "{ok}");
        }
        // The last two are one grapheme of two code points, the first not emoji: a letter with an
        // accent, and one with the emoji selector.
        for bad in [
            "",
            "H",
            "ж",
            "3",
            "#",
            "😀😀",
            "❤️ ",
            " ",
            "\n",
            "ab",
            "©",
            "e\u{301}",
            "a\u{FE0F}",
        ] {
            assert!(!is_valid_emoji(bad), "{bad:?}");
        }
        // A family is 25 bytes and one grapheme; the bound is bytes, so 33 of anything is out.
        assert!(is_valid_emoji("👨‍👩‍👧‍👦"));
        assert!(
            !is_valid_emoji("👨‍👩‍👧‍👦\u{200D}👨\u{200D}👩"),
            "one grapheme, 39 bytes"
        );
    }

    /// Mutations that redden it: skip the trim; skip the lower case; drop the length bound.
    #[test]
    fn a_target_is_compared_trimmed_and_lower_case() {
        assert_eq!(
            target_id(" 0F8FAD5B-D9CB-469F-A165-70867728950E\n").as_deref(),
            Some(ID)
        );
        assert_eq!(target_id("  "), None);
        assert_eq!(target_id(&"a".repeat(64)).map(|s| s.len()), Some(64));
        assert_eq!(target_id(&"a".repeat(65)), None);
    }

    /// Mutations that redden it: keep 0; take a negative fallback.
    #[test]
    fn a_missing_clock_is_the_time_received() {
        assert_eq!(normalize_timestamp(1_700, 9_000), 1_700);
        assert_eq!(normalize_timestamp(0, 9_000), 9_000);
        assert_eq!(normalize_timestamp(-5, 9_000), 9_000);
        assert_eq!(normalize_timestamp(0, -1), 0);
    }

    /// Mutations that redden it: an unspecified action never adds; a remove needs an emoji; an
    /// unknown action adds.
    #[test]
    fn the_action_reads_as_the_phones_read_it() {
        assert_eq!(incoming(1, "🔥"), Some(add("🔥")));
        assert_eq!(incoming(0, "🔥"), Some(add("🔥")));
        assert_eq!(incoming(0, ""), None);
        assert_eq!(incoming(1, "H"), None);
        assert_eq!(incoming(2, ""), Some(Incoming::Remove));
        assert_eq!(incoming(3, "🔥"), None);
    }

    /// Mutations that redden it: a tie replaces; an older one replaces; a remove of nothing clears;
    /// a remove of a held one keeps it; a bad target or clock applies.
    #[test]
    fn the_later_clock_wins_and_a_tie_keeps_what_is_there() {
        let held = Row {
            emoji: "😂".into(),
            timestamp_ms: 100,
        };
        let set = |ts| Decision::Set {
            emoji: "🔥".into(),
            timestamp_ms: ts,
        };
        assert_eq!(apply(None, Some(&add("🔥")), 5, ID), set(5));
        assert_eq!(
            apply(None, Some(&Incoming::Remove), 5, ID),
            Decision::KeepExisting
        );
        assert_eq!(apply(Some(&held), Some(&add("🔥")), 101, ID), set(101));
        assert_eq!(
            apply(Some(&held), Some(&add("🔥")), 100, ID),
            Decision::KeepExisting
        );
        assert_eq!(
            apply(Some(&held), Some(&add("🔥")), 99, ID),
            Decision::KeepExisting
        );
        assert_eq!(
            apply(Some(&held), Some(&Incoming::Remove), 101, ID),
            Decision::Clear
        );
        assert_eq!(
            apply(Some(&held), Some(&Incoming::Remove), 100, ID),
            Decision::KeepExisting
        );
        assert_eq!(apply(None, None, 5, ID), Decision::DropInvalid);
        assert_eq!(apply(None, Some(&add("🔥")), 5, " "), Decision::DropInvalid);
        assert_eq!(apply(None, Some(&add("🔥")), -1, ID), Decision::DropInvalid);
    }

    /// Mutations that redden it: the same emoji replaces instead of removing; a non-emoji tap
    /// sends; the plan keeps the id's case; a zero clock sends.
    #[test]
    fn a_tap_toggles_and_sends_a_lower_case_target() {
        assert_eq!(local_toggle(Some("🔥"), "🔥"), Some(Incoming::Remove));
        assert_eq!(local_toggle(Some("😂"), "🔥"), Some(add("🔥")));
        assert_eq!(local_toggle(None, "H"), None);
        let plan = send_plan(&ID.to_uppercase(), None, LIKE, 42).expect("a plan");
        assert_eq!(plan.target_message_id, ID);
        assert_eq!(plan.incoming, add(LIKE));
        assert_eq!(plan.timestamp_ms, 42);
        assert_eq!(send_plan(ID, None, LIKE, 0), None);
        assert_eq!(send_plan("", None, LIKE, 42), None);
    }

    /// A reaction received exactly a week ago is at the cutoff, so dropped; a millisecond later it
    /// stays. Mutations that redden it: another week; `+` for `-`; no saturation at the bottom.
    #[test]
    fn an_orphan_goes_after_a_week() {
        let now = 10 * ORPHAN_TTL_MS;
        assert_eq!(orphan_cutoff(now), now - 7 * 24 * 60 * 60 * 1000);
        assert!(now - ORPHAN_TTL_MS <= orphan_cutoff(now));
        assert!(now - ORPHAN_TTL_MS + 1 > orphan_cutoff(now));
        assert_eq!(orphan_cutoff(i64::MIN + 1), i64::MIN);
    }
}
