//! Sortable transcript keys shared by history import and the live clients.
//!
//! The keys are an existing store format, not a cursor or a wire format. Fixed-width decimal
//! positions preserve numeric ordering under ordinary string comparison.

const WIDTH: usize = 20;
const PENDING_PREFIX: &str = "99999999999999999999-99999999999999999999-";

#[derive(Clone, Copy)]
struct Position {
    milliseconds: u64,
    sequence: u64,
}

impl Position {
    fn legacy_cursor(cursor: &str) -> Option<Self> {
        let (milliseconds, sequence) = cursor.split_once('-').unwrap_or((cursor, ""));
        Some(Self {
            milliseconds: milliseconds.parse().ok()?,
            sequence: sequence.parse().unwrap_or(0),
        })
    }

    fn key(self) -> String {
        format!("{:0WIDTH$}-{:0WIDTH$}", self.milliseconds, self.sequence)
    }
}

/// The envelope or acknowledgement's server position. A nonpositive timestamp is absent.
/// A legacy `ms-sequence` cursor supplies missing time and, when present, the mailbox sequence.
/// Opaque cursors are not positions. `PendingMessage` callers still supply their existing
/// approximate position; this rule does not turn seconds from that API into exact metadata.
pub fn server(timestamp_ms: i64, sequence: u64, legacy_cursor: Option<&str>) -> Option<String> {
    let cursor = legacy_cursor.and_then(Position::legacy_cursor);
    let milliseconds = if timestamp_ms > 0 {
        timestamp_ms as u64
    } else {
        cursor?.milliseconds
    };
    Some(
        Position {
            milliseconds,
            sequence: cursor.map_or(sequence, |position| position.sequence),
        }
        .key(),
    )
}

/// Prefix an indexed store query can use to select rows still waiting for a server position.
pub fn pending_prefix() -> &'static str {
    PENDING_PREFIX
}

/// An outgoing row waiting for its acknowledgement, ordered by composition time then id.
pub fn pending(composed_at_ms: i64, message_id: &str) -> String {
    let milliseconds = composed_at_ms.max(0);
    format!(
        "{}{:0WIDTH$}-{}",
        pending_prefix(),
        milliseconds,
        message_id.to_lowercase()
    )
}

/// A row that will never have a server position: order it by its own time then id.
pub fn local(timestamp_ms: i64, message_id: &str) -> String {
    let position = Position {
        milliseconds: timestamp_ms.max(1) as u64,
        sequence: 0,
    };
    format!("{}-{}", position.key(), message_id.to_lowercase())
}

/// Server time in an ordered row; local and pending keys carry no server time.
pub fn server_time_ms(key: &str) -> Option<u64> {
    let (milliseconds, sequence) = key.split_once('-')?;
    sequence.parse::<u64>().ok()?;
    let milliseconds = milliseconds.parse::<u64>().ok()?;
    (milliseconds > 0).then_some(milliseconds)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_positions_sort_as_numbers_and_keep_unsigned_sequence() {
        let earlier = server(9, u64::MAX, None).unwrap();
        let first = server(10, 9, None).unwrap();
        let second = server(10, 10, None).unwrap();
        assert_eq!(earlier, "00000000000000000009-18446744073709551615");
        assert_eq!(first, "00000000000000000010-00000000000000000009");
        assert!(earlier < first && first < second);
    }

    #[test]
    fn metadata_time_and_legacy_sequence_are_independent() {
        assert_eq!(server(1_000, 3, Some("2000-9")), server(1_000, 9, None));
        assert_eq!(server(0, 3, Some("2000-9")), server(2_000, 9, None));
        assert_eq!(server(0, 3, Some("2000")), server(2_000, 0, None));
        assert_eq!(server(0, 3, Some("2000-bad")), server(2_000, 0, None));
        assert_eq!(server(1_000, 3, Some("mc1:2000-9")), server(1_000, 3, None));
        assert_eq!(server(0, 3, Some("mc1:2000-9")), None);
        assert_eq!(server(-1, 3, None), None);
    }

    #[test]
    fn pending_rows_sort_by_composition_before_id() {
        let first = pending(1_200, "AbC");
        let second = pending(1_201, "AAA");
        assert_eq!(
            first,
            "99999999999999999999-99999999999999999999-00000000000000001200-abc"
        );
        assert!(first.starts_with(pending_prefix()));
        assert!(server(i64::MAX, u64::MAX, None).unwrap() < first && first < second);
        assert_eq!(pending(-1, "A"), pending(0, "A"));
    }

    #[test]
    fn local_keys_keep_the_history_store_format() {
        assert_eq!(
            local(1_700_000_000_123, "ABC-def"),
            "00000001700000000123-00000000000000000000-abc-def"
        );
        assert_eq!(local(0, "x"), "00000000000000000001-00000000000000000000-x");
        assert!(local(1, "a") < local(1, "b"));
    }

    #[test]
    fn only_a_server_key_names_queue_time() {
        let key = server(1_700_000_000_123, 42, None).unwrap();
        assert_eq!(server_time_ms(&key), Some(1_700_000_000_123));
        assert_eq!(server_time_ms(&local(1, "x")), None);
        assert_eq!(server_time_ms(&pending(1, "x")), None);
        assert_eq!(server_time_ms("0-5"), None);
        assert_eq!(server_time_ms("1-no-sequence"), None);
    }
}
