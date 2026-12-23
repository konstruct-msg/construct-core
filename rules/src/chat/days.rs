//! Where a transcript names the day (construct-docs todo 454).
//!
//! A bubble shows a time and no date, so yesterday's 14:05 read as last month's. A header stands
//! before the first row and wherever the day differs from the row above. The day is the message's
//! own, as its bubble shows it — never the day it arrived: the header and the time under the bubble
//! are read together. A message written yesterday and delivered today therefore gets its own header
//! between today's, twice "today" and all of it true. Signal does the same (`MessageLoader`,
//! `preprocessInteractions`).
//!
//! The caller counts days in the reader's time zone, which only the platform knows, and writes the
//! date in the reader's language.

/// How a header names its day.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DayLabel {
    Today,
    Yesterday,
    /// Day and month.
    ThisYear,
    /// Day, month and year. A day still ahead (the sender's clock) is a date like any other.
    OtherYear,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DayHeader {
    /// The row the header stands before.
    pub before_row: u32,
    pub label: DayLabel,
}

/// The headers of a transcript whose rows, oldest first, are of `days` — each a local calendar day
/// counted from 1970-01-01.
pub fn headers(days: &[i32], today: i32) -> Vec<DayHeader> {
    days.iter()
        .enumerate()
        .filter(|&(row, day)| row == 0 || days[row - 1] != *day)
        .map(|(row, &day)| DayHeader {
            before_row: u32::try_from(row).unwrap_or(u32::MAX),
            label: label(day, today),
        })
        .collect()
}

fn label(day: i32, today: i32) -> DayLabel {
    match i64::from(today) - i64::from(day) {
        0 => DayLabel::Today,
        1 => DayLabel::Yesterday,
        _ if year(day) == year(today) => DayLabel::ThisYear,
        _ => DayLabel::OtherYear,
    }
}

/// The Gregorian year of a day counted from 1970-01-01. Years are counted from 1 March, so a leap
/// day is a year's last (Howard Hinnant, `civil_from_days`).
fn year(day: i32) -> i64 {
    const DAYS_IN_ERA: i64 = 146_097;
    const FROM_MARCH_0000: i64 = 719_468;
    let shifted = i64::from(day) + FROM_MARCH_0000;
    let era = shifted.div_euclid(DAYS_IN_ERA);
    let of_era = shifted.rem_euclid(DAYS_IN_ERA);
    let year_of_era = (of_era - of_era / 1_460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    // From 1 January, 306 days after 1 March.
    era * 400 + year_of_era + i64::from(of_year >= 306)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-12-23.
    const TODAY: i32 = 20_810;

    fn shown(days: &[i32]) -> Vec<(u32, DayLabel)> {
        headers(days, TODAY)
            .into_iter()
            .map(|h| (h.before_row, h.label))
            .collect()
    }

    #[test]
    fn a_header_stands_first_and_where_the_day_changes() {
        assert_eq!(
            shown(&[TODAY - 2, TODAY - 2, TODAY - 1, TODAY, TODAY]),
            [
                (0, DayLabel::ThisYear),
                (2, DayLabel::Yesterday),
                (3, DayLabel::Today)
            ]
        );
        assert!(shown(&[]).is_empty());
    }

    /// Written yesterday, delivered between two of today's: every time shown still has its own day.
    #[test]
    fn a_late_message_gets_its_own_day() {
        assert_eq!(
            shown(&[TODAY, TODAY - 1, TODAY]),
            [
                (0, DayLabel::Today),
                (1, DayLabel::Yesterday),
                (2, DayLabel::Today)
            ]
        );
    }

    #[test]
    fn the_year_is_named_only_when_it_is_another() {
        let new_year = 20_454; // 2026-01-01
        assert_eq!(shown(&[new_year]), [(0, DayLabel::ThisYear)]);
        assert_eq!(shown(&[new_year - 1]), [(0, DayLabel::OtherYear)]);
        // On 1 January the day before is yesterday, whatever its year.
        assert_eq!(
            headers(&[new_year - 1], new_year)[0].label,
            DayLabel::Yesterday
        );
    }

    /// A sender's clock ahead of ours: a date, never "today" or "yesterday".
    #[test]
    fn a_day_ahead_is_a_date() {
        assert_eq!(shown(&[TODAY + 1]), [(0, DayLabel::ThisYear)]);
        assert_eq!(shown(&[TODAY + 9]), [(0, DayLabel::OtherYear)]);
        assert_eq!(shown(&[i32::MIN]).len(), 1);
        assert_eq!(headers(&[i32::MAX], i32::MIN).len(), 1);
    }

    #[test]
    fn years_turn_on_the_first_of_january() {
        for (first, y) in [
            (-1, 1969),
            (0, 1970),
            (10_956, 1999),
            (10_957, 2000),
            (11_016, 2000), // 29 February, the last day of an era
            (11_322, 2000), // 2000 is a leap year: its 366th day
            (11_323, 2001),
            (20_453, 2025),
            (20_454, 2026),
            (47_481, 2099),
            (47_482, 2100),
            (47_846, 2100), // 2100 is not
            (47_847, 2101),
        ] {
            assert_eq!(year(first), y, "day {first}");
        }
    }
}
