use crate::rule_state::chat::days;

// Plain records and a plain enum: they cross as they are.
pub use crate::rule_state::chat::days::{
    DayHeader as TranscriptDayHeader, DayLabel as TranscriptDayLabel,
};

pub fn transcript_day_headers(days: Vec<i32>, today: i32) -> Vec<TranscriptDayHeader> {
    days::headers(&days, today)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exported_headers_name_the_row_and_the_day() {
        assert_eq!(
            transcript_day_headers(vec![9, 10, 10], 10),
            [
                TranscriptDayHeader {
                    before_row: 0,
                    label: TranscriptDayLabel::Yesterday
                },
                TranscriptDayHeader {
                    before_row: 1,
                    label: TranscriptDayLabel::Today
                },
            ]
        );
    }
}
