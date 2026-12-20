use crate::rule_state::network::veil_race;

pub use crate::rule_state::network::veil_race::{
    Candidate as FrontCandidate, Dial as FrontDial, End as FrontDialEnd, Standing as FrontStanding,
    Way as FrontDialWay,
};

/// Mirrored: UniFFI 0.30 takes no remote enum with fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NextFrontDial {
    Native { address: String, timeout_ms: u32 },
    Fallback { address: String },
    Wait { until_ms: Option<i64> },
    AllFailed,
}

impl From<veil_race::Next> for NextFrontDial {
    fn from(next: veil_race::Next) -> Self {
        use veil_race::Next as N;
        match next {
            N::Native {
                address,
                timeout_ms,
            } => Self::Native {
                address,
                timeout_ms,
            },
            N::Fallback { address } => Self::Fallback { address },
            N::Wait { until_ms } => Self::Wait { until_ms },
            N::AllFailed => Self::AllFailed,
        }
    }
}

/// What a start of VEIL showed of one front.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrontResult {
    pub address: String,
    pub standing: FrontStanding,
}

pub fn front_dial_order(fronts: Vec<FrontCandidate>) -> Vec<String> {
    veil_race::dial_order(&fronts)
}

pub fn next_front_dial(order: Vec<String>, dials: Vec<FrontDial>, now_ms: i64) -> NextFrontDial {
    veil_race::next_dial(&order, &dials, now_ms).into()
}

pub fn front_dial_results(
    dials: Vec<FrontDial>,
    won: Option<String>,
    now_ms: i64,
) -> Vec<FrontResult> {
    veil_race::results(&dials, won.as_deref(), now_ms)
        .into_iter()
        .map(|(address, standing)| FrontResult { address, standing })
        .collect()
}
