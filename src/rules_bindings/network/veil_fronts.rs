use crate::rule_state::network::veil_fronts;

pub use crate::rule_state::network::veil_fronts::PinVerdict as FrontPinVerdict;

/// The pin kept for a front this device learned (`construct_rules::network::veil_fronts`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrontHeldPin {
    pub spki: String,
    pub disputed: bool,
}

impl FrontHeldPin {
    fn rule(&self) -> veil_fronts::HeldPin<'_> {
        veil_fronts::HeldPin {
            spki: &self.spki,
            disputed: self.disputed,
        }
    }
}

pub fn judge_front_pin(
    anchor: Option<String>,
    held: Option<FrontHeldPin>,
    offered: String,
    vouched: bool,
) -> FrontPinVerdict {
    veil_fronts::judge_pin(
        anchor.as_deref(),
        held.as_ref().map(FrontHeldPin::rule),
        &offered,
        vouched,
    )
}
