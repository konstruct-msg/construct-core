use crate::rule_state::network::veil_tickets;

pub use crate::rule_state::network::veil_tickets::{HeldFront, Ticket as FrontTicket};

/// Mirrored: UniFFI 0.30 takes no remote enum with fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrontAsk {
    By {
        address: String,
        ticket: FrontTicket,
    },
    Unnamed,
    NoneDue,
}

impl From<veil_tickets::Ask> for FrontAsk {
    fn from(ask: veil_tickets::Ask) -> Self {
        use veil_tickets::Ask as A;
        match ask {
            A::By { address, ticket } => Self::By { address, ticket },
            A::Unnamed => Self::Unnamed,
            A::NoneDue => Self::NoneDue,
        }
    }
}

pub fn next_front_ask(fronts: Vec<HeldFront>, now_s: i64) -> FrontAsk {
    veil_tickets::next_ask(&fronts, now_s).into()
}
