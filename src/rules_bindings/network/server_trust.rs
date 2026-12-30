use crate::rule_state::network::server_trust;

pub use crate::rule_state::network::server_trust::TrustNeed as ServerTrustNeed;

pub fn server_trust_ask_due(need: ServerTrustNeed, answered_at_s: Option<i64>, now_s: i64) -> bool {
    server_trust::ask_due(need, answered_at_s, now_s)
}
