use std::sync::Mutex;

use crate::rule_state::sending::privacy_pass as rule;

/// How an issuance ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivacyPassOutcome {
    Issued { count: u32 },
    RateLimited,
    Disabled,
    Unauthenticated,
    Rejected,
    Transport,
}

impl From<PrivacyPassOutcome> for rule::Outcome {
    fn from(o: PrivacyPassOutcome) -> Self {
        match o {
            PrivacyPassOutcome::Issued { count } => Self::Issued(count),
            PrivacyPassOutcome::RateLimited => Self::RateLimited,
            PrivacyPassOutcome::Disabled => Self::Disabled,
            PrivacyPassOutcome::Unauthenticated => Self::Unauthenticated,
            PrivacyPassOutcome::Rejected => Self::Rejected,
            PrivacyPassOutcome::Transport => Self::Transport,
        }
    }
}

impl From<rule::Outcome> for PrivacyPassOutcome {
    fn from(o: rule::Outcome) -> Self {
        match o {
            rule::Outcome::Issued(count) => Self::Issued { count },
            rule::Outcome::RateLimited => Self::RateLimited,
            rule::Outcome::Disabled => Self::Disabled,
            rule::Outcome::Unauthenticated => Self::Unauthenticated,
            rule::Outcome::Rejected => Self::Rejected,
            rule::Outcome::Transport => Self::Transport,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivacyPassGate {
    Start,
    WaitForInFlight,
    BlockedByBackoff,
    BlockedByPacing,
    Banked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivacyPassBootstrap {
    Skip,
    ColdStart { batches: u32 },
    Bank,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivacyPassPayment {
    Credential,
    Token,
    Covered,
}

pub fn privacy_pass_outcome_of_status(status: Option<u32>, message: String) -> PrivacyPassOutcome {
    rule::outcome_of_status(status, &message).into()
}

pub fn privacy_pass_refusal_label(status: Option<u32>, message: String) -> Option<String> {
    rule::refusal_label(status, &message).map(str::to_owned)
}

pub fn privacy_pass_payment(
    has_credential: bool,
    unit_paid: bool,
    after_refusal: bool,
) -> PrivacyPassPayment {
    match rule::payment(has_credential, unit_paid, after_refusal) {
        rule::Payment::Credential => PrivacyPassPayment::Credential,
        rule::Payment::Token => PrivacyPassPayment::Token,
        rule::Payment::Covered => PrivacyPassPayment::Covered,
    }
}

pub fn privacy_pass_unit_covers(paid_at_ms: i64, now_ms: i64) -> bool {
    rule::unit_covers(paid_at_ms, now_ms)
}

pub fn privacy_pass_cold_fill_continues(before: u32, after: u32) -> bool {
    rule::cold_fill_continues(before, after)
}

pub fn privacy_pass_batch_size(balance: u32) -> u32 {
    rule::Issuance::batch_size(balance)
}

pub fn privacy_pass_token_wait_ms() -> i64 {
    rule::TOKEN_WAIT_MS
}

pub fn privacy_pass_bank() -> u32 {
    rule::BANK
}

/// The issuer as this device last heard from it. In memory only.
pub struct TokenIssuance {
    issuance: Mutex<rule::Issuance>,
}

impl Default for TokenIssuance {
    fn default() -> Self {
        Self::new()
    }
}

impl TokenIssuance {
    pub fn new() -> Self {
        Self {
            issuance: Mutex::new(rule::Issuance::default()),
        }
    }

    fn issuance(&self) -> std::sync::MutexGuard<'_, rule::Issuance> {
        self.issuance.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn gate(&self, balance: u32, now_ms: i64) -> PrivacyPassGate {
        match self.issuance().gate(balance, now_ms) {
            rule::Gate::Start => PrivacyPassGate::Start,
            rule::Gate::WaitForInFlight => PrivacyPassGate::WaitForInFlight,
            rule::Gate::BlockedByBackoff => PrivacyPassGate::BlockedByBackoff,
            rule::Gate::BlockedByPacing => PrivacyPassGate::BlockedByPacing,
            rule::Gate::Banked => PrivacyPassGate::Banked,
        }
    }

    /// `gate`, and when it says `Start`, the batch marked started in the same step: two callers
    /// cannot both start one.
    pub fn claim(&self, balance: u32, now_ms: i64) -> PrivacyPassGate {
        let mut issuance = self.issuance();
        let gate = issuance.gate(balance, now_ms);
        if gate == rule::Gate::Start {
            issuance.started();
        }
        drop(issuance);
        match gate {
            rule::Gate::Start => PrivacyPassGate::Start,
            rule::Gate::WaitForInFlight => PrivacyPassGate::WaitForInFlight,
            rule::Gate::BlockedByBackoff => PrivacyPassGate::BlockedByBackoff,
            rule::Gate::BlockedByPacing => PrivacyPassGate::BlockedByPacing,
            rule::Gate::Banked => PrivacyPassGate::Banked,
        }
    }

    pub fn bootstrap(&self, balance: u32, now_ms: i64) -> PrivacyPassBootstrap {
        match self.issuance().bootstrap(balance, now_ms) {
            rule::Bootstrap::Skip => PrivacyPassBootstrap::Skip,
            rule::Bootstrap::ColdStart { batches } => PrivacyPassBootstrap::ColdStart { batches },
            rule::Bootstrap::Bank => PrivacyPassBootstrap::Bank,
        }
    }

    pub fn cold_batch(&self) {
        self.issuance().cold_batch();
    }

    pub fn ended(&self, outcome: PrivacyPassOutcome, now_ms: i64) {
        self.issuance().ended(outcome.into(), now_ms);
    }

    pub fn force(&self) {
        self.issuance().force();
    }

    pub fn is_in_flight(&self) -> bool {
        self.issuance().is_in_flight()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mutations that redden it: `claim` does not mark the batch started; an arm of a conversion
    /// swapped.
    #[test]
    fn issuance_crosses_the_bridge_and_a_claim_starts_one_batch() {
        let issuance = TokenIssuance::new();
        assert_eq!(issuance.claim(0, 0), PrivacyPassGate::Start);
        assert_eq!(issuance.claim(0, 0), PrivacyPassGate::WaitForInFlight);
        assert!(issuance.is_in_flight());
        issuance.ended(PrivacyPassOutcome::RateLimited, 0);
        assert_eq!(issuance.gate(0, 1), PrivacyPassGate::BlockedByBackoff);
        assert_eq!(issuance.bootstrap(0, 1), PrivacyPassBootstrap::Skip);
        issuance.force();
        assert_eq!(
            issuance.bootstrap(0, 1),
            PrivacyPassBootstrap::ColdStart { batches: 6 }
        );
        issuance.cold_batch();
        issuance.ended(PrivacyPassOutcome::Issued { count: 20 }, 1);
        assert_eq!(issuance.gate(20, 2), PrivacyPassGate::BlockedByPacing);
        assert_eq!(issuance.gate(rule::BANK, 2), PrivacyPassGate::Banked);
        for o in [
            PrivacyPassOutcome::Issued { count: 3 },
            PrivacyPassOutcome::RateLimited,
            PrivacyPassOutcome::Disabled,
            PrivacyPassOutcome::Unauthenticated,
            PrivacyPassOutcome::Rejected,
            PrivacyPassOutcome::Transport,
        ] {
            assert_eq!(PrivacyPassOutcome::from(rule::Outcome::from(o)), o);
        }
        assert_eq!(
            privacy_pass_outcome_of_status(Some(8), String::new()),
            PrivacyPassOutcome::RateLimited
        );
        assert_eq!(
            privacy_pass_refusal_label(Some(9), "privacy_pass:double_spent".into()).as_deref(),
            Some("double_spent")
        );
        assert_eq!(
            privacy_pass_payment(false, true, false),
            PrivacyPassPayment::Covered
        );
        assert_eq!(
            privacy_pass_payment(true, false, false),
            PrivacyPassPayment::Credential
        );
        assert_eq!(
            privacy_pass_payment(true, false, true),
            PrivacyPassPayment::Token
        );
    }
}
