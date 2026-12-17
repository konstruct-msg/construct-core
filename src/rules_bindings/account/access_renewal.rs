use std::sync::Mutex;

use crate::rule_state::account::access_renewal;

/// A failed call, as a platform reports it to `access_after_call_failure`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessCallFailure {
    pub status: Option<u32>,
    pub carried_token: bool,
    pub is_sign_in: bool,
    pub retried: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessAfterCallFailure {
    Return,
    RenewThenRetry,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessRenewalAsk {
    AlreadyReplaced,
    Start,
    Join,
    Hold,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessSignInOutcome {
    Renewed { expires_at: i64 },
    Erased,
    Failed,
}

impl From<AccessSignInOutcome> for access_renewal::SignInOutcome {
    fn from(outcome: AccessSignInOutcome) -> Self {
        match outcome {
            AccessSignInOutcome::Renewed { expires_at } => Self::Renewed { expires_at },
            AccessSignInOutcome::Erased => Self::Erased,
            AccessSignInOutcome::Failed => Self::Failed,
        }
    }
}

pub fn access_renew_in_secs(expires_at: Option<i64>, now: i64) -> u64 {
    access_renewal::renew_in_secs(expires_at, now)
}

pub fn access_timer_is_for_held_token(timer_expires_at: i64, held_expires_at: Option<i64>) -> bool {
    access_renewal::timer_is_for_held_token(timer_expires_at, held_expires_at)
}

pub fn access_retry_secs() -> i64 {
    access_renewal::RETRY_SECS
}

pub fn access_after_call_failure(failure: AccessCallFailure) -> AccessAfterCallFailure {
    let failure = access_renewal::CallFailure {
        status: failure.status,
        carried_token: failure.carried_token,
        is_sign_in: failure.is_sign_in,
        retried: failure.retried,
    };
    match access_renewal::after_call_failure(failure) {
        access_renewal::AfterCallFailure::Return => AccessAfterCallFailure::Return,
        access_renewal::AfterCallFailure::RenewThenRetry => AccessAfterCallFailure::RenewThenRetry,
    }
}

pub fn access_next_renewal_in_secs(outcome: AccessSignInOutcome, now: i64) -> Option<u64> {
    access_renewal::next_renewal_in_secs(outcome.into(), now)
}

/// One device-key sign-in at a time, at most one a minute on a route
/// (`construct_rules::account::access_renewal`). In memory only.
#[derive(Default)]
pub struct AccessRenewal {
    renewal: Mutex<access_renewal::Renewal>,
}

impl AccessRenewal {
    pub fn new() -> Self {
        Self::default()
    }

    fn renewal(&self) -> std::sync::MutexGuard<'_, access_renewal::Renewal> {
        self.renewal.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn ask(&self, held_is_the_refused: bool, now_ms: i64, route: u64) -> AccessRenewalAsk {
        match self.renewal().ask(held_is_the_refused, now_ms, route) {
            access_renewal::Ask::AlreadyReplaced => AccessRenewalAsk::AlreadyReplaced,
            access_renewal::Ask::Start => AccessRenewalAsk::Start,
            access_renewal::Ask::Join => AccessRenewalAsk::Join,
            access_renewal::Ask::Hold => AccessRenewalAsk::Hold,
        }
    }

    pub fn landed(&self) {
        self.renewal().landed();
    }

    pub fn is_running(&self) -> bool {
        self.renewal().is_running()
    }
}
