use std::sync::Mutex;

use crate::rule_state::account::device_join;

use crate::rules_bindings::SendFailureKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceJoinEnd {
    Rejected,
    Expired,
    SignInRefused,
    LetInUnreachable,
}

impl From<device_join::End> for DeviceJoinEnd {
    fn from(end: device_join::End) -> Self {
        match end {
            device_join::End::Rejected => Self::Rejected,
            device_join::End::Expired => Self::Expired,
            device_join::End::SignInRefused => Self::SignInRefused,
            device_join::End::LetInUnreachable => Self::LetInUnreachable,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceJoinStep {
    Wait { ms: i64 },
    Ask,
    SignIn,
    Ended { end: DeviceJoinEnd },
}

impl From<device_join::Step> for DeviceJoinStep {
    fn from(step: device_join::Step) -> Self {
        match step {
            device_join::Step::Wait(ms) => Self::Wait { ms },
            device_join::Step::Ask => Self::Ask,
            device_join::Step::SignIn => Self::SignIn,
            device_join::Step::Ended(end) => Self::Ended { end: end.into() },
        }
    }
}

/// The new device's wait in Flow B (`construct_rules::account::device_join`).
pub struct DeviceJoinWait {
    join: Mutex<device_join::Join>,
}

impl DeviceJoinWait {
    pub fn new(now_ms: i64) -> Self {
        Self {
            join: Mutex::new(device_join::Join::new(now_ms)),
        }
    }

    fn join(&self) -> std::sync::MutexGuard<'_, device_join::Join> {
        self.join.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn next(&self, now_ms: i64) -> DeviceJoinStep {
        self.join().next(now_ms).into()
    }

    pub fn on_status(&self, status: i32, now_ms: i64) {
        self.join().on_status(status, now_ms);
    }

    pub fn on_status_failed(&self, now_ms: i64) {
        self.join().on_status_failed(now_ms);
    }

    pub fn on_sign_in_failed(&self, failure: SendFailureKind, now_ms: i64) {
        self.join().on_sign_in_failed(failure.into(), now_ms);
    }
}
