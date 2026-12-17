use crate::rule_state::calls::decisions;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallDirection {
    Incoming,
    Outgoing,
}

impl From<CallDirection> for decisions::Direction {
    fn from(d: CallDirection) -> Self {
        match d {
            CallDirection::Incoming => Self::Incoming,
            CallDirection::Outgoing => Self::Outgoing,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallHangupReason {
    Unspecified,
    Normal,
    Busy,
    Declined,
    Timeout,
    ConnectionFailed,
    AcceptedElsewhere,
}

impl From<CallHangupReason> for decisions::HangupReason {
    fn from(r: CallHangupReason) -> Self {
        match r {
            CallHangupReason::Unspecified => Self::Unspecified,
            CallHangupReason::Normal => Self::Normal,
            CallHangupReason::Busy => Self::Busy,
            CallHangupReason::Declined => Self::Declined,
            CallHangupReason::Timeout => Self::Timeout,
            CallHangupReason::ConnectionFailed => Self::ConnectionFailed,
            CallHangupReason::AcceptedElsewhere => Self::AcceptedElsewhere,
        }
    }
}

impl From<decisions::HangupReason> for CallHangupReason {
    fn from(r: decisions::HangupReason) -> Self {
        match r {
            decisions::HangupReason::Unspecified => Self::Unspecified,
            decisions::HangupReason::Normal => Self::Normal,
            decisions::HangupReason::Busy => Self::Busy,
            decisions::HangupReason::Declined => Self::Declined,
            decisions::HangupReason::Timeout => Self::Timeout,
            decisions::HangupReason::ConnectionFailed => Self::ConnectionFailed,
            decisions::HangupReason::AcceptedElsewhere => Self::AcceptedElsewhere,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallSignalError {
    Unspecified,
    CalleeOffline,
    CalleeBusy,
    RateLimited,
    Unauthorized,
    CallExpired,
}

impl From<CallSignalError> for decisions::SignalError {
    fn from(e: CallSignalError) -> Self {
        match e {
            CallSignalError::Unspecified => Self::Unspecified,
            CallSignalError::CalleeOffline => Self::CalleeOffline,
            CallSignalError::CalleeBusy => Self::CalleeBusy,
            CallSignalError::RateLimited => Self::RateLimited,
            CallSignalError::Unauthorized => Self::Unauthorized,
            CallSignalError::CallExpired => Self::CallExpired,
        }
    }
}

impl From<decisions::SignalError> for CallSignalError {
    fn from(e: decisions::SignalError) -> Self {
        match e {
            decisions::SignalError::Unspecified => Self::Unspecified,
            decisions::SignalError::CalleeOffline => Self::CalleeOffline,
            decisions::SignalError::CalleeBusy => Self::CalleeBusy,
            decisions::SignalError::RateLimited => Self::RateLimited,
            decisions::SignalError::Unauthorized => Self::Unauthorized,
            decisions::SignalError::CallExpired => Self::CallExpired,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallEndCause {
    Hangup { reason: CallHangupReason },
    ServerError { error: CallSignalError },
    Local,
}

impl From<CallEndCause> for decisions::EndReason {
    fn from(c: CallEndCause) -> Self {
        match c {
            CallEndCause::Hangup { reason } => Self::Hangup(reason.into()),
            CallEndCause::ServerError { error } => Self::Error(error.into()),
            CallEndCause::Local => Self::Local,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallEndOutcome {
    Ended { connected_seconds: Option<u32> },
    Declined,
    Busy,
    NoAnswer,
    Failed,
}

impl From<decisions::Outcome> for CallEndOutcome {
    fn from(o: decisions::Outcome) -> Self {
        match o {
            decisions::Outcome::Ended { connected_seconds } => Self::Ended { connected_seconds },
            decisions::Outcome::Declined => Self::Declined,
            decisions::Outcome::Busy => Self::Busy,
            decisions::Outcome::NoAnswer => Self::NoAnswer,
            decisions::Outcome::Failed => Self::Failed,
        }
    }
}

impl From<CallEndOutcome> for decisions::Outcome {
    fn from(o: CallEndOutcome) -> Self {
        match o {
            CallEndOutcome::Ended { connected_seconds } => Self::Ended { connected_seconds },
            CallEndOutcome::Declined => Self::Declined,
            CallEndOutcome::Busy => Self::Busy,
            CallEndOutcome::NoAnswer => Self::NoAnswer,
            CallEndOutcome::Failed => Self::Failed,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallHistoryStatus {
    Completed,
    Missed,
    Declined,
    Failed,
}

impl From<decisions::HistoryStatus> for CallHistoryStatus {
    fn from(s: decisions::HistoryStatus) -> Self {
        match s {
            decisions::HistoryStatus::Completed => Self::Completed,
            decisions::HistoryStatus::Missed => Self::Missed,
            decisions::HistoryStatus::Declined => Self::Declined,
            decisions::HistoryStatus::Failed => Self::Failed,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallAnswerDisposition {
    Accept {
        device: String,
        release: Vec<String>,
    },
    ReleaseLate {
        device: String,
    },
}

pub fn call_hangup_reason_from_wire(value: i32) -> CallHangupReason {
    decisions::HangupReason::from_wire(value).into()
}

pub fn call_hangup_reason_wire(reason: CallHangupReason) -> i32 {
    decisions::HangupReason::from(reason).wire()
}

pub fn call_signal_error_from_wire(value: i32) -> CallSignalError {
    decisions::SignalError::from_wire(value).into()
}

pub fn call_signal_targets(
    chosen: Option<String>,
    offered: Vec<String>,
    pinned: Option<String>,
) -> Vec<String> {
    decisions::targets(chosen.as_deref(), &offered, pinned.as_deref())
}

pub fn call_offer_devices(
    planned: Vec<String>,
    with_session: Vec<String>,
    pinned: Option<String>,
) -> Vec<String> {
    decisions::offer_devices(&planned, &with_session, pinned.as_deref())
}

pub fn call_admits(device: String, chosen: Option<String>) -> bool {
    decisions::admits(&device, chosen.as_deref())
}

pub fn call_end_outcome(cause: CallEndCause, connected_seconds: Option<u32>) -> CallEndOutcome {
    decisions::outcome(cause.into(), connected_seconds).into()
}

pub fn call_outcome_wants_attention(outcome: CallEndOutcome) -> bool {
    decisions::Outcome::from(outcome).wants_attention()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallHangupSide {
    Local,
    Remote,
}

impl From<CallHangupSide> for decisions::HangupSide {
    fn from(s: CallHangupSide) -> Self {
        match s {
            CallHangupSide::Local => Self::Local,
            CallHangupSide::Remote => Self::Remote,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallHangupRoute {
    pub e2ee: bool,
    pub stream: bool,
}

pub fn call_hangup_route(side: CallHangupSide, reason: CallHangupReason) -> CallHangupRoute {
    let route = decisions::hangup_route(side.into(), reason.into());
    CallHangupRoute {
        e2ee: route.e2ee,
        stream: route.stream,
    }
}

impl From<decisions::Direction> for CallDirection {
    fn from(d: decisions::Direction) -> Self {
        match d {
            decisions::Direction::Incoming => Self::Incoming,
            decisions::Direction::Outgoing => Self::Outgoing,
        }
    }
}

impl From<decisions::EndReason> for CallEndCause {
    fn from(r: decisions::EndReason) -> Self {
        match r {
            decisions::EndReason::Hangup(reason) => Self::Hangup {
                reason: reason.into(),
            },
            decisions::EndReason::Error(error) => Self::ServerError {
                error: error.into(),
            },
            decisions::EndReason::Local => Self::Local,
        }
    }
}

impl From<decisions::HangupRoute> for CallHangupRoute {
    fn from(r: decisions::HangupRoute) -> Self {
        Self {
            e2ee: r.e2ee,
            stream: r.stream,
        }
    }
}
