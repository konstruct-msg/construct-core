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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallHangupDisposition {
    End { release: Vec<String> },
    EndTakenElsewhere,
    DropDevice { remaining: Vec<String> },
    Ignore,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallGlare {
    KeepOurs,
    Yield,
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

pub fn call_on_answer(
    device: String,
    chosen: Option<String>,
    offered: Vec<String>,
) -> CallAnswerDisposition {
    match decisions::on_answer(&device, chosen.as_deref(), &offered) {
        decisions::AnswerDisposition::Accept { device, release } => {
            CallAnswerDisposition::Accept { device, release }
        }
        decisions::AnswerDisposition::ReleaseLate { device } => {
            CallAnswerDisposition::ReleaseLate { device }
        }
    }
}

pub fn call_on_hangup(
    device: String,
    reason: CallHangupReason,
    chosen: Option<String>,
    offered: Vec<String>,
) -> CallHangupDisposition {
    match decisions::on_hangup(&device, reason.into(), chosen.as_deref(), &offered) {
        decisions::HangupDisposition::End { release } => CallHangupDisposition::End { release },
        decisions::HangupDisposition::EndTakenElsewhere => CallHangupDisposition::EndTakenElsewhere,
        decisions::HangupDisposition::DropDevice { remaining } => {
            CallHangupDisposition::DropDevice { remaining }
        }
        decisions::HangupDisposition::Ignore => CallHangupDisposition::Ignore,
    }
}

pub fn call_local_hangup_reason(direction: CallDirection, still_ringing: bool) -> CallHangupReason {
    decisions::local_hangup_reason(direction.into(), still_ringing).into()
}

pub fn call_glare(my_user_id: String, peer_user_id: String) -> CallGlare {
    match decisions::glare(&my_user_id, &peer_user_id) {
        decisions::Glare::KeepOurs => CallGlare::KeepOurs,
        decisions::Glare::Yield => CallGlare::Yield,
    }
}

pub fn call_end_outcome(cause: CallEndCause, connected_seconds: Option<u32>) -> CallEndOutcome {
    decisions::outcome(cause.into(), connected_seconds).into()
}

pub fn call_outcome_wants_attention(outcome: CallEndOutcome) -> bool {
    decisions::Outcome::from(outcome).wants_attention()
}

pub fn call_history_status(
    direction: CallDirection,
    cause: CallEndCause,
    answered: bool,
) -> Option<CallHistoryStatus> {
    decisions::history_status(direction.into(), cause.into(), answered).map(Into::into)
}

pub fn call_duration_seconds(answered_at_ms: Option<i64>, ended_at_ms: i64) -> u32 {
    decisions::duration_seconds(answered_at_ms, ended_at_ms)
}

/// The call this device holds when an offer arrives (`decisions::HeldCall`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallHeldCall {
    pub same_call: bool,
    pub direction: CallDirection,
    pub with_offerer: bool,
    pub answered: bool,
    pub awaiting_offer_after_answer: bool,
}

impl From<CallHeldCall> for decisions::HeldCall {
    fn from(h: CallHeldCall) -> Self {
        Self {
            same_call: h.same_call,
            direction: h.direction.into(),
            with_offerer: h.with_offerer,
            answered: h.answered,
            awaiting_offer_after_answer: h.awaiting_offer_after_answer,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallOfferAction {
    IgnoreEnded,
    ResumeAnswer,
    HoldUntilAnswered,
    Renegotiate,
    Ring,
    KeepOurs,
    ReplaceOutgoing,
    Busy,
}

impl From<decisions::OfferAction> for CallOfferAction {
    fn from(a: decisions::OfferAction) -> Self {
        match a {
            decisions::OfferAction::IgnoreEnded => Self::IgnoreEnded,
            decisions::OfferAction::ResumeAnswer => Self::ResumeAnswer,
            decisions::OfferAction::HoldUntilAnswered => Self::HoldUntilAnswered,
            decisions::OfferAction::Renegotiate => Self::Renegotiate,
            decisions::OfferAction::Ring => Self::Ring,
            decisions::OfferAction::KeepOurs => Self::KeepOurs,
            decisions::OfferAction::ReplaceOutgoing => Self::ReplaceOutgoing,
            decisions::OfferAction::Busy => Self::Busy,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallStreamClosedAction {
    Reconnect,
    KeepOnMessagePath,
    EndCall,
}

impl From<decisions::StreamClosedAction> for CallStreamClosedAction {
    fn from(a: decisions::StreamClosedAction) -> Self {
        match a {
            decisions::StreamClosedAction::Reconnect => Self::Reconnect,
            decisions::StreamClosedAction::KeepOnMessagePath => Self::KeepOnMessagePath,
            decisions::StreamClosedAction::EndCall => Self::EndCall,
        }
    }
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

pub fn call_on_offer(
    recently_ended: bool,
    held: Option<CallHeldCall>,
    my_user_id: String,
    offerer_user_id: String,
) -> CallOfferAction {
    decisions::on_offer(
        recently_ended,
        held.map(Into::into),
        &my_user_id,
        &offerer_user_id,
    )
    .into()
}

pub fn call_on_stream_closed(
    can_reconnect: bool,
    media_connected: bool,
    awaiting_offer_after_answer: bool,
) -> CallStreamClosedAction {
    decisions::on_stream_closed(can_reconnect, media_connected, awaiting_offer_after_answer).into()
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
