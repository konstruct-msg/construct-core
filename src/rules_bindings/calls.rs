use crate::rule_state::calls;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallDirection {
    Incoming,
    Outgoing,
}

impl From<CallDirection> for calls::Direction {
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

impl From<CallHangupReason> for calls::HangupReason {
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

impl From<calls::HangupReason> for CallHangupReason {
    fn from(r: calls::HangupReason) -> Self {
        match r {
            calls::HangupReason::Unspecified => Self::Unspecified,
            calls::HangupReason::Normal => Self::Normal,
            calls::HangupReason::Busy => Self::Busy,
            calls::HangupReason::Declined => Self::Declined,
            calls::HangupReason::Timeout => Self::Timeout,
            calls::HangupReason::ConnectionFailed => Self::ConnectionFailed,
            calls::HangupReason::AcceptedElsewhere => Self::AcceptedElsewhere,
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

impl From<CallSignalError> for calls::SignalError {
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

impl From<calls::SignalError> for CallSignalError {
    fn from(e: calls::SignalError) -> Self {
        match e {
            calls::SignalError::Unspecified => Self::Unspecified,
            calls::SignalError::CalleeOffline => Self::CalleeOffline,
            calls::SignalError::CalleeBusy => Self::CalleeBusy,
            calls::SignalError::RateLimited => Self::RateLimited,
            calls::SignalError::Unauthorized => Self::Unauthorized,
            calls::SignalError::CallExpired => Self::CallExpired,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallEndCause {
    Hangup { reason: CallHangupReason },
    ServerError { error: CallSignalError },
    Local,
}

impl From<CallEndCause> for calls::EndReason {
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

impl From<calls::Outcome> for CallEndOutcome {
    fn from(o: calls::Outcome) -> Self {
        match o {
            calls::Outcome::Ended { connected_seconds } => Self::Ended { connected_seconds },
            calls::Outcome::Declined => Self::Declined,
            calls::Outcome::Busy => Self::Busy,
            calls::Outcome::NoAnswer => Self::NoAnswer,
            calls::Outcome::Failed => Self::Failed,
        }
    }
}

impl From<CallEndOutcome> for calls::Outcome {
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

impl From<calls::HistoryStatus> for CallHistoryStatus {
    fn from(s: calls::HistoryStatus) -> Self {
        match s {
            calls::HistoryStatus::Completed => Self::Completed,
            calls::HistoryStatus::Missed => Self::Missed,
            calls::HistoryStatus::Declined => Self::Declined,
            calls::HistoryStatus::Failed => Self::Failed,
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
    calls::HangupReason::from_wire(value).into()
}

pub fn call_hangup_reason_wire(reason: CallHangupReason) -> i32 {
    calls::HangupReason::from(reason).wire()
}

pub fn call_signal_error_from_wire(value: i32) -> CallSignalError {
    calls::SignalError::from_wire(value).into()
}

pub fn call_signal_targets(
    chosen: Option<String>,
    offered: Vec<String>,
    pinned: Option<String>,
) -> Vec<String> {
    calls::targets(chosen.as_deref(), &offered, pinned.as_deref())
}

pub fn call_offer_devices(
    planned: Vec<String>,
    with_session: Vec<String>,
    pinned: Option<String>,
) -> Vec<String> {
    calls::offer_devices(&planned, &with_session, pinned.as_deref())
}

pub fn call_admits(device: String, chosen: Option<String>) -> bool {
    calls::admits(&device, chosen.as_deref())
}

pub fn call_on_answer(
    device: String,
    chosen: Option<String>,
    offered: Vec<String>,
) -> CallAnswerDisposition {
    match calls::on_answer(&device, chosen.as_deref(), &offered) {
        calls::AnswerDisposition::Accept { device, release } => {
            CallAnswerDisposition::Accept { device, release }
        }
        calls::AnswerDisposition::ReleaseLate { device } => {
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
    match calls::on_hangup(&device, reason.into(), chosen.as_deref(), &offered) {
        calls::HangupDisposition::End { release } => CallHangupDisposition::End { release },
        calls::HangupDisposition::EndTakenElsewhere => CallHangupDisposition::EndTakenElsewhere,
        calls::HangupDisposition::DropDevice { remaining } => {
            CallHangupDisposition::DropDevice { remaining }
        }
        calls::HangupDisposition::Ignore => CallHangupDisposition::Ignore,
    }
}

pub fn call_local_hangup_reason(direction: CallDirection, still_ringing: bool) -> CallHangupReason {
    calls::local_hangup_reason(direction.into(), still_ringing).into()
}

pub fn call_glare(my_user_id: String, peer_user_id: String) -> CallGlare {
    match calls::glare(&my_user_id, &peer_user_id) {
        calls::Glare::KeepOurs => CallGlare::KeepOurs,
        calls::Glare::Yield => CallGlare::Yield,
    }
}

pub fn call_end_outcome(cause: CallEndCause, connected_seconds: Option<u32>) -> CallEndOutcome {
    calls::outcome(cause.into(), connected_seconds).into()
}

pub fn call_outcome_wants_attention(outcome: CallEndOutcome) -> bool {
    calls::Outcome::from(outcome).wants_attention()
}

pub fn call_history_status(
    direction: CallDirection,
    cause: CallEndCause,
    answered: bool,
) -> Option<CallHistoryStatus> {
    calls::history_status(direction.into(), cause.into(), answered).map(Into::into)
}

pub fn call_duration_seconds(answered_at_ms: Option<i64>, ended_at_ms: i64) -> u32 {
    calls::duration_seconds(answered_at_ms, ended_at_ms)
}

/// The call this device holds when an offer arrives (`calls::HeldCall`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallHeldCall {
    pub same_call: bool,
    pub direction: CallDirection,
    pub with_offerer: bool,
    pub answered: bool,
    pub awaiting_offer_after_answer: bool,
}

impl From<CallHeldCall> for calls::HeldCall {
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

impl From<calls::OfferAction> for CallOfferAction {
    fn from(a: calls::OfferAction) -> Self {
        match a {
            calls::OfferAction::IgnoreEnded => Self::IgnoreEnded,
            calls::OfferAction::ResumeAnswer => Self::ResumeAnswer,
            calls::OfferAction::HoldUntilAnswered => Self::HoldUntilAnswered,
            calls::OfferAction::Renegotiate => Self::Renegotiate,
            calls::OfferAction::Ring => Self::Ring,
            calls::OfferAction::KeepOurs => Self::KeepOurs,
            calls::OfferAction::ReplaceOutgoing => Self::ReplaceOutgoing,
            calls::OfferAction::Busy => Self::Busy,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallStreamClosedAction {
    Reconnect,
    KeepOnMessagePath,
    EndCall,
}

impl From<calls::StreamClosedAction> for CallStreamClosedAction {
    fn from(a: calls::StreamClosedAction) -> Self {
        match a {
            calls::StreamClosedAction::Reconnect => Self::Reconnect,
            calls::StreamClosedAction::KeepOnMessagePath => Self::KeepOnMessagePath,
            calls::StreamClosedAction::EndCall => Self::EndCall,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallHangupSide {
    Local,
    Remote,
}

impl From<CallHangupSide> for calls::HangupSide {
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
    calls::on_offer(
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
    calls::on_stream_closed(can_reconnect, media_connected, awaiting_offer_after_answer).into()
}

pub fn call_hangup_route(side: CallHangupSide, reason: CallHangupReason) -> CallHangupRoute {
    let route = calls::hangup_route(side.into(), reason.into());
    CallHangupRoute {
        e2ee: route.e2ee,
        stream: route.stream,
    }
}

impl From<calls::Direction> for CallDirection {
    fn from(d: calls::Direction) -> Self {
        match d {
            calls::Direction::Incoming => Self::Incoming,
            calls::Direction::Outgoing => Self::Outgoing,
        }
    }
}

impl From<calls::EndReason> for CallEndCause {
    fn from(r: calls::EndReason) -> Self {
        match r {
            calls::EndReason::Hangup(reason) => Self::Hangup {
                reason: reason.into(),
            },
            calls::EndReason::Error(error) => Self::ServerError {
                error: error.into(),
            },
            calls::EndReason::Local => Self::Local,
        }
    }
}

impl From<calls::HangupRoute> for CallHangupRoute {
    fn from(r: calls::HangupRoute) -> Self {
        Self {
            e2ee: r.e2ee,
            stream: r.stream,
        }
    }
}
