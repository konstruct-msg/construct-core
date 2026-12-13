use std::sync::Mutex;

use crate::rule_state::{call_machine, calls};

use super::calls::{
    CallAnswerDisposition, CallDirection, CallEndCause, CallEndOutcome, CallHangupReason,
    CallHangupRoute, CallHistoryStatus, CallSignalError,
};

/// The timings the call machine keeps (`call_machine::timing`), for a platform's logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallTimings {
    pub unanswered_ms: i64,
    pub offer_wait_ms: i64,
    pub ice_restart_grace_ms: i64,
    pub max_ice_restarts: u32,
    pub max_stream_retries: u32,
    pub max_post_media_reconnects: u32,
    pub ended_memory_ms: i64,
}

/// The TURN urls a call relays through; None: the call is not placed (`calls::relay_urls`).
pub fn call_relay_urls(turn_urls: Vec<String>, veil_on: bool) -> Option<Vec<String>> {
    calls::relay_urls(&turn_urls, veil_on)
}

pub fn call_timings() -> CallTimings {
    use call_machine::timing as t;
    CallTimings {
        unanswered_ms: t::UNANSWERED_MS,
        offer_wait_ms: t::OFFER_WAIT_MS,
        ice_restart_grace_ms: t::ICE_RESTART_GRACE_MS,
        max_ice_restarts: t::MAX_ICE_RESTARTS,
        max_stream_retries: t::MAX_STREAM_RETRIES,
        max_post_media_reconnects: t::MAX_POST_MEDIA_RECONNECTS,
        ended_memory_ms: t::ENDED_MEMORY_MS,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallMachinePhase {
    Incoming,
    Dialing,
    Ringing,
    Connecting,
    Active,
}

impl From<call_machine::Phase> for CallMachinePhase {
    fn from(p: call_machine::Phase) -> Self {
        match p {
            call_machine::Phase::Incoming => Self::Incoming,
            call_machine::Phase::Dialing => Self::Dialing,
            call_machine::Phase::Ringing => Self::Ringing,
            call_machine::Phase::Connecting => Self::Connecting,
            call_machine::Phase::Active => Self::Active,
        }
    }
}

/// The call in progress, as the machine holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallSnapshot {
    pub call_id: String,
    pub peer_user_id: String,
    pub direction: CallDirection,
    pub phase: CallMachinePhase,
    pub chosen: Option<String>,
    pub offered: Vec<String>,
    /// Who a signal of ours goes to now (`Call::targets`); empty: the pinned device.
    pub targets: Vec<String>,
    pub started_at_ms: i64,
    pub answered_at_ms: Option<i64>,
    pub holds_offer: bool,
    pub awaiting_offer_after_answer: bool,
    pub media_connected: bool,
    pub reconnecting: bool,
}

impl From<&call_machine::Call> for CallSnapshot {
    fn from(c: &call_machine::Call) -> Self {
        Self {
            call_id: c.call_id.clone(),
            peer_user_id: c.peer_user_id.clone(),
            direction: c.direction.into(),
            phase: c.phase.into(),
            chosen: c.chosen.clone(),
            offered: c.offered.clone(),
            targets: c.targets(),
            started_at_ms: c.started_at_ms,
            answered_at_ms: c.answered_at_ms,
            holds_offer: c.holds_offer,
            awaiting_offer_after_answer: c.awaiting_offer_after_answer,
            media_connected: c.media_connected,
            reconnecting: c.reconnecting,
        }
    }
}

/// A call that ended: its screen and its history row (`call_machine::Ended`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallEnded {
    pub call_id: String,
    pub peer_user_id: String,
    pub direction: CallDirection,
    pub cause: CallEndCause,
    pub outcome: CallEndOutcome,
    /// None: no row (taken on another of our devices).
    pub history: Option<CallHistoryStatus>,
    pub started_at_ms: i64,
    pub duration_seconds: u32,
}

impl From<call_machine::Ended> for CallEnded {
    fn from(e: call_machine::Ended) -> Self {
        Self {
            call_id: e.call_id,
            peer_user_id: e.peer_user_id,
            direction: e.direction.into(),
            cause: e.reason.into(),
            outcome: e.outcome.into(),
            history: e.history.map(Into::into),
            started_at_ms: e.started_at_ms,
            duration_seconds: e.duration_seconds,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallDialAction {
    Start,
    AnswerInstead,
    Busy,
}

impl From<call_machine::DialAction> for CallDialAction {
    fn from(a: call_machine::DialAction) -> Self {
        match a {
            call_machine::DialAction::Start => Self::Start,
            call_machine::DialAction::AnswerInstead => Self::AnswerInstead,
            call_machine::DialAction::Busy => Self::Busy,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallPushAction {
    Begin,
    AlreadyTracking,
    DeferToGlare,
    DeclineBusy,
}

impl From<call_machine::PushAction> for CallPushAction {
    fn from(a: call_machine::PushAction) -> Self {
        match a {
            call_machine::PushAction::Begin => Self::Begin,
            call_machine::PushAction::AlreadyTracking => Self::AlreadyTracking,
            call_machine::PushAction::DeferToGlare => Self::DeferToGlare,
            call_machine::PushAction::DeclineBusy => Self::DeclineBusy,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallOfferStep {
    Ignore,
    Ring,
    ReplaceOutgoing { replaced: String },
    KeepOurs,
    Busy,
    Hold,
    ResumeAnswer,
    Renegotiate,
    Fail { failure: CallFailure },
}

impl From<call_machine::OfferStep> for CallOfferStep {
    fn from(s: call_machine::OfferStep) -> Self {
        use call_machine::OfferStep as S;
        match s {
            S::Ignore => Self::Ignore,
            S::Ring => Self::Ring,
            S::ReplaceOutgoing { replaced } => Self::ReplaceOutgoing { replaced },
            S::KeepOurs => Self::KeepOurs,
            S::Busy => Self::Busy,
            S::Hold => Self::Hold,
            S::ResumeAnswer => Self::ResumeAnswer,
            S::Renegotiate => Self::Renegotiate,
            S::Fail(failure) => Self::Fail {
                failure: failure.into(),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallAcceptStep {
    ApplyOffer,
    WaitForOffer,
    Ignore,
}

impl From<call_machine::AcceptStep> for CallAcceptStep {
    fn from(s: call_machine::AcceptStep) -> Self {
        match s {
            call_machine::AcceptStep::ApplyOffer => Self::ApplyOffer,
            call_machine::AcceptStep::WaitForOffer => Self::WaitForOffer,
            call_machine::AcceptStep::Ignore => Self::Ignore,
        }
    }
}

/// A hangup of ours (`call_machine::Hangup`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallLocalHangup {
    pub reason: CallHangupReason,
    pub targets: Vec<String>,
    pub route: CallHangupRoute,
    pub ended: CallEnded,
}

impl From<call_machine::Hangup> for CallLocalHangup {
    fn from(h: call_machine::Hangup) -> Self {
        Self {
            reason: h.reason.into(),
            targets: h.targets,
            route: h.route.into(),
            ended: h.ended.into(),
        }
    }
}

/// A failure of ours (`call_machine::Failure`): the end, and the hangup that tells the peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallFailure {
    pub ended: CallEnded,
    /// None: nothing goes out (their call, still ringing here).
    pub hangup: Option<CallFailureHangup>,
}

/// The hangup a failure sends (`call_machine::FailureHangup`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallFailureHangup {
    pub reason: CallHangupReason,
    pub targets: Vec<String>,
    pub route: CallHangupRoute,
}

impl From<call_machine::Failure> for CallFailure {
    fn from(f: call_machine::Failure) -> Self {
        Self {
            ended: f.ended.into(),
            hangup: f.hangup.map(|h| CallFailureHangup {
                reason: h.reason.into(),
                targets: h.targets,
                route: h.route.into(),
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallRemoteHangupStep {
    Ignore,
    DropDevice {
        remaining: Vec<String>,
    },
    End {
        release: Vec<String>,
        reason: CallHangupReason,
        route: CallHangupRoute,
        ended: CallEnded,
    },
}

impl From<call_machine::RemoteHangupStep> for CallRemoteHangupStep {
    fn from(s: call_machine::RemoteHangupStep) -> Self {
        use call_machine::RemoteHangupStep as S;
        match s {
            S::Ignore => Self::Ignore,
            S::DropDevice { remaining } => Self::DropDevice { remaining },
            S::End {
                release,
                reason,
                route,
                ended,
            } => Self::End {
                release,
                reason: reason.into(),
                route: route.into(),
                ended: ended.into(),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallStreamStep {
    Reconnect,
    KeepOnMessagePath,
    End { failure: CallFailure },
}

impl From<call_machine::StreamStep> for CallStreamStep {
    fn from(s: call_machine::StreamStep) -> Self {
        match s {
            call_machine::StreamStep::Reconnect => Self::Reconnect,
            call_machine::StreamStep::KeepOnMessagePath => Self::KeepOnMessagePath,
            call_machine::StreamStep::End(failure) => Self::End {
                failure: failure.into(),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallIceStep {
    Schedule,
    CalleeWaits,
    Skip,
}

impl From<call_machine::IceStep> for CallIceStep {
    fn from(s: call_machine::IceStep) -> Self {
        match s {
            call_machine::IceStep::Schedule => Self::Schedule,
            call_machine::IceStep::CalleeWaits => Self::CalleeWaits,
            call_machine::IceStep::Skip => Self::Skip,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallDue {
    Unanswered { hangup: CallLocalHangup },
    NoOffer { failure: CallFailure },
    RestartIce,
}

impl From<call_machine::Due> for CallDue {
    fn from(d: call_machine::Due) -> Self {
        match d {
            call_machine::Due::Unanswered(hangup) => Self::Unanswered {
                hangup: hangup.into(),
            },
            call_machine::Due::NoOffer(failure) => Self::NoOffer {
                failure: failure.into(),
            },
            call_machine::Due::RestartIce => Self::RestartIce,
        }
    }
}

/// The call this device is in (`construct_rules::call_machine`). One per app; it is not kept:
/// a call does not outlive the process.
pub struct CallMachine {
    calls: Mutex<call_machine::Calls>,
}

impl Default for CallMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl CallMachine {
    pub fn new() -> Self {
        Self {
            calls: Mutex::new(call_machine::Calls::new()),
        }
    }

    fn calls(&self) -> std::sync::MutexGuard<'_, call_machine::Calls> {
        self.calls.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn active(&self) -> Option<CallSnapshot> {
        self.calls().active().map(Into::into)
    }

    pub fn recently_ended(&self, call_id: String, now_ms: i64) -> bool {
        self.calls().recently_ended(&call_id, now_ms)
    }

    pub fn dial(&self, call_id: String, peer_user_id: String, now_ms: i64) -> CallDialAction {
        self.calls().dial(&call_id, &peer_user_id, now_ms).into()
    }

    pub fn offer_sent(&self, devices: Vec<String>) {
        self.calls().offer_sent(devices)
    }

    pub fn push(&self, call_id: String, peer_user_id: String, now_ms: i64) -> CallPushAction {
        self.calls().push(&call_id, &peer_user_id, now_ms).into()
    }

    pub fn offer(
        &self,
        call_id: String,
        peer_user_id: String,
        device: String,
        usable: bool,
        my_user_id: String,
        now_ms: i64,
    ) -> CallOfferStep {
        self.calls()
            .offer(
                &call_id,
                &peer_user_id,
                &device,
                usable,
                &my_user_id,
                now_ms,
            )
            .into()
    }

    pub fn accept(&self, now_ms: i64) -> CallAcceptStep {
        self.calls().accept(now_ms).into()
    }

    pub fn answered(&self, now_ms: i64) {
        self.calls().answered(now_ms)
    }

    pub fn ringing(&self) -> bool {
        self.calls().ringing()
    }

    pub fn answer_from(&self, call_id: String, device: String) -> Option<CallAnswerDisposition> {
        self.calls()
            .answer_from(&call_id, &device)
            .map(|d| match d {
                calls::AnswerDisposition::Accept { device, release } => {
                    CallAnswerDisposition::Accept { device, release }
                }
                calls::AnswerDisposition::ReleaseLate { device } => {
                    CallAnswerDisposition::ReleaseLate { device }
                }
            })
    }

    pub fn hang_up(&self, now_ms: i64) -> Option<CallLocalHangup> {
        self.calls().hang_up(now_ms).map(Into::into)
    }

    pub fn hangup_from(
        &self,
        call_id: String,
        device: String,
        reason: CallHangupReason,
        now_ms: i64,
    ) -> CallRemoteHangupStep {
        self.calls()
            .hangup_from(&call_id, &device, reason.into(), now_ms)
            .into()
    }

    pub fn ended_by_server(&self, reason: CallHangupReason, now_ms: i64) -> Option<CallEnded> {
        self.calls()
            .ended_by_server(reason.into(), now_ms)
            .map(Into::into)
    }

    pub fn server_error(&self, error: CallSignalError, now_ms: i64) -> Option<CallEnded> {
        self.calls()
            .server_error(error.into(), now_ms)
            .map(Into::into)
    }

    pub fn fail(&self, now_ms: i64) -> Option<CallFailure> {
        self.calls().fail(now_ms).map(Into::into)
    }

    pub fn media_connected(&self) {
        self.calls().media_connected()
    }

    pub fn media_quality(&self, reconnecting: bool, now_ms: i64) -> CallIceStep {
        self.calls().media_quality(reconnecting, now_ms).into()
    }

    pub fn ice_restart_sent(&self) {
        self.calls().ice_restart_sent()
    }

    pub fn stream_closed(&self, now_ms: i64) -> Option<CallStreamStep> {
        self.calls().stream_closed(now_ms).map(Into::into)
    }

    pub fn next_deadline(&self) -> Option<i64> {
        self.calls().next_deadline()
    }

    pub fn tick(&self, now_ms: i64) -> Option<CallDue> {
        self.calls().tick(now_ms).map(Into::into)
    }
}
