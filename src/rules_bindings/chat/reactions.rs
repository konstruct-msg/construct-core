use crate::rule_state::chat::reactions;

// The held reaction is a plain record and crosses as it is; the enums with fields are mirrored.
pub use crate::rule_state::chat::reactions::Row as ReactionRow;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReactionIncoming {
    Add { emoji: String },
    Remove,
}

impl From<reactions::Incoming> for ReactionIncoming {
    fn from(incoming: reactions::Incoming) -> Self {
        match incoming {
            reactions::Incoming::Add { emoji } => Self::Add { emoji },
            reactions::Incoming::Remove => Self::Remove,
        }
    }
}

impl From<ReactionIncoming> for reactions::Incoming {
    fn from(incoming: ReactionIncoming) -> Self {
        match incoming {
            ReactionIncoming::Add { emoji } => Self::Add { emoji },
            ReactionIncoming::Remove => Self::Remove,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReactionDecision {
    Set { emoji: String, timestamp_ms: i64 },
    Clear,
    KeepExisting,
    DropInvalid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReactionSendPlan {
    pub target_message_id: String,
    pub incoming: ReactionIncoming,
    pub timestamp_ms: i64,
}

pub fn reaction_is_valid_emoji(emoji: String) -> bool {
    reactions::is_valid_emoji(&emoji)
}

pub fn reaction_target_id(id: String) -> Option<String> {
    reactions::target_id(&id)
}

pub fn reaction_normalize_timestamp(payload_ms: i64, fallback_ms: i64) -> i64 {
    reactions::normalize_timestamp(payload_ms, fallback_ms)
}

pub fn reaction_incoming(action: i32, emoji: String) -> Option<ReactionIncoming> {
    reactions::incoming(action, &emoji).map(Into::into)
}

pub fn reaction_apply(
    existing: Option<ReactionRow>,
    incoming: Option<ReactionIncoming>,
    timestamp_ms: i64,
    target: String,
) -> ReactionDecision {
    let incoming = incoming.map(reactions::Incoming::from);
    match reactions::apply(existing.as_ref(), incoming.as_ref(), timestamp_ms, &target) {
        reactions::Decision::Set {
            emoji,
            timestamp_ms,
        } => ReactionDecision::Set {
            emoji,
            timestamp_ms,
        },
        reactions::Decision::Clear => ReactionDecision::Clear,
        reactions::Decision::KeepExisting => ReactionDecision::KeepExisting,
        reactions::Decision::DropInvalid => ReactionDecision::DropInvalid,
    }
}

pub fn reaction_local_toggle(current: Option<String>, tapped: String) -> Option<ReactionIncoming> {
    reactions::local_toggle(current.as_deref(), &tapped).map(Into::into)
}

pub fn reaction_send_plan(
    target: String,
    current: Option<String>,
    tapped: String,
    now_ms: i64,
) -> Option<ReactionSendPlan> {
    reactions::send_plan(&target, current.as_deref(), &tapped, now_ms).map(|plan| {
        ReactionSendPlan {
            target_message_id: plan.target_message_id,
            incoming: plan.incoming.into(),
            timestamp_ms: plan.timestamp_ms,
        }
    })
}

pub fn reaction_orphan_cutoff(now_ms: i64) -> i64 {
    reactions::orphan_cutoff(now_ms)
}

pub fn reaction_like() -> String {
    reactions::LIKE.to_owned()
}
