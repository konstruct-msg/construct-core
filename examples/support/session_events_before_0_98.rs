//! `session_events.rs` for a core before 0.98: the platform reads the frame itself.

use construct_core::crypto::sealed_sender::SenderCertificate;
use construct_core::knst::Frame;
use construct_core::orchestration::{Action, IncomingEvent, Orchestrator};

pub fn message_received(
    message_id: String,
    from: String,
    data: Vec<u8>,
    certificate: SenderCertificate,
) -> IncomingEvent {
    IncomingEvent::MessageReceived {
        message_id,
        from,
        data,
        content_type: 0,
        sender_certificate: Some(Box::new(certificate)),
        envelope_session: None,
    }
}

/// The message id and text of a decrypted message.
pub fn decrypted(action: &Action) -> Option<(&str, &[u8])> {
    match action {
        Action::MessageDecrypted {
            message_id,
            plaintext,
            ..
        } => {
            let frame = Frame::parse(plaintext).expect("a message is written in a frame");
            Some((message_id, frame.payload))
        }
        _ => None,
    }
}

/// `actions` with the core's questions answered: no message was processed before. A core before
/// 0.109 asks about each, while draining too.
pub fn answered(core: &mut Orchestrator, actions: Vec<Action>) -> Vec<Action> {
    let mut answered_actions = Vec::new();
    for action in actions {
        if let Action::CheckAckInDb { message_id } = action {
            let next = core.handle_event(IncomingEvent::AckDbResult {
                message_id,
                is_processed: false,
            });
            answered_actions.extend(answered(core, next));
        } else {
            answered_actions.push(action);
        }
    }
    answered_actions
}
