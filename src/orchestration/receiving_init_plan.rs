//! Which message can open a receiving session.
//!
//! A classification over the header only. `Orchestrator::open_receiving` asks it of each
//! queued carrier; `message_router::opens_session` asks it of a message no state decrypted.
//!
//! Until 2026-09-27 the answer was "message number 0, unless a PQ epoch says it is a re-key", and
//! it was the one line that kept a session from opening from any message but the first. The
//! initiator repeats the handshake header on every message until the peer answers, and the
//! ratchet skips to message N on its own, so the first message was never needed — only its
//! header. PQXDH is mandatory: every handshake carries a KEM ciphertext, and nothing else does
//! (`construct-docs/decisions/sessions-renew-by-sending.md`).

/// What a message is, for the purpose of opening a receiving session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceivingInitKind {
    /// Carries the initiator's handshake header: this message can open a session.
    Handshake,
    /// Carries none. It decrypts on a state we hold or not at all.
    MidRatchet,
}

/// Classify one message by the KEM ciphertext of its header, empty when it carries none: the
/// ciphertext is the handshake, at any message number.
pub fn receiving_init_kind(kem_ciphertext: &[u8]) -> ReceivingInitKind {
    if kem_ciphertext.is_empty() {
        ReceivingInitKind::MidRatchet
    } else {
        ReceivingInitKind::Handshake
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_kem_ciphertext_is_the_handshake() {
        assert_eq!(
            receiving_init_kind(&[5u8; 1568]),
            ReceivingInitKind::Handshake
        );
        assert_eq!(receiving_init_kind(&[]), ReceivingInitKind::MidRatchet);
    }
}
