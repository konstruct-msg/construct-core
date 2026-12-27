//! The post-quantum half of the ratchet: sparse ML-KEM-768 exchanges beside the DH ratchet
//! (`SuiteID::PQ_RATCHET`; construct-docs `decisions/pq-ratchet-per-message-chain.md`).
//!
//! A completed exchange starts an *epoch*: one symmetric chain per direction, one key per message.
//! That key goes into the message key only (`mix_pq_message_key`), never into the root or a chain
//! of the DH ratchet, so the two halves cannot fall out of step.
//!
//! One side proposes, the session's initiator; the other only answers. Both repeat what they have
//! to say on every message until the peer shows it has read it, so a lost message costs nothing:
//!
//! ```text
//! proposing                                  answering
//! public key of epoch n        ──────────▶   encapsulates once, holds the epoch's chains
//! starts epoch n               ◀──────────   ciphertext
//! message keyed by epoch n     ──────────▶   it opens, so the peer has the secret: starts epoch n
//! ```

use super::PqRatchetWireField;
use super::skipped_keys::{PqPosition, SkippedKeys};
use crate::crypto::SecretBytes;
use crate::crypto::pq_x3dh::{mlkem768_decapsulate, mlkem768_encapsulate, mlkem768_keygen};
use crate::limits;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

/// How many epochs' chains are kept: the current one and the one before it, whose receive chain
/// still reads messages sent before the peer saw the new epoch. Keys a late message of an older
/// epoch needs survive as skipped keys (bounded like the classical ones: count and age), not as a
/// chain: a chain would derive every later key of that epoch too (PQR-2, PQR-4).
pub(super) const PQ_CHAIN_RETENTION: usize = 2;

#[derive(Clone)]
pub(super) struct PqRatchet {
    /// The epoch outgoing messages are keyed on, the newest completed one. 0 = none yet.
    pub(super) current_epoch: u32,
    /// Unix time the current epoch began: its completion, or the session's creation while the
    /// epoch is 0.
    pub(super) epoch_since: u64,
    /// Completed epochs' chains, newest last, at most `PQ_CHAIN_RETENTION`.
    pub(super) chains: Vec<PqEpochChains>,
    /// Keys passed over on the way to a later index: the counterpart of the session's
    /// `skipped_keys`, with the same bounds.
    pub(super) skipped: SkippedKeys<PqPosition, SecretBytes>,
    pub(super) side: PqSide,
}

/// Which side of the exchanges this is, and what it has in flight.
#[derive(Clone)]
pub(super) enum PqSide {
    /// The session's initiator.
    Proposing {
        /// DH ratchet turns since the last proposal.
        turns: u32,
        proposal: Option<PqProposal>,
    },
    /// The session's responder.
    Answering { answer: Option<PqAnswer> },
}

/// A fresh keypair proposing `epoch`, its public half on every outgoing message until the
/// ciphertext comes back.
#[derive(Clone)]
pub(super) struct PqProposal {
    pub(super) epoch: u32,
    pub(super) public: Vec<u8>,
    pub(super) secret: SecretBytes,
    /// Unix time it was made.
    pub(super) since: u64,
}

/// The answer to a proposal: a ciphertext on every outgoing message until a message keyed by
/// `epoch` opens. Until then the receive chain already reads that epoch and the send chain waits.
///
/// It has no timeout: dropped after the peer had started the epoch, it would leave that epoch
/// undecryptable.
#[derive(Clone)]
pub(super) struct PqAnswer {
    pub(super) epoch: u32,
    /// Which public key it answers (`ek_hash`): a proposal made again has the same epoch and
    /// another key.
    pub(super) ek_hash: [u8; 8],
    pub(super) ciphertext: Vec<u8>,
    pub(super) chains: PqEpochChains,
}

/// An epoch's chains, both seeded from its ML-KEM secret, which is then gone.
#[derive(Clone)]
pub(super) struct PqEpochChains {
    pub(super) epoch: u32,
    /// Absent once a newer epoch sends: only late messages of this one are still read.
    pub(super) send: Option<PqChain>,
    pub(super) recv: PqChain,
}

/// One direction's chain. `index` is the number the next key carries on the wire; `key` derives
/// that key and the chain's next state, and is overwritten by it: forward secrecy per message.
#[derive(Clone)]
pub(super) struct PqChain {
    pub(super) index: u32,
    pub(super) key: SecretBytes,
}

impl PqRatchet {
    /// The initiator's half of a new session.
    pub(super) fn proposing(now: u64) -> Self {
        Self::new(
            PqSide::Proposing {
                turns: 0,
                proposal: None,
            },
            now,
        )
    }

    /// The responder's half of a new session.
    pub(super) fn answering(now: u64) -> Self {
        Self::new(PqSide::Answering { answer: None }, now)
    }

    fn new(side: PqSide, now: u64) -> Self {
        Self {
            current_epoch: 0,
            epoch_since: now,
            chains: Vec::new(),
            skipped: SkippedKeys::new(),
            side,
        }
    }

    /// The DH ratchet took a turn: propose a new epoch if this is the `PQ_RATCHET_INTERVAL`th
    /// since the last proposal.
    pub(super) fn dh_turn(&mut self, now: u64) -> Result<(), String> {
        let PqSide::Proposing { turns, .. } = &mut self.side else {
            return Ok(());
        };
        *turns = turns.saturating_add(1);
        let due = *turns >= limits::PQ_RATCHET_INTERVAL;
        self.propose_if(due, now)
    }

    /// A message is about to be sealed: propose a new epoch on it if this one is old (PQR-1). A
    /// conversation that never changes direction takes no DH turn, so by turns alone its epoch
    /// would last for ever. One in which only the responder writes still cannot rekey: that needs
    /// roles that alternate.
    pub(super) fn before_send(&mut self, now: u64) -> Result<(), String> {
        self.propose_if(self.epoch_is_old(now), now)
    }

    pub(super) fn epoch_is_old(&self, now: u64) -> bool {
        now.saturating_sub(self.epoch_since) >= limits::PQ_RATCHET_MAX_AGE_SECONDS
    }

    /// Propose the next epoch when it is `due`, one proposal at a time. One nobody answered for
    /// `MAX_SKIPPED_MESSAGE_AGE_SECONDS` is dropped first, only to stop repeating it: nothing was
    /// started, and an answer to it is told from an answer to the next by `ek_hash`.
    fn propose_if(&mut self, due: bool, now: u64) -> Result<(), String> {
        let PqSide::Proposing { turns, proposal } = &mut self.side else {
            return Ok(());
        };
        proposal.take_if(|p| now.saturating_sub(p.since) > limits::MAX_SKIPPED_MESSAGE_AGE_SECONDS);
        if !due || proposal.is_some() {
            return Ok(());
        }
        let keypair = mlkem768_keygen().map_err(|e| format!("PQ ratchet keygen failed: {e}"))?;
        *proposal = Some(PqProposal {
            epoch: self.current_epoch.saturating_add(1),
            public: keypair.public_key,
            secret: keypair.secret_key,
            since: now,
        });
        *turns = 0;
        Ok(())
    }

    /// What every outgoing message carries while an exchange is in flight.
    pub(super) fn outgoing_field(&self) -> Option<PqRatchetWireField> {
        match &self.side {
            PqSide::Proposing { proposal, .. } => {
                proposal.as_ref().map(|p| PqRatchetWireField::PublicKey {
                    epoch: p.epoch,
                    key: p.public.clone(),
                })
            }
            PqSide::Answering { answer } => {
                answer.as_ref().map(|a| PqRatchetWireField::Ciphertext {
                    epoch: a.epoch,
                    ek_hash: a.ek_hash,
                    ct: a.ciphertext.clone(),
                })
            }
        }
    }

    /// A message keyed by `epoch` was read: take what it says about the exchanges. Only after the
    /// message opened, as in libsignal; a field always rides on a message of an earlier epoch, so
    /// opening the message never depends on it.
    ///
    /// An error is about the field alone and leaves the state as it was: the message is read.
    pub(super) fn message_opened(
        &mut self,
        epoch: u32,
        field: Option<&PqRatchetWireField>,
        now: u64,
    ) -> Result<(), String> {
        // The peer keyed a message by the epoch we answered: it has the secret.
        if let PqSide::Answering { answer } = &mut self.side
            && let Some(answered) = answer.take_if(|a| epoch >= a.epoch)
        {
            self.start_epoch(answered.chains, now);
        }

        match (&mut self.side, field) {
            (PqSide::Answering { answer }, Some(PqRatchetWireField::PublicKey { epoch, key })) => {
                let ek_hash = ek_hash(key);
                let answered = answer
                    .as_ref()
                    .is_some_and(|a| a.epoch == *epoch && a.ek_hash == ek_hash);
                // Answered already, or a late message of an epoch completed since.
                if answered || *epoch <= self.current_epoch {
                    return Ok(());
                }
                let sealed =
                    mlkem768_encapsulate(key).map_err(|e| format!("bad PQ public key: {e}"))?;
                *answer = Some(PqAnswer {
                    epoch: *epoch,
                    ek_hash,
                    ciphertext: sealed.ciphertext,
                    chains: PqEpochChains::new(sealed.shared_secret.expose(), *epoch, false),
                });
                Ok(())
            }
            (
                PqSide::Proposing { proposal, .. },
                Some(PqRatchetWireField::Ciphertext {
                    epoch,
                    ek_hash: answers,
                    ct,
                }),
            ) => {
                // Anything else answers a proposal completed or dropped since.
                let Some(p) = proposal
                    .as_ref()
                    .filter(|p| p.epoch == *epoch && ek_hash(&p.public) == *answers)
                else {
                    return Ok(());
                };
                let secret = mlkem768_decapsulate(p.secret.expose(), ct)
                    .map_err(|e| format!("bad PQ ciphertext: {e}"))?;
                *proposal = None;
                self.start_epoch(PqEpochChains::new(secret.as_ref(), *epoch, true), now);
                Ok(())
            }
            (PqSide::Proposing { .. }, Some(PqRatchetWireField::PublicKey { .. })) => {
                Err("a PQ public key from the side that only answers".into())
            }
            // The second: a proposing side whose stored state was refused loads as an answering
            // one (`from_record`), and its peer may still be repeating an answer.
            (_, None) | (PqSide::Answering { .. }, Some(PqRatchetWireField::Ciphertext { .. })) => {
                Ok(())
            }
        }
    }

    /// Send on a completed epoch from now on. It is newer than every one held: the older ones stop
    /// sending, and past `PQ_CHAIN_RETENTION` the oldest goes entirely.
    pub(super) fn start_epoch(&mut self, chains: PqEpochChains, now: u64) {
        self.current_epoch = chains.epoch;
        self.epoch_since = now;
        for older in &mut self.chains {
            older.send = None;
        }
        self.chains.push(chains);
        let past = self.chains.len().saturating_sub(PQ_CHAIN_RETENTION);
        self.chains.drain(..past);
    }

    /// The key for the next outgoing message: `(epoch, index, key)`, or `(0, 0, None)` before the
    /// first epoch. The chain advances here, before the AEAD: a message that is then not sent
    /// leaves a gap the receiver skips like any lost message.
    pub(super) fn send_key(&mut self) -> Result<(u32, u32, Option<SecretBytes>), String> {
        let epoch = self.current_epoch;
        if epoch == 0 {
            return Ok((0, 0, None));
        }
        let chain = self
            .chains
            .iter_mut()
            .find(|c| c.epoch == epoch)
            .and_then(|c| c.send.as_mut())
            .ok_or_else(|| format!("PQ epoch {epoch} has no send chain"))?;
        let (index, key) = chain.step()?;
        Ok((epoch, index, Some(key)))
    }

    /// The key a received message names by `(epoch, index)`: a skipped key if one was kept,
    /// otherwise the epoch's receive chain moved up to `index`, keeping the keys it passes. Changes
    /// the chains; `decrypt` drops its copy if the message then fails, so a forged index consumes
    /// nothing.
    ///
    /// An epoch without chains is a hard error: skipping the mix would be a downgrade.
    pub(super) fn receive_key(
        &mut self,
        epoch: u32,
        index: u32,
        now: u64,
    ) -> Result<Option<SecretBytes>, String> {
        if epoch == 0 {
            if index != 0 {
                return Err(format!("PQ key index {index} without an epoch"));
            }
            return Ok(None);
        }
        if let Some(key) = self.skipped.take(PqPosition { epoch, index }) {
            return Ok(Some(key));
        }
        let answered = match &mut self.side {
            PqSide::Answering { answer } => answer.as_mut().map(|a| &mut a.chains),
            PqSide::Proposing { .. } => None,
        };
        let chain = self
            .chains
            .iter_mut()
            .chain(answered)
            .find(|c| c.epoch == epoch)
            .map(|c| &mut c.recv)
            .ok_or_else(|| {
                format!(
                    "PQ epoch {epoch} has no chain (current epoch {}) — \
                     message tagged with an unknown/evicted epoch",
                    self.current_epoch
                )
            })?;
        // Behind the chain with no skipped key: not a duplicate verdict. `(epoch, index)` names a
        // position, not a state — every state of a record numbers its epochs and keys from the
        // same start — so a message of another state lands here as often as a repeat of one of
        // ours. Until 2026-11-11 this said `MESSAGE_KEY_CONSUMED`, the search over previous
        // states stopped on it, and a late message of the old state was dropped as a duplicate
        // once the new one had read past its position (TODO 298). A repeat is told by the DH
        // chain the message names, in `decrypt`, as libsignal tells it by the sender ratchet key
        // (`consume_message_key`); its SPQR errors are `InvalidMessage`, never a duplicate.
        if index < chain.index {
            return Err(format!(
                "PQ key {epoch}/{index} is behind this state's chain (at {}) and was not kept",
                chain.index
            ));
        }
        let max_jump = limits::MAX_MESSAGE_JUMP;
        if index > chain.index.saturating_add(max_jump) {
            return Err(format!(
                "PQ key index jump too large: {} -> {index} (limit +{max_jump})",
                chain.index
            ));
        }
        // Only the newest `MAX_SKIPPED_MESSAGES` keys of the gap are kept, and a full store drops its
        // oldest to make room — never refuses the message (`SkippedKeys::make_room`).
        let keep_from = index.saturating_sub(limits::MAX_SKIPPED_MESSAGES);
        self.skipped.make_room((index - chain.index) as usize);
        loop {
            let (at, key) = chain.step()?;
            if at == index {
                return Ok(Some(key));
            }
            if at >= keep_from {
                self.skipped.keep(PqPosition { epoch, index: at }, key, now);
            }
        }
    }
}

impl PqEpochChains {
    /// `HKDF(ikm = secret, info = "construct-pqr-chains-v2" ‖ epoch BE, 64)`: the first half is the
    /// chain the proposing side sends on, the second the one the answering side sends on (PQR-2).
    pub(super) fn new(secret: &[u8], epoch: u32, proposing: bool) -> Self {
        let info = [b"construct-pqr-chains-v2".as_slice(), &epoch.to_be_bytes()].concat();
        let (proposer, answerer) = two_keys(secret, &info);
        let (send, recv) = if proposing {
            (proposer, answerer)
        } else {
            (answerer, proposer)
        };
        let chain = |key| PqChain { index: 0, key };
        Self {
            epoch,
            send: Some(chain(send)),
            recv: chain(recv),
        }
    }
}

impl PqChain {
    /// `HKDF(ikm = key, info = "construct-pqr-step-v2", 64)`: the first half replaces the chain
    /// key, the second is the key at the index returned with it.
    pub(super) fn step(&mut self) -> Result<(u32, SecretBytes), String> {
        let index = self.index;
        self.index = index
            .checked_add(1)
            .ok_or("PQ chain index overflow: an epoch has exceeded u32::MAX messages")?;
        let (next, key) = two_keys(self.key.expose(), b"construct-pqr-step-v2");
        self.key = next;
        Ok((index, key))
    }
}

/// Names a public key in the ciphertext that answers it.
pub(super) fn ek_hash(public: &[u8]) -> [u8; 8] {
    let mut out = [0u8; 8];
    expand(public, b"construct-pqr-ekhash-v1", &mut out);
    out
}

fn two_keys(ikm: &[u8], info: &[u8]) -> (SecretBytes, SecretBytes) {
    let mut out = Zeroizing::new([0u8; 64]);
    expand(ikm, info, out.as_mut());
    let (first, second) = out.split_at(32);
    (
        SecretBytes::from_slice(first),
        SecretBytes::from_slice(second),
    )
}

fn expand(ikm: &[u8], info: &[u8], out: &mut [u8]) {
    Hkdf::<Sha256>::new(None, ikm)
        .expand(info, out)
        .expect("HKDF-SHA256 gives up to 8160 bytes");
}
