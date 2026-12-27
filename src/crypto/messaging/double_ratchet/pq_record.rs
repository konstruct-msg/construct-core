//! The post-quantum half as it is stored: `PqRatchet` to `CfePqRatchetStateV2` and back.

use super::pq_ratchet::{
    PQ_CHAIN_RETENTION, PqAnswer, PqChain, PqEpochChains, PqProposal, PqRatchet, PqSide,
};
use super::skipped_keys::PqPosition;
use crate::cfe::{
    CfePqChainV2, CfePqEpochChainsV2, CfePqPendingCiphertextV2, CfePqPendingExchangeV1,
    CfePqRatchetStateV2, CfePqSkippedKeyV2,
};
use crate::crypto::SecretBytes;
use crate::limits::MAX_SKIPPED_MESSAGES;
use serde_bytes::ByteBuf;

pub(super) const MLKEM768_PUBLIC_LEN: usize = 1184;
pub(super) const MLKEM768_SECRET_LEN: usize = 2400;
const MLKEM768_CIPHERTEXT_LEN: usize = 1088;

impl PqRatchet {
    pub(super) fn to_record(&self) -> CfePqRatchetStateV2 {
        let mut skipped: Vec<_> = self
            .skipped
            .iter()
            .map(|(at, key, since)| CfePqSkippedKeyV2 {
                epoch: at.epoch,
                index: at.index,
                key: key.clone(),
                at: since,
            })
            .collect();
        skipped.sort_by_key(|s| (s.epoch, s.index));
        let mut record = CfePqRatchetStateV2 {
            is_initiator: false,
            current_epoch: self.current_epoch,
            chains: self.chains.iter().map(PqEpochChains::to_record).collect(),
            skipped,
            pending_exchange: None,
            pending_ciphertext: None,
            pending_since: 0,
            epoch_since: self.epoch_since,
            turns_since_mix: 0,
        };
        match &self.side {
            PqSide::Proposing { turns, proposal } => {
                record.is_initiator = true;
                record.turns_since_mix = *turns;
                if let Some(p) = proposal {
                    record.pending_since = p.since;
                    record.pending_exchange = Some(CfePqPendingExchangeV1 {
                        epoch: p.epoch,
                        public: ByteBuf::from(p.public.as_slice()),
                        secret: p.secret.clone(),
                    });
                }
            }
            PqSide::Answering { answer } => {
                record.pending_ciphertext = answer.as_ref().map(|a| CfePqPendingCiphertextV2 {
                    epoch: a.epoch,
                    ek_hash: ByteBuf::from(a.ek_hash),
                    ciphertext: ByteBuf::from(a.ciphertext.as_slice()),
                    chains: a.chains.to_record(),
                });
            }
        }
        record
    }

    /// The state a record holds. Refuses one the ratchet does not produce: it is corrupt, and its
    /// keys would open nothing.
    pub(super) fn from_record(record: CfePqRatchetStateV2) -> Result<Self, String> {
        let current = record.current_epoch;

        let epochs: Vec<u32> = record.chains.iter().map(|c| c.epoch).collect();
        let newest_last = epochs.is_sorted_by(|a, b| a < b)
            && !epochs.contains(&0)
            && epochs.last().copied().unwrap_or(0) == current;
        if !newest_last || epochs.len() > PQ_CHAIN_RETENTION {
            return Err(format!(
                "chains of epochs {epochs:?} at current epoch {current}"
            ));
        }
        let only_current_sends = record
            .chains
            .iter()
            .all(|c| c.send.is_some() == (c.epoch == current));
        if !only_current_sends {
            return Err(format!(
                "a send chain missing at epoch {current}, or left behind it"
            ));
        }

        if record.skipped.len() > MAX_SKIPPED_MESSAGES as usize {
            return Err(format!("{} skipped keys", record.skipped.len()));
        }
        let skipped = record
            .skipped
            .into_iter()
            .map(|s| {
                let at = PqPosition {
                    epoch: s.epoch,
                    index: s.index,
                };
                Ok((at, chain_key(s.key)?, s.at))
            })
            .collect::<Result<_, String>>()?;

        let side = match (
            record.is_initiator,
            record.pending_exchange,
            record.pending_ciphertext,
        ) {
            (true, exchange, None) => PqSide::Proposing {
                turns: record.turns_since_mix,
                proposal: exchange
                    .map(|e| proposal(e, record.pending_since, current))
                    .transpose()?,
            },
            (false, None, ciphertext) => PqSide::Answering {
                answer: ciphertext.map(|c| answer(c, current)).transpose()?,
            },
            _ => return Err("an exchange of the other side is in flight".into()),
        };

        Ok(Self {
            current_epoch: current,
            epoch_since: record.epoch_since,
            chains: record
                .chains
                .into_iter()
                .map(PqEpochChains::from_record)
                .collect::<Result<_, _>>()?,
            skipped,
            side,
        })
    }
}

fn proposal(e: CfePqPendingExchangeV1, since: u64, current: u32) -> Result<PqProposal, String> {
    if e.epoch != current.saturating_add(1) {
        return Err(format!(
            "epoch {} proposed at current epoch {current}",
            e.epoch
        ));
    }
    if e.public.len() != MLKEM768_PUBLIC_LEN || e.secret.len() != MLKEM768_SECRET_LEN {
        return Err(format!(
            "a proposal's keys are {} and {} bytes",
            e.public.len(),
            e.secret.len()
        ));
    }
    Ok(PqProposal {
        epoch: e.epoch,
        public: e.public.into_vec(),
        secret: e.secret,
        since,
    })
}

fn answer(c: CfePqPendingCiphertextV2, current: u32) -> Result<PqAnswer, String> {
    if c.epoch <= current || c.chains.epoch != c.epoch {
        return Err(format!(
            "epoch {} answered with chains of epoch {} at current epoch {current}",
            c.epoch, c.chains.epoch
        ));
    }
    if c.ciphertext.len() != MLKEM768_CIPHERTEXT_LEN {
        return Err(format!("an answer of {} bytes", c.ciphertext.len()));
    }
    Ok(PqAnswer {
        epoch: c.epoch,
        ek_hash: c.ek_hash.as_slice().try_into().map_err(|_| {
            format!(
                "an answer names its key by {} bytes, not 8",
                c.ek_hash.len()
            )
        })?,
        ciphertext: c.ciphertext.into_vec(),
        chains: PqEpochChains::from_record(c.chains)?,
    })
}

impl PqEpochChains {
    fn to_record(&self) -> CfePqEpochChainsV2 {
        let chain = |c: &PqChain| CfePqChainV2 {
            index: c.index,
            key: c.key.clone(),
        };
        CfePqEpochChainsV2 {
            epoch: self.epoch,
            send: self.send.as_ref().map(chain),
            recv: chain(&self.recv),
        }
    }

    fn from_record(record: CfePqEpochChainsV2) -> Result<Self, String> {
        let chain = |c: CfePqChainV2| {
            Ok::<_, String>(PqChain {
                index: c.index,
                key: chain_key(c.key)?,
            })
        };
        Ok(Self {
            epoch: record.epoch,
            send: record.send.map(chain).transpose()?,
            recv: chain(record.recv)?,
        })
    }
}

/// A chain's key and every key it yields are 32 bytes (`two_keys`).
fn chain_key(key: SecretBytes) -> Result<SecretBytes, String> {
    match key.len() {
        32 => Ok(key),
        other => Err(format!("a chain key of {other} bytes")),
    }
}
