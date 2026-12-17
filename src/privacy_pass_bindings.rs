//! Privacy Pass over UniFFI: the wallet (`crypto::privacy_pass::wallet`), in this library's one
//! component. Conversions only; the wallet decides. When to ask for tokens and what an envelope
//! pays with is a rule, `rules_bindings::sending::privacy_pass` (construct-docs todo 378, B2).

use std::sync::{Arc, Mutex};

use crate::crypto::privacy_pass::wallet::{self, Answer, Batch, Wallet};
use crate::uniffi_bindings::CryptoError;

pub fn pp_blind_token(nonce: Vec<u8>) -> Result<Vec<u8>, CryptoError> {
    crate::crypto::privacy_pass::pp_blind_token(nonce).map_err(|e| CryptoError::EncryptionFailed {
        detail: e.to_string(),
    })
}

pub fn pp_finalize_token(
    evaluated_bytes: Vec<u8>,
    blind_factor_bytes: Vec<u8>,
    nonce: Vec<u8>,
) -> Result<Vec<u8>, CryptoError> {
    crate::crypto::privacy_pass::pp_finalize_token(evaluated_bytes, blind_factor_bytes, nonce)
        .map_err(|e| CryptoError::EncryptionFailed {
            detail: e.to_string(),
        })
}

pub fn pp_verify_client(
    evaluated_bytes: Vec<u8>,
    nonce: Vec<u8>,
    server_pubkey_bytes: Vec<u8>,
) -> bool {
    crate::crypto::privacy_pass::pp_verify_client(evaluated_bytes, nonce, server_pubkey_bytes)
}

/// Verify a batched DLEQ proof (`IssueTokensResponse.dleq_proof`) against the client-pinned
/// issuer public key `K`. Returns true iff the same `k` links `K = k·G` and every
/// `evaluated[i] = k·blinded[i]`. See `crate::crypto::privacy_pass::pp_verify_dleq`.
pub fn pp_verify_dleq(
    blinded: Vec<Vec<u8>>,
    evaluated: Vec<Vec<u8>>,
    proof: Vec<u8>,
    issuer_public: Vec<u8>,
) -> bool {
    crate::crypto::privacy_pass::pp_verify_dleq(blinded, evaluated, proof, issuer_public)
}

pub fn pp_seal_token_bytes(
    token: Vec<u8>,
    server_encryption_key: Vec<u8>,
) -> Result<Vec<u8>, CryptoError> {
    crate::crypto::privacy_pass::pp_seal_token_bytes(token, server_encryption_key).map_err(|e| {
        CryptoError::EncryptionFailed {
            detail: e.to_string(),
        }
    })
}

// ── Wallet ────────────────────────────────────────────────────────────────────

/// A batch `TokenWallet.deposit_batch` does not finalize.
#[derive(Debug, thiserror::Error)]
pub enum TokenBatchError {
    #[error("token batch refused: {reason}")]
    Refused { reason: String },
}

/// A token spent: the nonce as it is, the token sealed to the server's key.
pub struct SpentToken {
    pub nonce: Vec<u8>,
    pub sealed_token: Vec<u8>,
}

/// The blinded half of one `IssueTokens` call. Single use: `deposit_batch` takes it.
pub struct TokenBatch {
    batch: Mutex<Option<Batch>>,
}

impl TokenBatch {
    pub fn new(count: u32) -> Self {
        Self {
            batch: Mutex::new(Some(Batch::new(count))),
        }
    }

    pub fn blinded_points(&self) -> Vec<Vec<u8>> {
        self.batch
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(Batch::blinded_points)
            .unwrap_or_default()
    }
}

/// The tokens held. Kept by the client as `to_bytes` (CFE `PrivacyPassWallet`).
pub struct TokenWallet {
    wallet: Mutex<Wallet>,
}

impl Default for TokenWallet {
    fn default() -> Self {
        Self::new()
    }
}

impl TokenWallet {
    pub fn new() -> Self {
        Self {
            wallet: Mutex::new(Wallet::new()),
        }
    }

    pub fn from_bytes(kept: Vec<u8>) -> Self {
        Self {
            wallet: Mutex::new(Wallet::from_kept(&kept)),
        }
    }

    fn wallet(&self) -> std::sync::MutexGuard<'_, Wallet> {
        self.wallet.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        self.wallet()
            .to_kept()
            .map_err(|e| CryptoError::SerializationFailed {
                detail: format!("token wallet: {e:?}"),
            })
    }

    pub fn balance(&self) -> u32 {
        self.wallet().balance()
    }

    pub fn import_earlier(&self, packed: Vec<u8>) -> u32 {
        self.wallet().import_earlier(&packed)
    }

    pub fn forget(&self) {
        self.wallet().forget();
    }

    pub fn deposit_batch(
        &self,
        batch: Arc<TokenBatch>,
        evaluated: Vec<Vec<u8>>,
        server_pubkey: Vec<u8>,
        dleq_proof: Vec<u8>,
        key_version: u32,
    ) -> Result<u32, TokenBatchError> {
        let Some(batch) = batch.batch.lock().unwrap_or_else(|e| e.into_inner()).take() else {
            return Err(TokenBatchError::Refused {
                reason: "batch already used".to_string(),
            });
        };
        let answer = Answer {
            evaluated,
            server_pubkey,
            dleq_proof,
            key_version,
        };
        self.wallet()
            .deposit_batch(&batch, &answer)
            .map_err(|wallet::BatchRefused(reason)| TokenBatchError::Refused { reason })
    }

    pub fn spend(&self, server_token_key: Vec<u8>) -> Result<Option<SpentToken>, CryptoError> {
        let spent =
            self.wallet()
                .spend(&server_token_key)
                .map_err(|e| CryptoError::EncryptionFailed {
                    detail: format!("token seal: {e}"),
                })?;
        Ok(spent.map(|s| SpentToken {
            nonce: s.nonce,
            sealed_token: s.sealed_token,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mutations that redden it: a batch used twice; spend errors swallowed into `None`.
    #[test]
    fn a_batch_is_used_once_and_a_failed_seal_is_an_error() {
        let wallet = TokenWallet::new();
        let batch = Arc::new(TokenBatch::new(2));
        assert_eq!(batch.blinded_points().len(), 2);
        let refused = wallet.deposit_batch(batch.clone(), vec![], vec![], vec![], 1);
        assert!(refused.is_err());
        assert!(
            batch.blinded_points().is_empty(),
            "taken by the first deposit"
        );
        let again = wallet.deposit_batch(batch, vec![vec![0; 32]], vec![], vec![], 9);
        assert!(
            matches!(again, Err(TokenBatchError::Refused { reason }) if reason.contains("already"))
        );

        assert_eq!(wallet.import_earlier(vec![1; 64]), 1);
        assert!(wallet.spend(vec![0; 3]).is_err());
        assert_eq!(wallet.balance(), 1);
        let kept = TokenWallet::from_bytes(wallet.to_bytes().unwrap());
        assert_eq!(kept.balance(), 1);
        kept.forget();
        assert_eq!(kept.balance(), 0);
    }
}
