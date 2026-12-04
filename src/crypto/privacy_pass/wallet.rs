//! The Privacy Pass wallet: issuance batches checked against the pinned issuer key, the tokens
//! kept, and a spend that hands out only the token sealed to the server.
//!
//! Three clients kept this three times: iOS as JSON in the Keychain, Android as JSON and base64 in
//! EncryptedSharedPreferences, construct-client as bare 64-byte records; each carried its own copy
//! of the issuer pin. Android sent a token unsealed when the server key was not held — readable on
//! the way, and refused as `decrypt_failed` under `enforce` — and construct-client lost a token whose
//! seal failed (construct-docs todo 378, B2). Here the token never leaves the core: a client gets the
//! blinded points to send and, when it spends, the nonce and the token sealed to the server's key.
//! A token leaves the wallet only once its seal has succeeded.
//!
//! When to ask for a batch and what an envelope pays with is `construct_rules::privacy_pass`.

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

use super::{blind, finalize, pp_seal_token_bytes, pp_verify_dleq};
use crate::cfe::{self, CfeError, CfeMessageType};
use crate::error::CryptoError;
use crate::utils::secret_bytes::SecretBytes;
use construct_rules::privacy_pass::{BATCH, MAX};

/// Issuer public keys `K = k·G` by `issuer_key_version`, from identity-service's boot log
/// (`issuer_public=…`). A batch of a pinned version must carry a DLEQ proof against the pin — never
/// against the key the answer echoes: an issuer that answered each user with a key of its own could
/// recognise whose token is spent. Rotation: the next key beside this one in a core release, then the
/// old one retired. An unpinned version is accepted unchecked, so a key rotated ahead of a release
/// does not stop issuance.
const ISSUER_PINS: &[(u32, [u8; 32])] = &[(
    // v1 — zFQy29lYJWV8AkJPtya3/P+xlS/t9bDJqHWuGG5qKTM=
    1,
    [
        0xcc, 0x54, 0x32, 0xdb, 0xd9, 0x58, 0x25, 0x65, 0x7c, 0x02, 0x42, 0x4f, 0xb7, 0x26, 0xb7,
        0xfc, 0xff, 0xb1, 0x95, 0x2f, 0xed, 0xf5, 0xb0, 0xc9, 0xa8, 0x75, 0xae, 0x18, 0x6e, 0x6a,
        0x29, 0x33,
    ],
)];

/// An earlier build's wallet is read until 2027-03-01 00:00 UTC (Unix seconds), then the reading
/// goes (`earlier_wallet_reading_has_an_end`).
pub const EARLIER_WALLET_READ_UNTIL: u64 = 1_803_859_200;

/// A token as kept: the 32-byte nonce, then the 32-byte finalized token.
const RECORD: usize = 64;

/// The blinded half of an issuance batch, and what finalizes it here.
pub struct Batch {
    points: Vec<[u8; 32]>,
    nonces: Vec<[u8; 32]>,
    factors: Vec<SecretBytes>,
}

impl Batch {
    /// `count` fresh nonces, blinded; at least one, at most the server's bound.
    pub fn new(count: u32) -> Self {
        let n = count.clamp(1, BATCH) as usize;
        let mut batch = Self {
            points: Vec::with_capacity(n),
            nonces: Vec::with_capacity(n),
            factors: Vec::with_capacity(n),
        };
        for _ in 0..n {
            let nonce: [u8; 32] = rand::random();
            let (point, factor) = blind(&nonce);
            batch.points.push(point);
            batch.nonces.push(nonce);
            batch.factors.push(SecretBytes::from_slice(&factor));
        }
        batch
    }

    /// The points `IssueTokens` sends.
    pub fn blinded_points(&self) -> Vec<Vec<u8>> {
        self.points.iter().map(|p| p.to_vec()).collect()
    }
}

/// What `IssueTokensResponse` carried.
pub struct Answer {
    pub evaluated: Vec<Vec<u8>>,
    pub server_pubkey: Vec<u8>,
    pub dleq_proof: Vec<u8>,
    pub key_version: u32,
}

/// A batch the client does not finalize: the reason is for the log; the rule reads it as
/// `Outcome::Rejected`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchRefused(pub String);

/// A token spent: the nonce goes to the server as it is, the token sealed to its key.
pub struct Spent {
    pub nonce: Vec<u8>,
    pub sealed_token: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct Kept {
    /// Oldest first, [`RECORD`] bytes each.
    tokens: Vec<SecretBytes>,
}

/// The tokens held, oldest first.
#[derive(Default)]
pub struct Wallet {
    tokens: VecDeque<SecretBytes>,
}

impl Wallet {
    pub fn new() -> Self {
        Self::default()
    }

    /// The wallet that was kept, or an empty one when the bytes are not a wallet. Tokens lost so are
    /// issued again: a cold wallet fills at the next start.
    pub fn from_kept(kept: &[u8]) -> Self {
        match cfe::decode_as::<Kept>(kept, CfeMessageType::PrivacyPassWallet) {
            Ok(k) => Self {
                tokens: k
                    .tokens
                    .into_iter()
                    .filter(|t| t.len() == RECORD)
                    .take(MAX as usize)
                    .collect(),
            },
            Err(e) => {
                tracing::warn!(target: "privacy_pass", "kept token wallet does not read, starting empty: {e}");
                Self::default()
            }
        }
    }

    pub fn to_kept(&self) -> Result<Vec<u8>, CfeError> {
        cfe::encode(
            CfeMessageType::PrivacyPassWallet,
            &Kept {
                tokens: self.tokens.iter().cloned().collect(),
            },
        )
    }

    /// An earlier build's tokens, 64 bytes each, nonce then token — what construct-client kept, and
    /// what iOS and Android repack from their JSON. Until [`EARLIER_WALLET_READ_UNTIL`]. Bytes that
    /// are not whole records add nothing. Returns how many were added.
    pub fn import_earlier(&mut self, packed: &[u8]) -> u32 {
        if !packed.len().is_multiple_of(RECORD) {
            return 0;
        }
        self.deposit(packed.chunks(RECORD).map(SecretBytes::from_slice))
    }

    pub fn balance(&self) -> u32 {
        self.tokens.len() as u32
    }

    /// Drop every token: the account is gone from this device.
    pub fn forget(&mut self) {
        self.tokens.clear();
    }

    fn deposit(&mut self, tokens: impl Iterator<Item = SecretBytes>) -> u32 {
        let room = (MAX as usize).saturating_sub(self.tokens.len());
        let before = self.tokens.len();
        self.tokens.extend(tokens.take(room));
        (self.tokens.len() - before) as u32
    }

    /// Finalize `batch` from the issuer's `answer` and keep the tokens. Returns how many were
    /// finalized (the wallet keeps up to [`MAX`]).
    pub fn deposit_batch(&mut self, batch: &Batch, answer: &Answer) -> Result<u32, BatchRefused> {
        let tokens = finish(batch, answer, ISSUER_PINS)?;
        let issued = tokens.len() as u32;
        self.deposit(tokens.into_iter());
        Ok(issued)
    }

    /// The oldest token, sealed to `server_token_key`; `None` when the wallet is empty. A seal that
    /// fails (a key that is not one) keeps the token and returns the error: an unsealed token is never
    /// handed out.
    pub fn spend(&mut self, server_token_key: &[u8]) -> Result<Option<Spent>, CryptoError> {
        let Some(record) = self.tokens.front() else {
            return Ok(None);
        };
        let bytes = record.expose();
        let sealed_token = pp_seal_token_bytes(bytes[32..].to_vec(), server_token_key.to_vec())?;
        let nonce = bytes[..32].to_vec();
        self.tokens.pop_front();
        Ok(Some(Spent {
            nonce,
            sealed_token,
        }))
    }
}

/// The finalized records of `batch`. Fewer points than asked is the rest of the hourly cap (the
/// issuer grants `min(asked, room)`); more cannot be finalized. A point that does not finalize is
/// left out; a batch of which none does is refused.
fn finish(
    batch: &Batch,
    answer: &Answer,
    pins: &[(u32, [u8; 32])],
) -> Result<Vec<SecretBytes>, BatchRefused> {
    let issued = answer.evaluated.len();
    if issued == 0 || issued > batch.points.len() {
        return Err(BatchRefused(format!(
            "issued {issued} of {}",
            batch.points.len()
        )));
    }
    let version = answer.key_version;
    match pins.iter().find(|(v, _)| *v == version) {
        Some((_, pin)) => {
            if !answer.server_pubkey.is_empty() && answer.server_pubkey != pin {
                return Err(BatchRefused(format!(
                    "server key is not pinned issuer key v{version}"
                )));
            }
            if answer.dleq_proof.is_empty() {
                return Err(BatchRefused(format!(
                    "pinned issuer key v{version}, no DLEQ proof"
                )));
            }
            if !pp_verify_dleq(
                batch.blinded_points()[..issued].to_vec(),
                answer.evaluated.clone(),
                answer.dleq_proof.clone(),
                pin.to_vec(),
            ) {
                return Err(BatchRefused(format!(
                    "DLEQ proof fails against pinned issuer key v{version}"
                )));
            }
        }
        None => tracing::warn!(
            target: "privacy_pass",
            version,
            "token issuer key not pinned: the batch is not checked against it"
        ),
    }
    let mut records = Vec::with_capacity(issued);
    for (i, point) in answer.evaluated.iter().enumerate() {
        let Ok(point) = <[u8; 32]>::try_from(point.as_slice()) else {
            continue;
        };
        let Ok(factor) = <[u8; 32]>::try_from(batch.factors[i].expose()) else {
            continue;
        };
        let Ok(token) = finalize(&point, &factor, &batch.nonces[i]) else {
            continue;
        };
        let mut record = Vec::with_capacity(RECORD);
        record.extend_from_slice(&batch.nonces[i]);
        record.extend_from_slice(&token);
        records.push(SecretBytes::new(record));
    }
    if records.is_empty() {
        return Err(BatchRefused("no evaluated point finalizes".to_string()));
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::super::{evaluate, issuer_pubkey, server_verify};
    use super::*;

    const K: [u8; 32] = [7u8; 32];

    fn issuer_answer(batch: &Batch, take: usize) -> Answer {
        Answer {
            evaluated: batch.points[..take]
                .iter()
                .map(|b| evaluate(&K, b).unwrap().to_vec())
                .collect(),
            server_pubkey: issuer_pubkey(&K).unwrap().to_vec(),
            dleq_proof: vec![],
            key_version: 9,
        }
    }

    /// The whole round trip with a real issuer key: every token the wallet keeps is one the server
    /// would redeem. Mutations that redden it: the record order swapped; nonce and token from
    /// different points; more points finalized than the issuer answered.
    #[test]
    fn a_batch_finalizes_into_tokens_the_issuer_redeems() {
        let batch = Batch::new(5);
        assert_eq!(batch.blinded_points().len(), 5);
        let mut wallet = Wallet::new();
        assert_eq!(
            wallet.deposit_batch(&batch, &issuer_answer(&batch, 3)),
            Ok(3),
            "fewer than asked is the rest of the hourly cap"
        );
        assert_eq!(wallet.balance(), 3);
        for record in &wallet.tokens {
            let b = record.expose();
            assert!(
                server_verify(b[32..].try_into().unwrap(), b[..32].try_into().unwrap(), &K)
                    .unwrap()
            );
        }
    }

    /// Mutations that redden it: an empty or oversized answer finalized; a batch of which no point
    /// finalizes accepted.
    #[test]
    fn an_answer_that_cannot_be_finalized_is_refused() {
        let batch = Batch::new(2);
        let mut answer = issuer_answer(&batch, 2);
        answer.evaluated.push(answer.evaluated[0].clone());
        assert!(finish(&batch, &answer, &[]).is_err(), "more than asked");
        answer.evaluated.clear();
        assert!(
            matches!(finish(&batch, &answer, &[]), Err(BatchRefused(r)) if r == "issued 0 of 2"),
            "nothing"
        );
        answer.evaluated = vec![vec![0xFF; 32], vec![1; 31]];
        assert!(finish(&batch, &answer, &[]).is_err(), "no point finalizes");
    }

    /// The pin, with the server's golden DLEQ vector (privacy-pass-dleq-v1.md). Mutations that
    /// redden it: the echoed key trusted over the pin; a missing proof accepted; the proof not
    /// checked; an unpinned version refused.
    #[test]
    fn a_pinned_version_needs_a_proof_against_the_pin() {
        use curve25519_dalek::{constants::RISTRETTO_BASEPOINT_POINT, scalar::Scalar};
        let k = Scalar::from_bytes_mod_order(K);
        let r = Scalar::from_bytes_mod_order([3u8; 32]);
        let points: Vec<[u8; 32]> = [b"kat-0", b"kat-1"]
            .iter()
            .map(|l| {
                (r * super::super::hash_to_ristretto(*l))
                    .compress()
                    .to_bytes()
            })
            .collect();
        let batch = Batch {
            points: points.clone(),
            nonces: vec![[1u8; 32], [2u8; 32]],
            factors: vec![SecretBytes::from_slice(r.as_bytes()); 2],
        };
        let pin = (RISTRETTO_BASEPOINT_POINT * k).compress().to_bytes();
        let pins = [(1u32, pin)];
        let proof: Vec<u8> = (0..64)
            .map(|i| {
                u8::from_str_radix(
                    &"a5fc43539f4acf319af0035bc73a19006588f75a5d425fc3039e906597c08d06bfa8b0cd50bb08d6d7bcb90dae2222fd2384e8404de57260fd412f729d29ab08"[2 * i..2 * i + 2],
                    16,
                )
                .unwrap()
            })
            .collect();
        let good = Answer {
            evaluated: points
                .iter()
                .map(|b| evaluate(&K, b).unwrap().to_vec())
                .collect(),
            server_pubkey: pin.to_vec(),
            dleq_proof: proof,
            key_version: 1,
        };
        assert_eq!(finish(&batch, &good, &pins).map(|t| t.len()), Ok(2));

        let echoed_other = Answer {
            server_pubkey: issuer_pubkey(&[8u8; 32]).unwrap().to_vec(),
            ..clone(&good)
        };
        assert!(
            finish(&batch, &echoed_other, &pins).is_err(),
            "echoed key is not the pin"
        );
        let no_proof = Answer {
            dleq_proof: vec![],
            ..clone(&good)
        };
        assert!(
            matches!(finish(&batch, &no_proof, &pins), Err(BatchRefused(r)) if r.contains("no DLEQ proof")),
            "pinned, no proof"
        );
        let mut tampered = clone(&good);
        tampered.dleq_proof[0] ^= 1;
        assert!(finish(&batch, &tampered, &pins).is_err(), "proof fails");
        let unpinned = Answer {
            key_version: 2,
            dleq_proof: vec![],
            ..clone(&good)
        };
        assert!(
            finish(&batch, &unpinned, &pins).is_ok(),
            "unpinned: unchecked"
        );
    }

    fn clone(a: &Answer) -> Answer {
        Answer {
            evaluated: a.evaluated.clone(),
            server_pubkey: a.server_pubkey.clone(),
            dleq_proof: a.dleq_proof.clone(),
            key_version: a.key_version,
        }
    }

    /// Android sent a token unsealed when the key was not held; construct-client lost one whose seal
    /// failed. Mutations that redden it: the token popped before the seal; the newest spent first;
    /// the plain token handed out.
    #[test]
    fn a_token_leaves_the_wallet_only_sealed_and_oldest_first() {
        let mut wallet = Wallet::new();
        let mut packed = vec![1u8; 32];
        packed.extend([2u8; 32]);
        packed.extend([3u8; 32]);
        packed.extend([4u8; 32]);
        assert_eq!(wallet.import_earlier(&packed), 2);

        assert!(wallet.spend(&[0u8; 31]).is_err(), "not a key");
        assert_eq!(wallet.balance(), 2, "a failed seal keeps the token");

        let server_key =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([5u8; 32]));
        let spent = wallet.spend(server_key.as_bytes()).unwrap().unwrap();
        assert_eq!(spent.nonce, vec![1u8; 32], "oldest first");
        assert_ne!(&spent.sealed_token[..], &[2u8; 32][..]);
        assert!(spent.sealed_token.len() > 32);
        assert_eq!(wallet.balance(), 1);
        wallet.spend(server_key.as_bytes()).unwrap().unwrap();
        assert!(wallet.spend(server_key.as_bytes()).unwrap().is_none());
    }

    /// Mutations that redden it: the cap not applied on deposit or import; a partial record read.
    #[test]
    fn the_wallet_holds_at_most_max_and_reads_whole_records_only() {
        let mut wallet = Wallet::new();
        assert_eq!(wallet.import_earlier(&[0u8; 65]), 0);
        let packed = vec![9u8; RECORD * (MAX as usize + 3)];
        assert_eq!(wallet.import_earlier(&packed), MAX);
        assert_eq!(wallet.import_earlier(&packed[..RECORD]), 0);
        assert_eq!(wallet.balance(), MAX);
        wallet.forget();
        assert_eq!(wallet.balance(), 0);
    }

    /// Mutations that redden it: the message type not checked; the order lost.
    #[test]
    fn the_wallet_is_kept_as_its_own_cfe_type() {
        let mut wallet = Wallet::new();
        let mut packed = vec![1u8; RECORD];
        packed.extend(vec![2u8; RECORD]);
        wallet.import_earlier(&packed);
        let kept = wallet.to_kept().unwrap();
        assert_eq!(
            cfe::decode(&kept).unwrap().msg_type,
            CfeMessageType::PrivacyPassWallet
        );
        let back = Wallet::from_kept(&kept);
        assert_eq!(back.balance(), 2);
        assert_eq!(back.tokens[0].expose(), &[1u8; RECORD][..]);

        let other =
            cfe::encode(CfeMessageType::MailboxGapNotice, &Kept { tokens: vec![] }).unwrap();
        assert_eq!(Wallet::from_kept(&other).balance(), 0);
        assert_eq!(Wallet::from_kept(b"[{\"n\":\"\"}]").balance(), 0);
    }

    /// A kept wallet is this device's own, but a record of another length would make `spend` slice
    /// out of bounds. Mutations that redden it: the length filter or the cap dropped on read.
    #[test]
    fn a_kept_wallet_reads_whole_records_up_to_max() {
        let mut tokens = vec![SecretBytes::from_slice(&[1u8; 3])];
        tokens.extend((0..MAX as usize + 1).map(|_| SecretBytes::from_slice(&[2u8; RECORD])));
        let kept = cfe::encode(CfeMessageType::PrivacyPassWallet, &Kept { tokens }).unwrap();
        let mut wallet = Wallet::from_kept(&kept);
        assert_eq!(wallet.balance(), MAX);
        let server_key =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([5u8; 32]));
        assert_eq!(
            wallet.spend(server_key.as_bytes()).unwrap().unwrap().nonce,
            vec![2u8; 32]
        );
    }

    /// The reading of an earlier build's wallet is temporary (AGENTS.md, Binary data): this goes red
    /// on the day it should be gone, with `import_earlier` and the clients' calls to it.
    #[test]
    fn earlier_wallet_reading_has_an_end() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(
            now < EARLIER_WALLET_READ_UNTIL,
            "remove Wallet::import_earlier and its callers on iOS, Android and construct-client"
        );
    }
}
