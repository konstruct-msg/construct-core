//! Contact invites: a device-signed, one-time capability to open a conversation, protocol v5 in
//! the compact `CIv1` container.
//!
//! Until 0.88 every client carried this whole format itself (iOS `InviteObject`, Android
//! `InviteObject`, construct-client `invite.rs`), held together by
//! `construct-protos/conformance/knst_invite.json` (vendored in `tests/conformance/`), and they had
//! drifted: iOS judged a five-minute QR invite by the twelve-hour link life. The format, its
//! checks and the verification are here now; a client fetches the inviter's keys and asks.
//!
//! - Canonical (signed) string: `v|jti|uuid|device_id|server|ts|un|ttl|hex(addr)`, UUIDs lower
//!   case, `un` empty when absent. It must equal construct-server's `InviteToken::canonical_string`.
//! - Layout: `"CIv1" | flags u8 | v u8 | jti[16] | uuid[16] | device_id[16] | ts u64 BE | sig[64] |
//!   server_len u8 | server | [un_len u8 | un, when flags & 1] | ttl u32 BE | addr[32]`; nothing
//!   follows `addr`.
//! - Only v5 is read or minted (`decisions/invite-carries-the-account-address.md`).
//! - An invite lives `min(ttl, LINK_TTL_SECONDS)` from `ts`: the server clamps a longer one, so a
//!   client does the same.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, VerifyingKey};

pub const VERSION: u8 = 5;
/// What a QR shows: it is on a screen, scanned within minutes.
pub const QR_TTL_SECONDS: u32 = 300;
/// A link travels through other apps, so it lives longer. Equals construct-server's
/// `INVITE_TTL_SECONDS`, the most any invite is worth.
pub const LINK_TTL_SECONDS: u32 = 43_200;
/// The server refuses a shorter life.
pub const MIN_TTL_SECONDS: u32 = 60;
/// How far ahead of us an issuer's clock may run.
pub const MAX_FUTURE_SKEW_SECONDS: i64 = 300;
/// An account address is an Ed25519 public key.
pub const ADDR_LEN: usize = 32;

const MAGIC: &[u8; 4] = b"CIv1";
const FLAG_HAS_USERNAME: u8 = 0x01;
const DEVICE_ID_LEN: usize = 16;
const SIG_LEN: usize = 64;

/// One invite, as signed. `sig` is empty in a draft (`draft`), before the device signs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invite {
    pub v: u8,
    pub jti: String,
    /// The issuing account (`ServerUserId`): the redeemer opens a chat with it.
    pub uuid: String,
    /// The issuing device, 32 lower-case hex: SHA-256(identity public key)[..16].
    pub device_id: String,
    pub server: String,
    /// Unix seconds when it was minted.
    pub ts: i64,
    pub sig: Vec<u8>,
    /// A name to show before any session exists; signed.
    pub un: Option<String>,
    pub ttl: u32,
    /// The issuing account's address; signed.
    pub addr: Vec<u8>,
}

/// Why an invite was refused, by what a person can do about it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InviteError {
    /// Made by a newer app: updating this one is the fix.
    #[error("invite v{0}: made by a newer app")]
    NewerVersion(u8),
    /// Not an invite, cut short, or a field that cannot be: nothing the person can fix.
    #[error("malformed invite: {0}")]
    Malformed(&'static str),
    #[error("invite expired")]
    Expired,
    /// The device the server names for the inviter is not the one that signed.
    #[error("invite device does not match the inviter's identity key")]
    DeviceMismatch,
    #[error("invite signature does not verify")]
    BadSignature,
}

type Result<T> = std::result::Result<T, InviteError>;

impl Invite {
    /// The string the issuing device signs.
    pub fn canonical(&self) -> Result<String> {
        self.check_fields(false)?;
        Ok(format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}",
            self.v,
            self.jti.to_lowercase(),
            self.uuid.to_lowercase(),
            self.device_id,
            self.server,
            self.ts,
            self.un.as_deref().unwrap_or(""),
            self.ttl,
            hex::encode(&self.addr)
        ))
    }

    /// The `CIv1` bytes: what a QR carries and, in base64url, a link.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.check_fields(true)?;
        let un = self.un.as_deref().filter(|s| !s.is_empty());
        let mut out = Vec::with_capacity(180);
        out.extend_from_slice(MAGIC);
        out.push(if un.is_some() { FLAG_HAS_USERNAME } else { 0 });
        out.push(self.v);
        out.extend_from_slice(&uuid_bytes(&self.jti).ok_or(InviteError::Malformed("jti"))?);
        out.extend_from_slice(&uuid_bytes(&self.uuid).ok_or(InviteError::Malformed("uuid"))?);
        out.extend_from_slice(
            &hex::decode(&self.device_id).map_err(|_| InviteError::Malformed("device id"))?,
        );
        out.extend_from_slice(&(self.ts as u64).to_be_bytes());
        out.extend_from_slice(&self.sig);
        out.push(self.server.len() as u8);
        out.extend_from_slice(self.server.as_bytes());
        if let Some(un) = un {
            out.push(un.len() as u8);
            out.extend_from_slice(un.as_bytes());
        }
        out.extend_from_slice(&self.ttl.to_be_bytes());
        out.extend_from_slice(&self.addr);
        Ok(out)
    }

    /// base64url without padding over `encode`, for a link or a pasted code.
    pub fn text(&self) -> Result<String> {
        Ok(URL_SAFE_NO_PAD.encode(self.encode()?))
    }

    /// The link a person shares: it opens the app where it is installed and the issuer's server's
    /// page otherwise.
    pub fn link(&self) -> Result<String> {
        Ok(format!(
            "https://{}/add?invite={}",
            self.server,
            self.text()?
        ))
    }

    /// Unix seconds after which it is worth nothing.
    pub fn expires_at(&self) -> i64 {
        self.ts.saturating_add(i64::from(effective_ttl(self.ttl)))
    }

    /// Whether it may be redeemed at `now` (Unix seconds), judged by its own life.
    pub fn check_time(&self, now: i64) -> Result<()> {
        if self.ts > now.saturating_add(MAX_FUTURE_SKEW_SECONDS) {
            return Err(InviteError::Malformed("minted in the future"));
        }
        if now > self.expires_at() {
            return Err(InviteError::Expired);
        }
        Ok(())
    }

    /// Everything a redeemer checks before it trusts the invite: its life, that the device the
    /// server names for the inviter (`identity_public`) is the one in the invite, and the
    /// signature under that device's `verifying_key` — which covers `addr`. The server's own
    /// check at redeem burns the `jti`; it is not the authority on the signature.
    pub fn verify(&self, verifying_key: &[u8], identity_public: &[u8], now: i64) -> Result<()> {
        self.check_fields(true)?;
        self.check_time(now)?;
        if crate::device_id::derive_device_id(identity_public) != self.device_id {
            return Err(InviteError::DeviceMismatch);
        }
        self.check_signature(&self.sig, verifying_key)
    }

    /// The draft signed by `signature`, once it verifies under `verifying_key`.
    pub fn signed(&self, signature: &[u8], verifying_key: &[u8]) -> Result<Invite> {
        self.check_signature(signature, verifying_key)?;
        Ok(Invite {
            sig: signature.to_vec(),
            ..self.clone()
        })
    }

    fn check_signature(&self, signature: &[u8], verifying_key: &[u8]) -> Result<()> {
        let key: [u8; 32] = verifying_key
            .try_into()
            .map_err(|_| InviteError::BadSignature)?;
        let key = VerifyingKey::from_bytes(&key).map_err(|_| InviteError::BadSignature)?;
        let sig: [u8; SIG_LEN] = signature
            .try_into()
            .map_err(|_| InviteError::BadSignature)?;
        key.verify_strict(self.canonical()?.as_bytes(), &Signature::from_bytes(&sig))
            .map_err(|_| InviteError::BadSignature)
    }

    /// The checks that need no clock and no key.
    fn check_fields(&self, signed: bool) -> Result<()> {
        if self.v != VERSION {
            return Err(version_error(self.v));
        }
        if uuid_bytes(&self.jti).is_none() {
            return Err(InviteError::Malformed("jti"));
        }
        if uuid_bytes(&self.uuid).is_none() {
            return Err(InviteError::Malformed("uuid"));
        }
        if !is_device_id(&self.device_id) {
            return Err(InviteError::Malformed("device id"));
        }
        if self.server.is_empty() || self.server.len() > 255 || !self.server.contains('.') {
            return Err(InviteError::Malformed("server"));
        }
        if self.ts <= 0 {
            return Err(InviteError::Malformed("timestamp"));
        }
        if signed && self.sig.len() != SIG_LEN {
            return Err(InviteError::Malformed("signature"));
        }
        if self.un.as_deref().is_some_and(|un| un.len() > 255) {
            return Err(InviteError::Malformed("username"));
        }
        if self.ttl < MIN_TTL_SECONDS {
            return Err(InviteError::Malformed("ttl below the floor"));
        }
        if self.addr.len() != ADDR_LEN {
            return Err(InviteError::Malformed("address"));
        }
        Ok(())
    }
}

/// How long an invite stated to live `ttl` seconds is worth: the server clamps it to its maximum.
pub fn effective_ttl(ttl: u32) -> u32 {
    ttl.min(LINK_TTL_SECONDS)
}

/// An unsigned invite from this device, for it to sign (`OrchestratorCore.sign_with_device_key`
/// over `canonical`) and then `signed`. `jti` is fresh; `server` may be a URL.
pub fn draft(
    user_id: &str,
    device_id: &str,
    server: &str,
    username: Option<&str>,
    ttl: u32,
    addr: &[u8],
    now: i64,
) -> Result<Invite> {
    let invite = Invite {
        v: VERSION,
        jti: random_uuid(),
        uuid: user_id.to_lowercase(),
        device_id: device_id.to_lowercase(),
        server: normalize_server(server),
        ts: now,
        sig: Vec::new(),
        un: username
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        ttl,
        addr: addr.to_vec(),
    };
    invite.check_fields(false)?;
    Ok(invite)
}

/// `CIv1` bytes, as a QR in byte mode carries them. Every check but the clock and the signature.
pub fn decode(data: &[u8]) -> Result<Invite> {
    let mut r = Reader { data, at: 0 };
    if r.take(4)? != MAGIC {
        return Err(InviteError::Malformed("not an invite"));
    }
    let flags = r.u8()?;
    let v = r.u8()?;
    // Before reading on: an older layout has other fields where v5 has these, and reading it as
    // v5 would fail somewhere arbitrary.
    if v != VERSION {
        return Err(version_error(v));
    }
    let jti = uuid_string(r.take(16)?);
    let uuid = uuid_string(r.take(16)?);
    let device_id = hex::encode(r.take(DEVICE_ID_LEN)?);
    let ts = i64::try_from(r.u64()?).map_err(|_| InviteError::Malformed("timestamp"))?;
    let sig = r.take(SIG_LEN)?.to_vec();
    let server_len = usize::from(r.u8()?);
    let server = utf8(r.take(server_len)?, "server")?;
    let un = if flags & FLAG_HAS_USERNAME != 0 {
        let n = usize::from(r.u8()?);
        Some(utf8(r.take(n)?, "username")?)
    } else {
        None
    };
    let ttl = r.u32()?;
    let addr = r.take(ADDR_LEN)?.to_vec();
    if r.at != data.len() {
        return Err(InviteError::Malformed("trailing bytes"));
    }
    let invite = Invite {
        v,
        jti,
        uuid,
        device_id,
        server,
        ts,
        sig,
        un,
        ttl,
        addr,
    };
    invite.check_fields(true)?;
    Ok(invite)
}

/// An invite as a person hands it over in text: a link (`https://…/add?invite=…`,
/// `konstruct://add?invite=…`, `…/add/<code>`) or the code alone, in base64url or base64.
pub fn parse(text: &str) -> Result<Invite> {
    let text = text.trim();
    let code = invite_param(text)
        .or_else(|| add_path(text))
        .unwrap_or(text);
    let bytes = [URL_SAFE_NO_PAD, URL_SAFE, STANDARD, STANDARD_NO_PAD]
        .iter()
        .find_map(|engine| engine.decode(code).ok())
        .ok_or(InviteError::Malformed("not an invite"))?;
    decode(&bytes)
}

/// `scheme://host`, a trailing slash and the default port off: the host the invite names.
pub fn normalize_server(server: &str) -> String {
    let s = server.trim();
    let s = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .unwrap_or(s);
    let s = s.trim_end_matches('/');
    s.strip_suffix(":443").unwrap_or(s).to_string()
}

fn invite_param(text: &str) -> Option<&str> {
    let start = text.find("invite=")? + "invite=".len();
    let rest = &text[start..];
    Some(&rest[..rest.find(['&', '#']).unwrap_or(rest.len())])
}

fn add_path(text: &str) -> Option<&str> {
    if !text.contains("://") {
        return None;
    }
    let start = text.find("/add/")? + "/add/".len();
    let rest = &text[start..];
    let code = rest[..rest.find(['?', '#']).unwrap_or(rest.len())].trim_end_matches('/');
    (!code.is_empty()).then_some(code)
}

fn version_error(v: u8) -> InviteError {
    if v > VERSION {
        InviteError::NewerVersion(v)
    } else {
        InviteError::Malformed("an older invite version")
    }
}

fn is_device_id(s: &str) -> bool {
    s.len() == DEVICE_ID_LEN * 2 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn uuid_bytes(s: &str) -> Option<[u8; 16]> {
    let hex: String = s.chars().filter(|&c| c != '-').collect();
    let groups: Vec<usize> = s.split('-').map(str::len).collect();
    if groups != [8, 4, 4, 4, 12] {
        return None;
    }
    hex::decode(hex).ok()?.try_into().ok()
}

fn uuid_string(b: &[u8]) -> String {
    let h = hex::encode(b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

fn random_uuid() -> String {
    use rand::RngCore as _;
    let mut b = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    uuid_string(&b)
}

fn utf8(b: &[u8], field: &'static str) -> Result<String> {
    String::from_utf8(b.to_vec()).map_err(|_| InviteError::Malformed(field))
}

struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).filter(|&e| e <= self.data.len());
        let end = end.ok_or(InviteError::Malformed("cut short"))?;
        let slice = &self.data[self.at..end];
        self.at = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().expect("4 bytes"),
        ))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().expect("8 bytes"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    const VECTORS: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/conformance/knst_invite.json"
    ));

    fn vectors() -> serde_json::Value {
        serde_json::from_str(VECTORS).unwrap()
    }

    fn signing_key() -> SigningKey {
        let seed = hex::decode(vectors()["signing_seed"].as_str().unwrap()).unwrap();
        SigningKey::from_bytes(&seed.try_into().unwrap())
    }

    fn with_username() -> (Invite, Vec<u8>) {
        let case = &vectors()["valid"][0];
        let binary = hex::decode(case["binary"].as_str().unwrap()).unwrap();
        (decode(&binary).unwrap(), binary)
    }

    /// The bytes, the canonical string and the signature every client and the server are held to.
    #[test]
    fn the_shared_vectors_read_sign_and_write_back() {
        let doc = vectors();
        let sk = signing_key();
        for case in doc["valid"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let f = &case["fields"];
            let binary = hex::decode(case["binary"].as_str().unwrap()).unwrap();
            let invite = decode(&binary).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(invite.jti, f["jti"].as_str().unwrap(), "{name}");
            assert_eq!(invite.uuid, f["uuid"].as_str().unwrap(), "{name}");
            assert_eq!(invite.device_id, f["device_id"].as_str().unwrap(), "{name}");
            assert_eq!(invite.server, f["server"].as_str().unwrap(), "{name}");
            assert_eq!(invite.ts, f["ts"].as_i64().unwrap(), "{name}");
            assert_eq!(u64::from(invite.ttl), f["ttl"].as_u64().unwrap(), "{name}");
            assert_eq!(
                hex::encode(&invite.addr),
                f["addr"].as_str().unwrap(),
                "{name}"
            );
            assert_eq!(invite.un.as_deref(), f["un"].as_str(), "{name}");
            let canonical = invite.canonical().unwrap();
            assert_eq!(canonical, case["canonical"].as_str().unwrap(), "{name}");
            let sig = sk.sign(canonical.as_bytes()).to_bytes();
            assert_eq!(
                hex::encode(sig),
                case["signature"].as_str().unwrap(),
                "{name}"
            );
            assert_eq!(invite.sig, sig.to_vec(), "{name}");
            assert_eq!(invite.encode().unwrap(), binary, "{name}: written back");
            let vk = hex::decode(case["verifying_key"].as_str().unwrap()).unwrap();
            invite.check_signature(&invite.sig, &vk).unwrap();
        }
        for case in doc["refused"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let binary = hex::decode(case["binary"].as_str().unwrap()).unwrap();
            assert!(decode(&binary).is_err(), "{name} must be refused");
        }
    }

    #[test]
    fn a_newer_version_asks_for_an_update_and_an_older_one_is_damaged() {
        let (_, mut binary) = with_username();
        binary[5] = 6;
        assert_eq!(decode(&binary), Err(InviteError::NewerVersion(6)));
        binary[5] = 4;
        assert!(matches!(decode(&binary), Err(InviteError::Malformed(_))));
    }

    #[test]
    fn a_username_that_is_not_utf8_is_refused_not_dropped() {
        let (_, mut binary) = with_username();
        let at = binary.windows(5).position(|w| w == b"alice").unwrap();
        binary[at] = 0xff;
        assert_eq!(decode(&binary), Err(InviteError::Malformed("username")));
    }

    #[test]
    fn a_server_without_a_dot_is_refused() {
        let (mut invite, _) = with_username();
        invite.server = "localhost".into();
        assert_eq!(invite.encode(), Err(InviteError::Malformed("server")));
    }

    #[test]
    fn a_ttl_below_the_floor_is_refused() {
        let (mut invite, _) = with_username();
        invite.ttl = MIN_TTL_SECONDS - 1;
        assert!(decode(&invite.clone().bytes_ignoring_ttl_floor()).is_err());
        invite.ttl = MIN_TTL_SECONDS;
        assert!(decode(&invite.encode().unwrap()).is_ok());
    }

    impl Invite {
        /// The bytes `encode` writes, without its checks: a refused invite as a peer could send it.
        fn bytes_ignoring_ttl_floor(self) -> Vec<u8> {
            let ttl = self.ttl;
            let mut ok = self;
            ok.ttl = MIN_TTL_SECONDS;
            let mut bytes = ok.encode().unwrap();
            let at = bytes.len() - ADDR_LEN - 4;
            bytes[at..at + 4].copy_from_slice(&ttl.to_be_bytes());
            bytes
        }
    }

    /// iOS judged every invite by the twelve-hour link life until 0.88, so a QR expired five
    /// minutes ago still verified there and failed at the server instead.
    #[test]
    fn an_invite_lives_by_its_own_ttl() {
        let (mut invite, _) = with_username();
        invite.ttl = QR_TTL_SECONDS;
        let at = invite.ts + i64::from(QR_TTL_SECONDS);
        assert_eq!(invite.check_time(at), Ok(()));
        assert_eq!(invite.check_time(at + 1), Err(InviteError::Expired));
    }

    #[test]
    fn a_longer_ttl_than_the_server_allows_is_clamped() {
        let (mut invite, _) = with_username();
        invite.ttl = LINK_TTL_SECONDS * 2;
        assert_eq!(invite.expires_at(), invite.ts + i64::from(LINK_TTL_SECONDS));
        assert_eq!(effective_ttl(LINK_TTL_SECONDS + 1), LINK_TTL_SECONDS);
        assert_eq!(effective_ttl(QR_TTL_SECONDS), QR_TTL_SECONDS);
    }

    #[test]
    fn an_invite_from_further_ahead_than_the_skew_is_refused() {
        let (invite, _) = with_username();
        let now = invite.ts - MAX_FUTURE_SKEW_SECONDS;
        assert_eq!(invite.check_time(now), Ok(()));
        assert!(matches!(
            invite.check_time(now - 1),
            Err(InviteError::Malformed(_))
        ));
    }

    #[test]
    fn verify_checks_the_device_the_server_names_and_the_signature() {
        let sk = signing_key();
        let vk = sk.verifying_key().to_bytes();
        let identity = [7u8; 32];
        let device = crate::device_id::derive_device_id(&identity);
        let addr = [0x3d; ADDR_LEN];
        let draft = draft(
            "14F28D31-5B2A-4C1E-9A3D-6F0E2B7C8D90",
            &device,
            "https://konstruct.cc/",
            Some("  alice "),
            QR_TTL_SECONDS,
            &addr,
            1_790_000_000,
        )
        .unwrap();
        assert_eq!(draft.uuid, "14f28d31-5b2a-4c1e-9a3d-6f0e2b7c8d90");
        assert_eq!(draft.server, "konstruct.cc");
        assert_eq!(draft.un.as_deref(), Some("alice"));
        let sig = sk.sign(draft.canonical().unwrap().as_bytes()).to_bytes();
        let invite = draft.signed(&sig, &vk).unwrap();
        let now = invite.ts + 10;
        assert_eq!(invite.verify(&vk, &identity, now), Ok(()));
        assert_eq!(
            invite.verify(&vk, &[8u8; 32], now),
            Err(InviteError::DeviceMismatch)
        );
        let other = SigningKey::from_bytes(&[9u8; 32])
            .verifying_key()
            .to_bytes();
        assert_eq!(
            invite.verify(&other, &identity, now),
            Err(InviteError::BadSignature)
        );
        let mut moved = invite.clone();
        moved.addr = vec![0x3e; ADDR_LEN];
        assert_eq!(
            moved.verify(&vk, &identity, now),
            Err(InviteError::BadSignature)
        );
        assert_eq!(
            invite.verify(&vk, &identity, invite.expires_at() + 1),
            Err(InviteError::Expired)
        );
    }

    #[test]
    fn a_draft_cannot_be_signed_by_another_key() {
        let (invite, _) = with_username();
        let draft = Invite {
            sig: Vec::new(),
            ..invite
        };
        let other = SigningKey::from_bytes(&[9u8; 32]);
        let sig = other.sign(draft.canonical().unwrap().as_bytes()).to_bytes();
        let vk = signing_key().verifying_key().to_bytes();
        assert_eq!(draft.signed(&sig, &vk), Err(InviteError::BadSignature));
    }

    /// A draft has no signature yet; written out, it would be an invite nobody can verify.
    #[test]
    fn a_draft_is_not_written_out_unsigned() {
        let (invite, _) = with_username();
        let draft = Invite {
            sig: Vec::new(),
            ..invite
        };
        assert_eq!(draft.encode(), Err(InviteError::Malformed("signature")));
        assert!(draft.canonical().is_ok(), "but it can be signed");
    }

    #[test]
    fn two_drafts_get_two_jtis() {
        let a = draft(
            "14f28d31-5b2a-4c1e-9a3d-6f0e2b7c8d90",
            "6f5e37ac1b2c3d4e5f60718293a4b5c6",
            "konstruct.cc",
            None,
            QR_TTL_SECONDS,
            &[1; ADDR_LEN],
            1,
        )
        .unwrap();
        let b = draft(
            "14f28d31-5b2a-4c1e-9a3d-6f0e2b7c8d90",
            "6f5e37ac1b2c3d4e5f60718293a4b5c6",
            "konstruct.cc",
            None,
            QR_TTL_SECONDS,
            &[1; ADDR_LEN],
            1,
        )
        .unwrap();
        assert_ne!(a.jti, b.jti);
        assert_eq!(&a.jti[14..15], "4", "a v4 UUID");
    }

    #[test]
    fn every_way_a_person_hands_an_invite_over_reads() {
        let (invite, _) = with_username();
        let code = invite.text().unwrap();
        let std = STANDARD.encode(invite.encode().unwrap());
        for text in [
            invite.link().unwrap(),
            format!("konstruct://add?invite={code}"),
            format!("https://konstruct.cc/add?invite={code}&src=qr"),
            format!("https://konstruct.cc/add?invite={code}#top"),
            format!("https://konstruct.cc/add/{code}"),
            format!("https://konstruct.cc/add/{code}/?x=1"),
            format!("  {code}\n"),
            std,
        ] {
            assert_eq!(parse(&text).as_ref(), Ok(&invite), "{text}");
        }
        assert!(parse("hardwax").is_err());
        assert!(parse("https://konstruct.cc/add?invite=").is_err());
    }

    #[test]
    fn the_link_names_the_issuers_server() {
        let (invite, _) = with_username();
        assert!(
            invite
                .link()
                .unwrap()
                .starts_with("https://konstruct.cc/add?invite=Q0l2MQ")
        );
    }

    #[test]
    fn a_server_url_becomes_its_host() {
        assert_eq!(
            normalize_server(" https://ams.konstruct.cc:443/ "),
            "ams.konstruct.cc"
        );
        assert_eq!(normalize_server("http://konstruct.cc"), "konstruct.cc");
        assert_eq!(normalize_server("konstruct.cc:8443"), "konstruct.cc:8443");
    }
}
