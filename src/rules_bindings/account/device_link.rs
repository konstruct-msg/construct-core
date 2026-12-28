use crate::device_link_qr;
use crate::uniffi_bindings::CryptoError;

pub fn device_sign_in_message(device_id: String, timestamp: i64) -> Vec<u8> {
    crate::device_id::sign_in_message(&device_id, timestamp)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionTokenClaims {
    pub user_id: Option<String>,
    pub issued_at: Option<i64>,
}

pub fn session_token_claims(token: String) -> Option<SessionTokenClaims> {
    let claims = crate::session_token::claims(&token)?;
    Some(SessionTokenClaims {
        user_id: claims.user_id,
        issued_at: claims.issued_at,
    })
}

pub fn device_link_start_cursor(access_token: String) -> Option<String> {
    crate::session_token::start_cursor(&access_token)
}

/// No `Debug`, as `device_link_qr::LinkQr`.
#[derive(Clone, PartialEq, Eq)]
pub enum DeviceLinkQr {
    Offer {
        token: String,
        fingerprint: Option<Vec<u8>>,
        secret: Option<Vec<u8>>,
    },
    JoinRequest {
        device_id: String,
        identity_public: Vec<u8>,
        fingerprint: Option<Vec<u8>>,
        secret: Option<Vec<u8>>,
        name: String,
        platform: String,
    },
}

fn key32(bytes: &[u8]) -> Result<&[u8; 32], CryptoError> {
    bytes.try_into().map_err(|_| CryptoError::InvalidKeyData)
}

pub fn device_link_offer_qr(
    token: String,
    fingerprint: Option<Vec<u8>>,
    secret: Vec<u8>,
) -> Result<String, CryptoError> {
    let fingerprint = fingerprint.as_deref().map(key32).transpose()?;
    Ok(device_link_qr::offer(&token, fingerprint, key32(&secret)?))
}

pub fn device_join_request_qr(
    identity_public: Vec<u8>,
    hybrid_public: Vec<u8>,
    secret: Vec<u8>,
    name: String,
    platform: String,
) -> Result<String, CryptoError> {
    let identity_public = key32(&identity_public)?;
    Ok(device_link_qr::join_request(
        identity_public,
        &hybrid_public,
        key32(&secret)?,
        &name,
        &platform,
    ))
}

pub fn read_device_link_qr(text: String) -> Option<DeviceLinkQr> {
    Some(match device_link_qr::read(&text)? {
        device_link_qr::LinkQr::Offer {
            token,
            fingerprint,
            secret,
        } => DeviceLinkQr::Offer {
            token,
            fingerprint: fingerprint.map(Into::into),
            secret: secret.map(Into::into),
        },
        device_link_qr::LinkQr::JoinRequest {
            device_id,
            identity_public,
            fingerprint,
            secret,
            name,
            platform,
        } => DeviceLinkQr::JoinRequest {
            device_id,
            identity_public: identity_public.into(),
            fingerprint: fingerprint.map(Into::into),
            secret: secret.map(Into::into),
            name,
            platform,
        },
    })
}

pub struct DeviceCheckCode {
    pub device_id: String,
    pub fingerprint: Vec<u8>,
}

pub struct TakeChatCode {
    pub device_id: String,
    pub fingerprint: Vec<u8>,
    pub secret: Vec<u8>,
}

pub fn read_take_chat_qr(text: String) -> Option<TakeChatCode> {
    let code = device_link_qr::read_take_chat(&text)?;
    Some(TakeChatCode {
        device_id: code.device_id,
        fingerprint: code.fingerprint.into(),
        secret: code.secret.into(),
    })
}

pub fn read_device_check_qr(text: String) -> Option<DeviceCheckCode> {
    let code = device_link_qr::read_check(&text)?;
    Some(DeviceCheckCode {
        device_id: code.device_id,
        fingerprint: code.fingerprint.into(),
    })
}
