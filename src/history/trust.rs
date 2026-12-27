//! Whether to believe the device at the other end of a transfer: the one it comes from, or the
//! one our own history is about to be sent to.
//!
//! The link QR vouches for one device. From there the devices of the account answer for each
//! other: a device is believed when a certificate leads to it from the one the QR named or from
//! this one (`construct-docs/decisions/devices-of-an-account-sign-each-other.md`). iOS decided
//! this in `HistorySource.swift` first (TODO 460).

use crate::crypto::device_certificate::{DeviceVerdict, OfferedDevice};

use super::HistoryFailure;
use super::discovery::qr_fingerprint;
use super::frames::{KnownKeys, Pin};
use super::session::DeviceKeys;

/// The keys to hold a frame of `device` to, and what the frame has to show. `account` is what the
/// directory lists for our account now, `held` the pin this device keeps. `None`: the account has
/// no such device.
///
/// A device that is neither the pinned one nor vouched for gets the held pin, and the frame check
/// refuses it by that: `QrPinMismatch` against a fingerprint, `QrPinAbsent` against nothing.
pub(super) fn believe(
    keys: &dyn DeviceKeys,
    device: &str,
    account: &[OfferedDevice<'_>],
    held: &Pin,
) -> Result<Option<(KnownKeys, Pin)>, HistoryFailure> {
    let Some(at) = account.iter().position(|d| d.device_id == device) else {
        return Ok(None);
    };
    let fingerprint =
        |d: &OfferedDevice<'_>| qr_fingerprint(d.keys.identity_public, d.keys.hybrid_public);
    let own = qr_fingerprint(&keys.identity_public()?, &keys.hybrid_public()?);
    let trusted: Vec<String> = account
        .iter()
        .filter(|d| {
            let shown = fingerprint(d);
            shown == own || matches!(held, Pin::Fingerprint(pinned) if *pinned == shown)
        })
        .map(|d| d.device_id.to_owned())
        .collect();
    // A certificate and nothing else: with nobody trusted the judge calls every device the first
    // of its account, and that is the directory's word again.
    let vouched = matches!(
        keys.judge_account(&trusted, account).get(at),
        Some(DeviceVerdict::Vouched { .. })
    );
    let listed = &account[at];
    let known = KnownKeys {
        identity_public: listed.keys.identity_public.to_vec(),
        hybrid_public: listed.keys.hybrid_public.to_vec(),
    };
    let pin = if vouched {
        Pin::Fingerprint(fingerprint(listed))
    } else {
        held.clone()
    };
    Ok(Some((known, pin)))
}
