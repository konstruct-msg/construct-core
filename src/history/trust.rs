//! Whether to believe the device at the other end of a transfer: the one it comes from, or the
//! one our own history is about to be sent to.
//!
//! A code names a device to this one: the link QR, or later a check code ([`check`]). From there the
//! devices of the account answer for each other: a device is believed when a certificate leads to
//! it from one a code named or from this one
//! (`construct-docs/decisions/devices-of-an-account-sign-each-other.md`). A certificate leads down
//! only, from the device that linked to the one it linked, so a device linked through a second one
//! refuses the first until it is shown its code (TODO 465).

use crate::crypto::device_certificate::{DeviceVerdict, OfferedDevice};

use super::HistoryFailure;
use super::discovery::qr_fingerprint;
use super::frames::KnownKeys;
use super::pins::Pins;
use super::session::DeviceKeys;
use crate::device_id::derive_device_id;
use crate::device_link_qr::CheckCode;

/// The keys to hold a frame of `device` to, and what the frame has to show. `account` is what the
/// directory lists for our account now, `held` the pins this device keeps. `None`: the account has
/// no such device.
///
/// A device that is neither pinned nor vouched for gets the held pins, and the frame check refuses
/// it by those: `QrPinMismatch` against other devices, `QrPinAbsent` against none.
pub(super) fn believe(
    keys: &dyn DeviceKeys,
    device: &str,
    account: &[OfferedDevice<'_>],
    held: &Pins,
) -> Result<Option<(KnownKeys, Pins)>, HistoryFailure> {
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
            shown == own || held.names(&shown)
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
        Pins::Devices(vec![fingerprint(listed)])
    } else {
        held.clone()
    };
    Ok(Some((known, pin)))
}

/// What a check code another device showed comes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Checked {
    /// Our account's device, with the keys the directory lists for it: what the pins are with it.
    Known { pins: Vec<[u8; 32]> },
    /// This device's own code.
    ThisDevice,
    /// The directory lists no such device for our account.
    NotListed,
    /// The directory lists other keys for this device than it showed: somebody answers for it.
    OtherKeys,
}

/// The person scanned a code another device shows. `account` is what the directory lists for our
/// account now: the code says which keys the device has, the directory that it is ours.
///
/// # Errors
/// This device's own keys are not at hand.
pub fn check(
    keys: &dyn DeviceKeys,
    code: &CheckCode,
    account: &[OfferedDevice<'_>],
    held: Pins,
) -> Result<Checked, HistoryFailure> {
    if code.device_id == derive_device_id(&keys.identity_public()?) {
        return Ok(Checked::ThisDevice);
    }
    let Some(listed) = account.iter().find(|d| d.device_id == code.device_id) else {
        return Ok(Checked::NotListed);
    };
    let fingerprint = qr_fingerprint(listed.keys.identity_public, listed.keys.hybrid_public);
    Ok(if fingerprint == code.fingerprint {
        Checked::Known {
            pins: held.with(fingerprint),
        }
    } else {
        Checked::OtherKeys
    })
}
