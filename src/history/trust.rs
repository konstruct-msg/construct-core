//! Whether to believe the device at the other end of a transfer: the one it comes from, or the
//! one our own history is about to be sent to.
//!
//! A code names a device to this one: the link QR, or later a check code ([`check`]). From there the
//! devices of the account answer for each other: a device is believed when a certificate leads to
//! it from one a code named or from this one
//! (`construct-docs/decisions/devices-of-an-account-sign-each-other.md`). A certificate leads down
//! only, from the device that linked to the one it linked, so a device linked through a second one
//! refuses the first until it is shown its code (TODO 465).

#[cfg(feature = "store")]
use crate::crypto::device_certificate::DeviceVerdict;
use crate::crypto::device_certificate::{
    LinkEvidence, OfferedDevice, TrustedDevice, evidence_holds, hybrid_pin,
};

use super::HistoryFailure;
use super::discovery::qr_fingerprint;
#[cfg(feature = "store")]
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
#[cfg(feature = "store")]
pub(super) fn believe(
    keys: &dyn DeviceKeys,
    device: &str,
    account: &[OfferedDevice<'_>],
    held: &Pins,
) -> Result<Option<(KnownKeys, Pins)>, HistoryFailure> {
    let Some(at) = account.iter().position(|d| d.device_id == device) else {
        return Ok(None);
    };
    let trusted: Vec<String> = named(keys, account, held)?
        .into_iter()
        .map(|d| d.device_id)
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

fn fingerprint(device: &OfferedDevice<'_>) -> [u8; 32] {
    qr_fingerprint(device.keys.identity_public, device.keys.hybrid_public)
}

/// The devices of `account` a code named to this one, and this one: where the certificates start.
/// Each with the hybrid key it is listed with, which is the one the code named.
///
/// # Errors
/// This device's own keys are not at hand.
pub fn named(
    keys: &dyn DeviceKeys,
    account: &[OfferedDevice<'_>],
    held: &Pins,
) -> Result<Vec<TrustedDevice>, HistoryFailure> {
    let own = qr_fingerprint(&keys.identity_public()?, &keys.hybrid_public()?);
    Ok(account
        .iter()
        .filter(|device| {
            let shown = fingerprint(device);
            shown == own || held.names(&shown)
        })
        .map(|device| TrustedDevice {
            device_id: device.device_id.to_owned(),
            hybrid_pin: Some(hybrid_pin(device.keys.hybrid_public)),
        })
        .collect())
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
    let listed = fingerprint(listed);
    Ok(if listed == code.fingerprint {
        Checked::Known {
            pins: held.with(listed),
        }
    } else {
        Checked::OtherKeys
    })
}

/// Our own code let us in (Flow B), and the device that scanned it answered the secret in it with
/// `proof` over its keys: which one of `account` it was. Without this the new device knew its
/// approver by the directory alone.
///
/// `None`: no device listed made the proof. The server withheld it, or answers for the approver.
pub fn approver(
    secret: &[u8],
    proof: &[u8],
    account: &[OfferedDevice<'_>],
    held: Pins,
) -> Option<Vec<[u8; 32]>> {
    let evidence = LinkEvidence::QrSecret { secret, proof };
    let device = account
        .iter()
        .find(|d| evidence_holds(&d.keys, &evidence))?;
    Some(held.with(fingerprint(device)))
}
