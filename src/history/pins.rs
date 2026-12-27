//! Which devices of our account this one knows by more than the directory's word.
//!
//! A device gets here by a code: the link QR it was linked through, or the check code another
//! device showed later ([`super::trust::check`]). From these the certificates lead to the rest.
//!
//! The platform keeps the pins as bytes and hands them back: nothing, when no code named a device;
//! empty, when this device showed the link QR, so its approver is known from the directory alone;
//! otherwise the 32-byte fingerprints one after another. Not CFE: hashes the core made, with no
//! fields to version, and one fingerprint reads as it was written before there could be more.

use super::ct_eq;

pub const FINGERPRINT_LEN: usize = 32;

type Fingerprint = [u8; FINGERPRINT_LEN];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pins {
    /// `qr_fingerprint` of each. None at all: whoever sends is refused.
    Devices(Vec<Fingerprint>),
    /// The directory is taken at its word, until a transfer or a code names a device.
    DirectoryOnly,
}

impl Pins {
    /// Bytes of any other shape name nobody.
    pub fn read(held: Option<&[u8]>) -> Self {
        let Some(bytes) = held else {
            return Self::Devices(Vec::new());
        };
        if bytes.is_empty() {
            return Self::DirectoryOnly;
        }
        let (devices, rest) = bytes.as_chunks::<FINGERPRINT_LEN>();
        Self::Devices(if rest.is_empty() {
            devices.to_vec()
        } else {
            Vec::new()
        })
    }

    /// What the platform keeps.
    pub fn to_bytes(&self) -> Option<Vec<u8>> {
        match self {
            Self::DirectoryOnly => Some(Vec::new()),
            Self::Devices(devices) if devices.is_empty() => None,
            Self::Devices(devices) => Some(devices.concat()),
        }
    }

    pub fn names(&self, fingerprint: &Fingerprint) -> bool {
        match self {
            Self::DirectoryOnly => false,
            Self::Devices(devices) => devices
                .iter()
                .fold(false, |found, d| found | ct_eq(d, fingerprint)),
        }
    }

    /// The person showed us this device: it is known beside the others, and the directory alone no
    /// longer is.
    pub fn with(self, fingerprint: Fingerprint) -> Vec<Fingerprint> {
        let mut devices = match self {
            Self::DirectoryOnly => Vec::new(),
            Self::Devices(devices) => devices,
        };
        if !devices.contains(&fingerprint) {
            devices.push(fingerprint);
        }
        devices
    }

    /// The first transfer that verified names the device the directory was believed about. Pins from
    /// a code stay as they are: the certificates start from them.
    pub fn after_transfer(&self, sender: Fingerprint) -> Self {
        match self {
            Self::DirectoryOnly => Self::Devices(vec![sender]),
            devices => devices.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Fingerprint = [1; 32];
    const B: Fingerprint = [2; 32];

    /// Mutations: an empty value reads as nothing pinned; a short one as its whole part.
    #[test]
    fn what_the_platform_keeps_reads_back() {
        for (pins, bytes) in [
            (Pins::Devices(vec![]), None),
            (Pins::DirectoryOnly, Some(vec![])),
            (Pins::Devices(vec![A]), Some(A.to_vec())),
            (Pins::Devices(vec![A, B]), Some([A, B].concat())),
        ] {
            assert_eq!(pins.to_bytes(), bytes);
            assert_eq!(Pins::read(bytes.as_deref()), pins);
        }
        for len in [1, 31, 33, 63] {
            assert_eq!(Pins::read(Some(&vec![1; len])), Pins::Devices(vec![]));
        }
    }

    /// Mutations: the new one replaces the others; the directory stays believed; a repeat is kept
    /// twice.
    #[test]
    fn a_checked_device_joins_the_others() {
        let with = |pins: Vec<Fingerprint>, more| Pins::Devices(pins).with(more);
        let pins = Pins::Devices(with(with(Pins::read(None).with(A), B), A));
        assert_eq!(pins, Pins::Devices(vec![A, B]));
        assert!(pins.names(&A) && pins.names(&B) && !pins.names(&[3; 32]));
        assert_eq!(Pins::DirectoryOnly.with(A), [A]);
        assert!(!Pins::DirectoryOnly.names(&A));
    }

    /// Mutation: any transfer adds its sender.
    #[test]
    fn a_transfer_names_a_device_only_where_the_directory_was_believed() {
        assert_eq!(
            Pins::DirectoryOnly.after_transfer(A),
            Pins::Devices(vec![A])
        );
        assert_eq!(
            Pins::Devices(vec![A]).after_transfer(B),
            Pins::Devices(vec![A])
        );
        assert_eq!(
            Pins::Devices(vec![]).after_transfer(B),
            Pins::Devices(vec![])
        );
    }
}
