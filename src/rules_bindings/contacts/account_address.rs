use crate::rule_state::contacts::account_address;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnAddressVerdict {
    Absent,
    Confirmed,
    Foreign,
    Unconfirmed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressSource {
    Invite,
    Card,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressPin {
    Pinned,
    Unchanged,
    ConflictKept,
    ConflictReplaced,
}

pub fn account_address_wire(key: Vec<u8>) -> Option<String> {
    account_address::wire(&key)
}

pub fn account_address_recipient(account_id: String, address: Option<Vec<u8>>) -> String {
    account_address::recipient(&account_id, address.as_deref())
}

pub fn account_address_own_verdict(
    stored: Option<Vec<u8>>,
    server_fingerprint: Option<String>,
) -> OwnAddressVerdict {
    match account_address::own_verdict(stored.as_deref(), server_fingerprint.as_deref()) {
        account_address::OwnVerdict::Absent => OwnAddressVerdict::Absent,
        account_address::OwnVerdict::Confirmed => OwnAddressVerdict::Confirmed,
        account_address::OwnVerdict::Foreign => OwnAddressVerdict::Foreign,
        account_address::OwnVerdict::Unconfirmed => OwnAddressVerdict::Unconfirmed,
    }
}

pub fn account_address_pin(
    held: Option<Vec<u8>>,
    incoming: Vec<u8>,
    source: AddressSource,
) -> AddressPin {
    let source = match source {
        AddressSource::Invite => account_address::Source::Invite,
        AddressSource::Card => account_address::Source::Card,
    };
    match account_address::pin(held.as_deref(), &incoming, source) {
        account_address::Pin::Pinned => AddressPin::Pinned,
        account_address::Pin::Unchanged => AddressPin::Unchanged,
        account_address::Pin::ConflictKept => AddressPin::ConflictKept,
        account_address::Pin::ConflictReplaced => AddressPin::ConflictReplaced,
    }
}

pub fn address_pin_is_security_event(pin: AddressPin) -> bool {
    match pin {
        AddressPin::Pinned => account_address::Pin::Pinned,
        AddressPin::Unchanged => account_address::Pin::Unchanged,
        AddressPin::ConflictKept => account_address::Pin::ConflictKept,
        AddressPin::ConflictReplaced => account_address::Pin::ConflictReplaced,
    }
    .is_security_event()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The conversions are field for field; one wrong arm would swap two answers.
    #[test]
    fn every_verdict_and_pin_crosses_as_itself() {
        let key = vec![0x3d; 32];
        let fp = "3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d".to_string();
        assert_eq!(
            account_address_own_verdict(None, None),
            OwnAddressVerdict::Absent
        );
        assert_eq!(
            account_address_own_verdict(Some(key.clone()), Some(fp)),
            OwnAddressVerdict::Confirmed
        );
        assert_eq!(
            account_address_own_verdict(Some(key.clone()), Some("ff".repeat(16))),
            OwnAddressVerdict::Foreign
        );
        assert_eq!(
            account_address_own_verdict(Some(key.clone()), None),
            OwnAddressVerdict::Unconfirmed
        );
        let other = vec![1; 32];
        assert_eq!(
            account_address_pin(None, key.clone(), AddressSource::Card),
            AddressPin::Pinned
        );
        assert_eq!(
            account_address_pin(Some(key.clone()), key.clone(), AddressSource::Card),
            AddressPin::Unchanged
        );
        assert_eq!(
            account_address_pin(Some(key.clone()), other.clone(), AddressSource::Card),
            AddressPin::ConflictKept
        );
        assert_eq!(
            account_address_pin(Some(key), other, AddressSource::Invite),
            AddressPin::ConflictReplaced
        );
        assert!(address_pin_is_security_event(AddressPin::ConflictKept));
        assert!(address_pin_is_security_event(AddressPin::ConflictReplaced));
        assert!(!address_pin_is_security_event(AddressPin::Unchanged));
        assert!(!address_pin_is_security_event(AddressPin::Pinned));
    }
}
