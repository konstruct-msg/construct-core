use crate::rule_state::account::device_refusal;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceRefusalKind {
    Unspecified,
    Removed,
    NotFound,
}

impl From<device_refusal::Refusal> for DeviceRefusalKind {
    fn from(r: device_refusal::Refusal) -> Self {
        match r {
            device_refusal::Refusal::Unspecified => Self::Unspecified,
            device_refusal::Refusal::Removed => Self::Removed,
            device_refusal::Refusal::NotFound => Self::NotFound,
        }
    }
}

impl From<DeviceRefusalKind> for device_refusal::Refusal {
    fn from(r: DeviceRefusalKind) -> Self {
        match r {
            DeviceRefusalKind::Unspecified => Self::Unspecified,
            DeviceRefusalKind::Removed => Self::Removed,
            DeviceRefusalKind::NotFound => Self::NotFound,
        }
    }
}

pub fn device_refusal_of(status_code: u32, trailer: Option<String>) -> DeviceRefusalKind {
    device_refusal::refusal(status_code, trailer.as_deref()).into()
}

pub fn refusal_erases_device(refusal: DeviceRefusalKind, over_direct_tls: bool) -> bool {
    device_refusal::erases_device(refusal.into(), over_direct_tls)
}
