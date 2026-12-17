//! How the answer to a call is named: gRPC's status numbers, and a call that failed. What a status
//! means for the thing being done is each rule's own.

pub(crate) const CANCELLED: u32 = 1;
pub(crate) const UNKNOWN: u32 = 2;
pub(crate) const INVALID_ARGUMENT: u32 = 3;
pub(crate) const DEADLINE_EXCEEDED: u32 = 4;
pub(crate) const PERMISSION_DENIED: u32 = 7;
pub(crate) const RESOURCE_EXHAUSTED: u32 = 8;
pub(crate) const FAILED_PRECONDITION: u32 = 9;
pub(crate) const ABORTED: u32 = 10;
pub(crate) const UNAVAILABLE: u32 = 14;
pub(crate) const UNAUTHENTICATED: u32 = 16;

/// A failed call, as a platform reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallError {
    /// No answer came: a deadline of ours, a broken or replaced connection, the VEIL tunnel not
    /// up yet.
    NoAnswer,
    /// The server — or a relay on its behalf — answered with this gRPC status code.
    Status(u32),
}
