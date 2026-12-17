//! What arrives: where the stream resumes, what the server no longer holds, a message that comes in
//! parts, and a receipt that comes before its message.

pub mod delivery_receipt;
pub mod mailbox_gap;
pub mod message_parts;
pub mod stream_cursor;
