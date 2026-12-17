//! What arrives: where the stream resumes, what the server no longer holds, a message that comes in
//! parts, a receipt that comes before its message, and the receipts owed for what came.

pub mod delivery_receipt;
pub mod mailbox_gap;
pub mod message_parts;
pub mod owed_receipts;
pub mod stream_cursor;
