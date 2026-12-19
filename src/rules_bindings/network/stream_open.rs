use super::{HeldFront, RouteMode};
use crate::rule_state::network::{stream_open, veil_tickets};

pub use crate::rule_state::network::stream_open::{
    OpenEvent as StreamOpenEvent, OpenMemory as StreamOpenMemory, OpenPath as StreamOpenPath,
};

pub fn stream_open_after(memory: StreamOpenMemory, event: StreamOpenEvent) -> StreamOpenMemory {
    memory.after(event)
}

pub fn stream_open_deadline_ms(
    path: StreamOpenPath,
    mode: RouteMode,
    may_escalate: bool,
    memory: StreamOpenMemory,
    fronts: Vec<HeldFront>,
    now_s: i64,
) -> u32 {
    let ready = veil_tickets::ready_to_dial(&fronts, now_s);
    stream_open::deadline_ms(path, mode, may_escalate, ready, memory)
}
