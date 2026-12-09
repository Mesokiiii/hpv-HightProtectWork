//! O(1) Robin-Hood NAT table and zero-copy IPv4 TCP/UDP NAT engine.

pub mod engine;
pub mod evict;
pub mod flow;
pub mod inbound;
pub mod lookup;
pub mod result;
pub mod table;

pub use engine::{TunNatEngine, DEFAULT_NAT_CAP, DEFAULT_NAT_PORT_BASE};
pub use flow::{FlowEntry, FlowKey};
pub use result::{InboundNatResult, OutboundNatResult};
pub use table::NatTable;
