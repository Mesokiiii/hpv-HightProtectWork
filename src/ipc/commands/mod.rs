//! Typed IPC command/response schemas and authenticated command dispatch.

pub mod dispatch;
pub mod response;
pub mod response_ext;
mod response_status;
pub mod response_sub;
pub mod schema;
pub mod schema_ext;
mod schema_validate;

pub use dispatch::{AuthenticatedDispatcher, CommandHandler};
pub use response::{IpcResponse, RedactedProfile, RedactedSubscription, StatsSnapshot};
pub use schema::IpcCommand;
