//! Routing rules, per-application split-tunneling, and unified `RoutingEngine`.

mod app_hash;
pub mod matcher;
pub mod per_app;
pub mod rule;

pub use matcher::RoutingEngine;
pub use per_app::{PerAppMatcher, PerAppMode};
pub use rule::{is_private_v4, is_private_v6, RouteAction, RouteContext};
