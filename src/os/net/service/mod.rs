//! Windows Service Control Manager (SCM) lifecycle bindings and LUA HKCU autostart.

pub mod autostart;
pub(crate) mod autostart_reg;
pub mod lifecycle;
mod lifecycle_scm;
pub mod scm_ffi;
pub mod state;

pub use autostart::{AutoStart, AutoStartPlan, RUN_SUBKEY};
pub use lifecycle::ServiceController;
pub use state::{ServiceControl, ServiceState};
