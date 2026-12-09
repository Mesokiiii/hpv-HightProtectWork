//! Service lifecycle state enum (`ServiceState`) and SCM control signal enum (`ServiceControl`).

use super::scm_ffi::{
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
    SERVICE_START_PENDING, SERVICE_STOPPED, SERVICE_STOP_PENDING,
};

/// Finite-state lifecycle of a Windows service daemon.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    Stopped = 0,
    Starting = 1,
    Running = 2,
    Stopping = 3,
}

impl ServiceState {
    #[inline]
    pub(crate) const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Starting,
            2 => Self::Running,
            3 => Self::Stopping,
            _ => Self::Stopped,
        }
    }

    /// Maps `ServiceState` to its exact Win32 `SERVICE_*` status constant.
    #[inline]
    pub const fn to_win32_state(self) -> u32 {
        match self {
            Self::Stopped => SERVICE_STOPPED,
            Self::Starting => SERVICE_START_PENDING,
            Self::Running => SERVICE_RUNNING,
            Self::Stopping => SERVICE_STOP_PENDING,
        }
    }

    /// Validates whether transitioning `self -> next` is legal in the SCM lifecycle.
    #[inline]
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Stopped, Self::Starting)
                | (Self::Starting, Self::Running | Self::Stopping | Self::Stopped)
                | (Self::Running, Self::Stopping)
                | (Self::Stopping, Self::Stopped)
        )
    }
}

/// Decoded Windows SCM control code delivered to `HANDLER_FUNCTION_EX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceControl {
    Stop,
    Shutdown,
    Interrogate,
    Unknown(u32),
}

impl ServiceControl {
    #[inline]
    pub const fn from_win32(code: u32) -> Self {
        match code {
            SERVICE_CONTROL_STOP => Self::Stop,
            SERVICE_CONTROL_SHUTDOWN => Self::Shutdown,
            SERVICE_CONTROL_INTERROGATE => Self::Interrogate,
            other => Self::Unknown(other),
        }
    }
}
