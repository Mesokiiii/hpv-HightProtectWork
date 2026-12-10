//! Non-blocking liveness watchdog polling `DaemonController::check_liveness()` every 200ms.

use core::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use new_hpw::app::daemon::service::DaemonService;
use new_hpw::os::net::resilience::signals::is_shutdown_signaled;

const SLEEP_SLICE: Duration = Duration::from_millis(50);
const SLICES_PER_POLL: u8 = 4; // 4 * 50ms = 200ms poll cadence, <= 50ms shutdown join

/// RAII watchdog thread guard that detects unexpected TUN/core exit without blocking IPC.
pub struct WatchdogGuard {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl WatchdogGuard {
    /// Spawns the liveness watchdog polling `try_lock()` every 200ms until dropped or signaled.
    #[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
    pub fn spawn(svc: Arc<Mutex<DaemonService>>) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let handle = thread::Builder::new()
            .name("hpwd-watchdog".into())
            .stack_size(128 * 1024)
            .spawn(move || {
                let mut ticks = 0u8;
                while !flag.load(Ordering::Acquire) && !is_shutdown_signaled() {
                    thread::sleep(SLEEP_SLICE);
                    ticks = ticks.wrapping_add(1);
                    if ticks < SLICES_PER_POLL {
                        continue;
                    }
                    ticks = 0;
                    if flag.load(Ordering::Acquire) || is_shutdown_signaled() {
                        break;
                    }
                    if let Ok(mut guard) = svc.try_lock() {
                        guard.controller_mut().check_liveness();
                    }
                }
            })
            .ok();
        Self { stop, handle }
    }
}

impl Drop for WatchdogGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}
