//! Bounded concurrent burst RPC worker pool (`<= MAX_IPC_WORKERS`) for `DaemonService`.
//!
//! Reads and writes wire frames outside the daemon controller mutex so concurrent
//! `hpw-tray`, `hpw-ui`, and CLI clients never deadlock each other, and trims OS
//! working-set RAM automatically whenever active client count drops back to zero.

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::app::daemon::service::DaemonService;
use crate::ipc::commands::{AuthenticatedDispatcher, IpcCommand};
use crate::ipc::wire::{read_frame, write_frame, IpcAuthToken};
use crate::ipc::IpcError;
use crate::os::win32::memory::working_set::trim_working_set;

/// Maximum concurrent short-lived burst RPC worker threads spawned by `hpwd`.
pub const MAX_IPC_WORKERS: usize = 4;

impl DaemonService {
    /// Serves frames over `stream`, holding `svc` mutex ONLY during command dispatch (never I/O).
    /// Returns `Ok(true)` if `IpcCommand::Shutdown` executed, `Ok(false)` on clean client EOF.
    pub fn serve_shared_stream(
        svc: &Mutex<Self>,
        token: IpcAuthToken,
        stream: &mut (impl Read + Write),
    ) -> Result<bool, IpcError> {
        let mut disp = AuthenticatedDispatcher::new(token);
        loop {
            let raw = match read_frame(stream) {
                Ok(f) => f,
                Err(IpcError::UnexpectedEof) => return Ok(false),
                Err(err) => return Err(err),
            };
            let (cmd, reply) = {
                let mut guard = svc
                    .lock()
                    .map_err(|_| IpcError::Io("daemon mutex poisoned".into()))?;
                disp.dispatch_frame(&raw, guard.controller_mut())?
            };
            write_frame(stream, &reply)?;
            if cmd == IpcCommand::Shutdown {
                return Ok(true);
            }
        }
    }

    /// Spawns a bounded burst RPC worker (`<= MAX_IPC_WORKERS`), trimming RAM when active hits 0.
    pub fn spawn_burst_client<S, W>(
        svc: Arc<Mutex<Self>>,
        token: IpcAuthToken,
        active: Arc<AtomicUsize>,
        shutdown: Arc<AtomicBool>,
        mut stream: S,
        on_shutdown: W,
    ) -> bool
    where
        S: Read + Write + Send + 'static,
        W: FnOnce() + Send + 'static,
    {
        if shutdown.load(Ordering::Acquire) || !acquire_worker_slot(&active, &shutdown) {
            return false;
        }
        let active_w = Arc::clone(&active);
        let spawned = std::thread::Builder::new()
            .name("hpwd-ipc".into())
            .stack_size(512 * 1024)
            .spawn(move || {
                let shut = matches!(Self::serve_shared_stream(&svc, token, &mut stream), Ok(true));
                drop(stream);
                if shut {
                    shutdown.store(true, Ordering::Release);
                    on_shutdown();
                }
                if active_w.fetch_sub(1, Ordering::AcqRel) == 1 {
                    let _ = trim_working_set();
                }
            });
        if spawned.is_err() {
            if active.fetch_sub(1, Ordering::AcqRel) == 1 {
                let _ = trim_working_set();
            }
            return false;
        }
        true
    }

    /// Waits briefly for active burst workers to finish draining during graceful shutdown.
    pub fn drain_workers(active: &AtomicUsize) {
        for _ in 0..100 {
            if active.load(Ordering::Acquire) == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

fn acquire_worker_slot(active: &AtomicUsize, shutdown: &AtomicBool) -> bool {
    for _ in 0..50 {
        if shutdown.load(Ordering::Acquire) {
            return false;
        }
        let mut cur = active.load(Ordering::Acquire);
        while cur < MAX_IPC_WORKERS {
            if shutdown.load(Ordering::Acquire) {
                return false;
            }
            match active.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    false
}
