//! Additional edge-case tests: EventLoop batched dispatch, TimingWheel jumps, MonotonicClock.

#[cfg(windows)]
use crate::runtime::iocp::{EventLoop, IoContext, IoOp};
use crate::runtime::timer::{MonotonicClock, TimingWheel};

#[test]
fn test_event_loop_batch_dispatch_and_shutdown() {
    #[cfg(windows)]
    {
        let mut ev_loop = EventLoop::create().expect("EventLoop::create must succeed");
        let mut c1 = IoContext::new(1, IoOp::Read, 10, 100);
        let mut c2 = IoContext::new(2, IoOp::Write, 11, 200);
        let mut c3 = IoContext::new(3, IoOp::TunRead, 12, 300);
        let mut stop = IoContext::new(0, IoOp::Shutdown, u32::MAX, 0);

        // Reuse with stale negative NTSTATUS must be cleared by `post` before `poll_batch`.
        c1.overlapped.Internal = (-1073741823i32 as u32) as usize; // STATUS_UNSUCCESSFUL
        // SAFETY: All 4 contexts live on this stack frame until `ev_loop.run` drains them.
        unsafe {
            ev_loop.port().post(64, 1, &mut c1).expect("post c1");
            ev_loop.port().post(128, 2, &mut c2).expect("post c2");
            ev_loop.port().post(256, 3, &mut c3).expect("post c3");
            ev_loop.port().post(0, 0, &mut stop).expect("post shutdown");
        }

        let mut seen = Vec::new();
        ev_loop
            .run(500, |ev| {
                assert!(ev.is_ok(), "reused IoContext must not leak stale NTSTATUS: {}", ev.error);
                seen.push((ev.conn_id, ev.op, ev.bytes, ev.buf_idx, ev.user_tag));
                true
            })
            .expect("EventLoop::run must succeed");

        assert_eq!(
            seen,
            vec![
                (1, IoOp::Read, 64, 10, 100),
                (2, IoOp::Write, 128, 11, 200),
                (3, IoOp::TunRead, 256, 12, 300),
                (0, IoOp::Shutdown, 0, u32::MAX, 0),
            ]
        );
        assert_eq!(ev_loop.dispatched_count(), 4);
        assert!(ev_loop.batch_count() >= 1);
        assert!(!ev_loop.is_running());
    }
}

#[test]
fn test_timing_wheel_large_jump_and_zero_delay() {
    let mut wheel = TimingWheel::new(1_000);
    let _z = wheel.schedule(0, 90);
    let _a = wheel.schedule(2_500, 93);
    let _b = wheel.schedule(500, 91);
    let _c = wheel.schedule(1_200, 92);
    let _d = wheel.schedule(20_000, 94);

    let mut out = Vec::new();
    assert_eq!(wheel.advance(1_000, &mut out), 1);
    assert_eq!(out, vec![90]);

    out.clear();
    assert_eq!(wheel.advance(10_000, &mut out), 3);
    assert_eq!(out, vec![91, 92, 93]);
    assert_eq!(wheel.len(), 1);

    // Backwards time move is ignored safely.
    out.clear();
    assert_eq!(wheel.advance(5_000, &mut out), 0);
    assert!(out.is_empty());
}

#[test]
fn test_monotonic_clock_non_decreasing() {
    let clock = MonotonicClock::new();
    let t0_ns = clock.now_ns();
    let t0_us = clock.now_us();
    let t0_ms = clock.now_ms();
    let t1_ns = clock.now_ns();
    let t1_us = clock.now_us();
    let t1_ms = clock.now_ms();
    assert!(t1_ns >= t0_ns);
    assert!(t1_us >= t0_us);
    assert!(t1_ms >= t0_ms);
    assert!(clock.elapsed_since_ms(t0_ms) <= clock.now_ms());
}
