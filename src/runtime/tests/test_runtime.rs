//! Core runtime tests: real Windows IOCP round-trip, BufferPool, ConnTable ABA, TimingWheel.

use core::mem::{align_of, offset_of, size_of};

#[cfg(windows)]
use crate::runtime::iocp::CompletionPort;
use crate::runtime::iocp::{IoContext, IoOp};
#[cfg(windows)]
use crate::runtime::pool::INVALID_BUF_IDX;
use crate::runtime::pool::{BufferPool, ConnHandle, ConnTable, PacketBuf};
use crate::runtime::timer::TimingWheel;

#[test]
fn test_iocp_roundtrip_and_offset0_recovery() {
    assert_eq!(offset_of!(IoContext, overlapped), 0);
    assert_eq!(align_of::<IoContext>(), 64);
    assert_eq!(size_of::<IoContext>(), 64);

    let mut ctx = IoContext::new(42, IoOp::Read, 7, 0xCAFE_BABE_1234_5678);
    let ov_ptr = ctx.as_overlapped_ptr();
    let recovered = IoContext::from_overlapped_ptr(ov_ptr);
    assert_eq!(recovered, (&mut ctx as *mut IoContext));

    #[cfg(windows)]
    {
        let port = CompletionPort::new().expect("CreateIoCompletionPort must succeed");
        assert!(port.poll(0).expect("empty poll").is_none());

        // SAFETY: `ctx` lives on this stack frame until dequeued by `poll` below.
        unsafe { port.post(512, 99, &mut ctx as *mut IoContext) }
            .expect("PostQueuedCompletionStatus must succeed");
        let ev = port
            .poll(1_000)
            .expect("poll must succeed")
            .expect("event must be present");
        assert!(ev.is_ok());
        assert_eq!(ev.bytes, 512);
        assert_eq!(ev.key, 99);
        assert_eq!(ev.conn_id, 42);
        assert_eq!(ev.op, IoOp::Read);
        assert_eq!(ev.buf_idx, 7);
        assert_eq!(ev.user_tag, 0xCAFE_BABE_1234_5678);

        port.post_wakeup(777).expect("wakeup post must succeed");
        let wake = port.poll(1_000).expect("wakeup poll").expect("wakeup event");
        assert_eq!(wake.key, 777);
        assert_eq!(wake.op, IoOp::User);
        assert_eq!(wake.buf_idx, INVALID_BUF_IDX);
    }
}

#[test]
fn test_buffer_pool_o1_alloc_free() {
    assert_eq!(align_of::<PacketBuf>(), 64);

    let mut pool = BufferPool::<16>::new();
    assert_eq!(pool.capacity(), 16);
    assert_eq!(pool.available(), 16);
    assert_eq!(pool.in_use(), 0);

    let mut indices = Vec::with_capacity(16);
    for i in 0u8..16 {
        let idx = pool.alloc().expect("slot must allocate");
        let buf = pool.get_mut(idx).expect("allocated buf must exist");
        buf.copy_from_slice(&[i, i.wrapping_add(1), 0xAA, 0x55]);
        indices.push(idx);
    }
    assert!(pool.alloc().is_none());
    assert_eq!(pool.available(), 0);
    assert_eq!(pool.in_use(), 16);

    for (i, &idx) in indices.iter().enumerate() {
        let slice = pool.get(idx).expect("live buf").as_slice();
        assert_eq!(slice, &[i as u8, (i as u8).wrapping_add(1), 0xAA, 0x55]);
    }

    let freed = indices[5];
    assert!(pool.free(freed));
    assert!(!pool.free(freed)); // double-free rejected
    assert!(!pool.free(999)); // out-of-bounds rejected
    assert!(pool.get(freed).is_none()); // use-after-free rejected

    let reused = pool.alloc_with_slice(b"pq-vpn-packet").expect("reused slot");
    assert_eq!(reused, freed);
    assert_eq!(pool.get(reused).unwrap().as_slice(), b"pq-vpn-packet");
}

#[test]
fn test_conn_table_generational_aba_rejection() {
    let mut table = ConnTable::<u64, 4>::new();
    let h1 = table.insert(101).expect("insert 1");
    let h2 = table.insert(202).expect("insert 2");
    assert_eq!(table.len(), 2);
    assert_eq!(table.get(h1), Some(&101));
    assert_eq!(ConnHandle::from_u64(h1.to_u64()), h1);

    assert_eq!(table.remove(h1), Some(101));
    assert_eq!(table.get(h1), None);
    assert_eq!(table.remove(h1), None);

    // Re-insert reuses h1's exact slot index with incremented generation!
    let h3 = table.insert(303).expect("re-insert into freed slot");
    assert_eq!(h3.index, h1.index);
    assert_eq!(h3.gen, h1.gen + 1);

    // Stale handle h1 MUST be rejected across all operations (ABA immunity).
    assert!(!table.contains(h1));
    assert_eq!(table.get(h1), None);
    assert_eq!(table.get_mut(h1), None);
    assert_eq!(table.remove(h1), None);

    // Live handles h2 and h3 remain valid and untouched.
    assert_eq!(table.get(h2), Some(&202));
    assert_eq!(table.get(h3), Some(&303));
}

#[test]
fn test_timing_wheel_firing_order_and_cancel() {
    let mut wheel = TimingWheel::new(0);
    let _id1 = wheel.schedule(50, 1);
    let _id2 = wheel.schedule(10, 2);
    let _id3 = wheel.schedule(300, 3); // wraps past 256-slot boundary
    let _id4 = wheel.schedule(20, 4);
    let _id5 = wheel.schedule(10, 5); // same tick as token 2 -> FIFO order
    let id6 = wheel.schedule(15, 6);

    assert_eq!(wheel.len(), 6);
    assert!(wheel.cancel(id6));
    assert!(!wheel.cancel(id6)); // double cancel rejected
    assert_eq!(wheel.len(), 5);

    let mut expired = Vec::new();
    assert_eq!(wheel.advance(100, &mut expired), 4);
    assert_eq!(expired, vec![2, 5, 4, 1]);
    assert_eq!(wheel.len(), 1);

    expired.clear();
    assert_eq!(wheel.advance(299, &mut expired), 0);
    assert!(expired.is_empty());

    assert_eq!(wheel.advance(350, &mut expired), 1);
    assert_eq!(expired, vec![3]);
    assert!(wheel.is_empty());
}
