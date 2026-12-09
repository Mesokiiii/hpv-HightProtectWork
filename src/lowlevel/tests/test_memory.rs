//! Unit tests for `memory`: `CacheAligned`, `Zeroize`, `SecretBuf`, `FixedSlab`, `SpscRing`.

use core::mem::align_of;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use crate::lowlevel::memory::{
    zeroize_slice, CacheAligned, FixedSlab, SecretBuf, SpscRing, Zeroize, CACHE_LINE_SIZE,
};

#[test]
fn test_cache_aligned_alignment() {
    assert_eq!(CACHE_LINE_SIZE, 64);
    assert_eq!(align_of::<CacheAligned<u8>>(), 64);
    assert_eq!(align_of::<CacheAligned<u64>>(), 64);
    let mut cell = CacheAligned::new(123u64);
    assert_eq!(*cell, 123);
    *cell = 456;
    assert_eq!(cell.into_inner(), 456);
    let arr = [CacheAligned::new(1u8), CacheAligned::new(2u8)];
    let p0 = &arr[0] as *const _ as usize;
    let p1 = &arr[1] as *const _ as usize;
    assert_eq!(p0 % 64, 0);
    assert_eq!(p1 - p0, 64);
}

#[test]
fn test_zeroize_and_secret_buf() {
    let mut raw = [0xAAu8; 32];
    zeroize_slice(&mut raw);
    assert_eq!(raw, [0u8; 32]);

    let mut aes_rk = [[0xFFFF_FFFFu32; 4]; 15];
    aes_rk.zeroize();
    assert_eq!(aes_rk, [[0u32; 4]; 15]);

    let mut poly = [1234i16; 16];
    poly.zeroize();
    assert_eq!(poly, [0i16; 16]);

    let mut s1 = SecretBuf::new([0x5Au8; 32]);
    let s2 = SecretBuf::from_slice(&[0x5Au8; 32]).unwrap();
    assert_eq!(s1, s2);
    assert_eq!(format!("{:?}", s1), "SecretBuf<32>([REDACTED])");
    s1.as_mut_bytes()[0] = 0x11;
    assert_ne!(s1, s2);
    s1.zeroize();
    assert_eq!(s1.as_bytes(), &[0u8; 32]);
    assert!(SecretBuf::<32>::from_slice(&[0u8; 31]).is_none());
}

#[test]
fn test_fixed_slab_o1_and_drop() {
    struct TrackDrop(Arc<AtomicUsize>);
    impl Drop for TrackDrop {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let mut slab: FixedSlab<u32, 4> = FixedSlab::new();
    assert!(slab.is_empty());
    let i0 = slab.insert(10).unwrap();
    let i1 = slab.insert(20).unwrap();
    let i2 = slab.insert(30).unwrap();
    let i3 = slab.insert(40).unwrap();
    assert_eq!((slab.get(i0), slab.get(i3)), (Some(&10), Some(&40)));
    assert!(slab.is_full());
    assert_eq!(slab.insert(50), None);
    assert_eq!(slab.get(i1), Some(&20));
    *slab.get_mut(i2).unwrap() = 300;
    assert_eq!(slab.get(i2), Some(&300));
    assert_eq!(slab.remove(i1), Some(20));
    assert_eq!(slab.remove(i1), None); // double-remove safely rejected
    assert_eq!(slab.remove(99), None); // OOB safely rejected
    let reused = slab.insert(999).unwrap();
    assert_eq!(reused, i1); // O(1) freelist reuse
    assert_eq!(slab.len(), 4);
    slab.clear();
    assert!(slab.is_empty());

    let drops = Arc::new(AtomicUsize::new(0));
    {
        let mut dslab: FixedSlab<TrackDrop, 4> = FixedSlab::new();
        let a = dslab.insert(TrackDrop(Arc::clone(&drops))).unwrap();
        let _b = dslab.insert(TrackDrop(Arc::clone(&drops))).unwrap();
        drop(dslab.remove(a));
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }
    assert_eq!(drops.load(Ordering::SeqCst), 2);
}

#[test]
fn test_spsc_ring_wraparound_and_threads() {
    let mut ring: SpscRing<u64, 4> = SpscRing::new();
    // Force indices near usize::MAX to prove wraparound arithmetic is lossless.
    ring.set_indices_for_test(usize::MAX - 2);
    for round in 0..10u64 {
        assert_eq!(ring.push(round * 10 + 1), Ok(()));
        assert_eq!(ring.push(round * 10 + 2), Ok(()));
        assert_eq!(ring.push(round * 10 + 3), Ok(()));
        assert_eq!(ring.push(round * 10 + 4), Ok(()));
        assert!(ring.is_full());
        assert_eq!(ring.push(999), Err(999));
        assert_eq!(ring.pop(), Some(round * 10 + 1));
        assert_eq!(ring.pop(), Some(round * 10 + 2));
        assert_eq!(ring.pop(), Some(round * 10 + 3));
        assert_eq!(ring.pop(), Some(round * 10 + 4));
        assert!(ring.is_empty());
        assert_eq!(ring.pop(), None);
    }

    // Verify Drop drains unread items cleanly without leaking.
    let drops = Arc::new(AtomicUsize::new(0));
    {
        struct DropCnt(Arc<AtomicUsize>);
        impl Drop for DropCnt {
            fn drop(&mut self) { self.0.fetch_add(1, Ordering::SeqCst); }
        }
        let r: SpscRing<DropCnt, 4> = SpscRing::new();
        let _ = r.push(DropCnt(Arc::clone(&drops)));
        let _ = r.push(DropCnt(Arc::clone(&drops)));
        let _ = r.pop();
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }
    assert_eq!(drops.load(Ordering::SeqCst), 2);

    // Real two-thread SPSC stress test with Acquire/Release synchronization.
    let shared = Arc::new(SpscRing::<u64, 64>::new());
    let prod = Arc::clone(&shared);
    let handle = std::thread::spawn(move || {
        for v in 0..5_000u64 {
            while prod.push(v).is_err() {
                std::hint::spin_loop();
            }
        }
    });
    for expected in 0..5_000u64 {
        let got = loop {
            if let Some(v) = shared.pop() { break v; }
            std::hint::spin_loop();
        };
        assert_eq!(got, expected);
    }
    handle.join().unwrap();
}
