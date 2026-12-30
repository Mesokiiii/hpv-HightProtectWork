//! Parallel bounded-thread TCPing batch prober and latency statistics.

use core::sync::atomic::{AtomicUsize, Ordering};
use std::net::SocketAddr;
use std::thread;

use super::tcping::{tcp_ping, PingResult};

/// Cache-line aligned atomic work cursor preventing false sharing across workers.
#[repr(C, align(64))]
struct WorkCursor {
    next_index: AtomicUsize,
}

impl WorkCursor {
    #[inline]
    const fn new() -> Self {
        Self { next_index: AtomicUsize::new(0) }
    }

    #[inline]
    fn claim(&self) -> usize {
        self.next_index.fetch_add(1, Ordering::Relaxed)
    }
}

/// Aggregated latency distribution over a batch of TCPing results.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PingStats {
    pub total: usize,
    pub reachable: usize,
    pub min_us: Option<u64>,
    pub median_us: Option<u64>,
    pub p95_us: Option<u64>,
    pub max_us: Option<u64>,
    pub mean_us: Option<u64>,
}

const MAX_PROBE_CONCURRENCY: usize = 256;

/// Probes all `targets` in parallel using at most `concurrency` worker threads.
///
/// Output order matches `targets`. Uses lock-free atomic work-stealing across
/// scoped threads with zero mutex contention.
pub fn ping_batch(
    targets: &[SocketAddr],
    timeout_ms: u64,
    concurrency: usize,
) -> Vec<PingResult> {
    if targets.is_empty() {
        return Vec::new();
    }
    let workers = concurrency.clamp(1, targets.len().min(MAX_PROBE_CONCURRENCY));
    if workers == 1 {
        return targets.iter().map(|&a| tcp_ping(a, timeout_ms)).collect();
    }

    let cursor = WorkCursor::new();
    let per_worker = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            handles.push(scope.spawn(|| {
                let mut local = Vec::new();
                loop {
                    let idx = cursor.claim();
                    if idx >= targets.len() {
                        break;
                    }
                    local.push((idx, tcp_ping(targets[idx], timeout_ms)));
                }
                local
            }));
        }
        handles
            .into_iter()
            .filter_map(|h| h.join().ok())
            .collect::<Vec<_>>()
    });

    let mut ordered: Vec<Option<PingResult>> = vec![None; targets.len()];
    for batch in per_worker {
        for (idx, res) in batch {
            ordered[idx] = Some(res);
        }
    }
    ordered
        .into_iter()
        .enumerate()
        .map(|(i, slot)| {
            slot.unwrap_or(PingResult {
                addr: targets[i],
                reachable: false,
                rtt_us: None,
                error_kind: None,
            })
        })
        .collect()
}

/// Computes exact min, median, p95 (nearest-rank), max, and mean RTT statistics.
pub fn compute_stats(results: &[PingResult]) -> PingStats {
    let mut samples: Vec<u64> = results.iter().filter_map(|r| r.rtt_us).collect();
    let total = results.len();
    let reachable = samples.len();
    if samples.is_empty() {
        return PingStats {
            total,
            reachable: 0,
            min_us: None,
            median_us: None,
            p95_us: None,
            max_us: None,
            mean_us: None,
        };
    }

    samples.sort_unstable();
    let n = samples.len();
    let median_us = if n % 2 == 1 {
        samples[n / 2]
    } else {
        samples[n / 2 - 1].midpoint(samples[n / 2])
    };
    let p95_rank = (((n as u128) * 95).div_ceil(100).saturating_sub(1) as usize).min(n - 1);
    let sum: u128 = samples.iter().map(|&v| v as u128).sum();

    PingStats {
        total,
        reachable,
        min_us: Some(samples[0]),
        median_us: Some(median_us),
        p95_us: Some(samples[p95_rank]),
        max_us: Some(samples[n - 1]),
        mean_us: Some((sum / (n as u128)) as u64),
    }
}
