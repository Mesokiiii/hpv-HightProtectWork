//! Deterministic zero-brick network resilience state machine (`NetResilienceFsm`).

/// Recovery policy governing kill-switch behavior during prolonged network blackouts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FailPolicy {
    /// Relaxes blocking after `max_blackout_ms` so sleep/captive portals never brick internet.
    #[default]
    FailSafeAutoRecover,
    /// Strict anti-leak mode: never relaxes kill-switch automatically on probe failures.
    StrictKillSwitch,
}

/// Timing and backoff parameters for [`NetResilienceFsm`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResilienceConfig {
    pub policy: FailPolicy, pub debounce_ms: u64, pub max_blackout_ms: u64,
    pub initial_backoff_ms: u64, pub max_backoff_ms: u64, pub keepalive_timeout_ms: u64,
}

impl Default for ResilienceConfig {
    fn default() -> Self {
        Self {
            policy: FailPolicy::FailSafeAutoRecover, debounce_ms: 400, max_blackout_ms: 4_000,
            initial_backoff_ms: 250, max_backoff_ms: 8_000, keepalive_timeout_ms: 10_000,
        }
    }
}

/// Discrete lifecycle state of the self-healing network resilience controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResilienceState {
    Idle, Connected, Suspended,
    Reconnecting { attempt: u32, next_retry_ms: u64, blackout_since_ms: u64 },
    FailSafeBypass { attempt: u32, next_retry_ms: u64 },
    ShuttingDown,
}

/// Input events driving [`NetResilienceFsm::step`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResilienceEvent {
    ConnectRequested, ConnectedOk, SystemSuspend, SystemWake { sleep_ms: u64 },
    NetworkChanged, KeepaliveTimeout, Tick, ProbeFailed, ShutdownSignal,
}

/// Side-effect commands emitted by [`NetResilienceFsm::step`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResilienceAction {
    AbortDeadTunnel, ZeroizeEpochKeys, MigrateBypassRoute, FlushDnsCache,
    RelaxBlockingState, StartPqReconnect, RearmProtection, HealAndClearJournal,
}

/// Pure deterministic FSM coordinating sleep, roam, and captive-portal recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetResilienceFsm { config: ResilienceConfig, state: ResilienceState, last_roam_ms: Option<u64> }

impl Default for NetResilienceFsm {
    fn default() -> Self { Self::new(ResilienceConfig::default()) }
}

impl NetResilienceFsm {
    #[inline] pub const fn new(config: ResilienceConfig) -> Self { Self { config, state: ResilienceState::Idle, last_roam_ms: None } }
    #[inline] pub const fn state(&self) -> ResilienceState { self.state }
    #[inline] pub const fn config(&self) -> ResilienceConfig { self.config }

    /// Bounded exponential backoff with deterministic anti-herd jitter in `[initial, max]`.
    #[inline]
    pub fn backoff_ms(&self, attempt: u32) -> u64 {
        let init = self.config.initial_backoff_ms.max(1);
        let max = self.config.max_backoff_ms.max(init);
        let base = init.saturating_mul(1u64 << attempt.min(16)).min(max);
        let jitter = ((attempt.wrapping_mul(0x9E37_79B9) >> 24) as u64) % (base >> 3).max(1);
        base.saturating_add(jitter).min(max)
    }

    /// Advances the FSM at monotonic timestamp `now_ms` and returns ordered recovery actions.
    pub fn step(&mut self, now_ms: u64, ev: ResilienceEvent) -> Vec<ResilienceAction> {
        use self::{ResilienceAction::*, ResilienceEvent::*, ResilienceState::*};
        if self.state == ShuttingDown { return Vec::new(); }
        match ev {
            ShutdownSignal => { self.state = ShuttingDown; vec![AbortDeadTunnel, ZeroizeEpochKeys, RelaxBlockingState, HealAndClearJournal] }
            ConnectRequested if matches!(self.state, Idle | Suspended | FailSafeBypass { .. }) => {
                self.enter_reconnecting(now_ms, now_ms); vec![StartPqReconnect]
            }
            ConnectedOk => { self.state = Connected; vec![RearmProtection, FlushDnsCache] }
            SystemSuspend if matches!(self.state, Connected | Reconnecting { .. } | FailSafeBypass { .. }) => {
                self.state = Suspended; self.last_roam_ms = None;
                let mut out = vec![AbortDeadTunnel, ZeroizeEpochKeys];
                if self.config.policy == FailPolicy::FailSafeAutoRecover { out.push(RelaxBlockingState); }
                out
            }
            SystemWake { sleep_ms } => self.on_roam(now_ms, Some(sleep_ms)),
            NetworkChanged => self.on_roam(now_ms, None),
            KeepaliveTimeout if matches!(self.state, Connected | Reconnecting { .. }) => {
                let b = match self.state { Reconnecting { blackout_since_ms, .. } => blackout_since_ms, _ => now_ms };
                self.enter_reconnecting(now_ms, b);
                vec![AbortDeadTunnel, ZeroizeEpochKeys, FlushDnsCache, StartPqReconnect]
            }
            ProbeFailed | Tick => self.on_progress(now_ms, ev == ProbeFailed),
            _ => Vec::new(),
        }
    }

    fn enter_reconnecting(&mut self, now_ms: u64, blackout_since_ms: u64) {
        self.state = ResilienceState::Reconnecting { attempt: 0, next_retry_ms: now_ms.saturating_add(self.backoff_ms(0)), blackout_since_ms };
    }

    fn on_roam(&mut self, now_ms: u64, wake_sleep_ms: Option<u64>) -> Vec<ResilienceAction> {
        use self::{ResilienceAction::*, ResilienceState::*};
        if matches!(self.state, Idle | ShuttingDown)
            || self.last_roam_ms.is_some_and(|t| now_ms.saturating_sub(t) < self.config.debounce_ms) { return Vec::new(); }
        self.last_roam_ms = Some(now_ms);
        let prev = self.state;
        let b = match prev { Reconnecting { blackout_since_ms, .. } => blackout_since_ms, _ => now_ms };
        self.enter_reconnecting(now_ms, b);
        let mut out = vec![AbortDeadTunnel, ZeroizeEpochKeys];
        if prev == Connected && self.config.policy == FailPolicy::FailSafeAutoRecover
            && wake_sleep_ms.is_some_and(|s| s >= self.config.max_blackout_ms) { out.push(RelaxBlockingState); }
        out.extend_from_slice(&[MigrateBypassRoute, FlushDnsCache, StartPqReconnect]);
        out
    }

    fn on_progress(&mut self, now_ms: u64, failed: bool) -> Vec<ResilienceAction> {
        use self::{ResilienceAction::*, ResilienceState::*};
        match self.state {
            Reconnecting { attempt, next_retry_ms, blackout_since_ms } => {
                let next = attempt.saturating_add(1);
                let retry = now_ms.saturating_add(self.backoff_ms(next));
                if self.config.policy == FailPolicy::FailSafeAutoRecover && now_ms.saturating_sub(blackout_since_ms) >= self.config.max_blackout_ms {
                    self.state = FailSafeBypass { attempt: next, next_retry_ms: retry };
                    return vec![RelaxBlockingState, FlushDnsCache];
                }
                if !failed && now_ms < next_retry_ms { return Vec::new(); }
                self.state = Reconnecting { attempt: next, next_retry_ms: retry, blackout_since_ms };
                if failed { Vec::new() } else { vec![StartPqReconnect] }
            }
            FailSafeBypass { attempt, next_retry_ms } if failed || now_ms >= next_retry_ms => {
                let next = attempt.saturating_add(1);
                self.state = FailSafeBypass { attempt: next, next_retry_ms: now_ms.saturating_add(self.backoff_ms(next)) };
                if failed { Vec::new() } else { vec![StartPqReconnect] }
            }
            _ => Vec::new(),
        }
    }
}
