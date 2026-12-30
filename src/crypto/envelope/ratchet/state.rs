//! Stateful full-duplex `RatchetChannel` state, constructors, and epoch ratcheting.

use crate::crypto::envelope::combiner::dual_prf::MasterSecret;
use crate::crypto::envelope::combiner::session_keys::{
    derive_chain_pair, derive_session_pair, direction_key_context, DirectionalKeys, Role,
};
use crate::crypto::envelope::ratchet::epoch::EpochTracker;
use crate::crypto::envelope::ratchet::rekey::{peek_direction_ratchet, PendingRxArx};
use crate::crypto::envelope::ratchet::window::ReplayWindow;
use crate::lowlevel::memory::{SecretBuf, Zeroize};

/// Full-duplex PQ cascaded AEAD channel with independent TX/RX epoch ratchets
/// and an O(1) branchless 64-bit sliding anti-replay window.
pub struct RatchetChannel {
    pub(super) tx: DirectionalKeys,
    pub(super) rx: DirectionalKeys,
    pub(super) tx_chain: SecretBuf<32>,
    pub(super) rx_chain: SecretBuf<32>,
    pub(super) next_rx_arx: Option<PendingRxArx>,
    pub(super) role: Role,
    pub(super) tx_tracker: EpochTracker,
    pub(super) rx_window: ReplayWindow,
}

impl RatchetChannel {
    /// Constructs a channel at epoch 0 from a [`MasterSecret`], [`Role`], and monotonic timestamp.
    pub fn new(master: &MasterSecret, role: Role, now_secs: u64) -> Self {
        let (tx, rx) = derive_session_pair(master, role, 0);
        let (tx_chain, rx_chain) = derive_chain_pair(master, role);
        Self {
            tx,
            rx,
            tx_chain,
            rx_chain,
            next_rx_arx: None,
            role,
            tx_tracker: EpochTracker::new(0, now_secs),
            rx_window: ReplayWindow::new(),
        }
    }

    /// Convenience constructor for the handshake initiator (client).
    #[inline]
    pub fn new_initiator(master: &MasterSecret, now_secs: u64) -> Self {
        Self::new(master, Role::Initiator, now_secs)
    }

    /// Convenience constructor for the handshake responder (server).
    #[inline]
    pub fn new_responder(master: &MasterSecret, now_secs: u64) -> Self {
        Self::new(master, Role::Responder, now_secs)
    }

    /// Returns the active TX epoch number.
    #[inline]
    pub const fn epoch(&self) -> u64 {
        self.tx.epoch
    }

    /// Returns the active TX epoch number.
    #[inline]
    pub const fn tx_epoch(&self) -> u64 {
        self.tx.epoch
    }

    /// Returns the active RX epoch number.
    #[inline]
    pub const fn rx_epoch(&self) -> u64 {
        self.rx.epoch
    }

    /// Returns the number of packets sealed in the active TX epoch.
    #[inline]
    pub const fn tx_packets(&self) -> u64 {
        self.tx_tracker.packets_sent()
    }

    /// Returns `true` when TX packet count or epoch age requires a rekey.
    #[inline]
    pub const fn should_rekey(&self, now_secs: u64) -> bool {
        self.tx_tracker.needs_rekey(now_secs)
    }

    /// Advances ONLY the TX ratchet by one epoch, zeroizing previous TX keys immediately.
    pub fn rekey_tx(&mut self, fresh_kem_ss: Option<&[u8; 32]>, now_secs: u64) -> u64 {
        let next_ep = self.tx_tracker.advance(now_secs);
        let ctx = direction_key_context(self.role, true);
        let (next_chain, next_keys) =
            peek_direction_ratchet(&self.tx_chain, fresh_kem_ss, ctx, next_ep);
        self.tx.zeroize();
        self.tx_chain.zeroize();
        self.tx = next_keys;
        self.tx_chain = next_chain;
        next_ep
    }

    /// Advances BOTH TX and RX ratchets symmetrically (lock-step PCS or symmetric rekey),
    /// immediately zeroizing all superseded keys and resetting the RX anti-replay window.
    ///
    /// # Panics
    /// Panics if `tx_epoch() != rx_epoch()` to prevent silent TX/RX epoch desynchronization.
    pub fn rekey(&mut self, fresh_kem_ss: Option<&[u8; 32]>, now_secs: u64) -> u64 {
        assert_eq!(
            self.tx.epoch, self.rx.epoch,
            "RatchetChannel::rekey requires synchronized tx and rx epochs"
        );
        let tx_ep = self.rekey_tx(fresh_kem_ss, now_secs);
        let rx_ep = self.rx.epoch.wrapping_add(1);
        let rx_ctx = direction_key_context(self.role, false);
        let (next_rx_chain, next_rx_keys) =
            peek_direction_ratchet(&self.rx_chain, fresh_kem_ss, rx_ctx, rx_ep);
        self.rx.zeroize();
        self.rx_chain.zeroize();
        self.next_rx_arx = None;
        self.rx = next_rx_keys;
        self.rx_chain = next_rx_chain;
        self.rx_window.reset();
        tx_ep
    }
}

impl Drop for RatchetChannel {
    fn drop(&mut self) {
        self.tx.zeroize();
        self.rx.zeroize();
        self.tx_chain.zeroize();
        self.rx_chain.zeroize();
        self.next_rx_arx = None;
    }
}
