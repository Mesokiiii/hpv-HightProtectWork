//! Forward-secret epoch ratcheting, policy limits, and O(1) sliding anti-replay window.

pub mod codec;
pub mod epoch;
pub mod padded;
pub mod rekey;
pub mod state;
pub mod window;

pub use epoch::{should_rekey, EpochTracker, MAX_PACKETS_PER_EPOCH, MAX_SECS_PER_EPOCH};
pub use rekey::{peek_direction_ratchet, peek_ratchet_step, ratchet_step};
pub use state::RatchetChannel;
pub use window::ReplayWindow;
