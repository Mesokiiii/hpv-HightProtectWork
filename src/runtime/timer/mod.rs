//! Low-overhead monotonic clock and O(1) 256-slot hashed timing wheel.

pub(crate) mod bucket;
pub mod clock;
pub(crate) mod entry;
pub mod wheel;

pub use clock::MonotonicClock;
pub use wheel::{TimerId, TimingWheel, WHEEL_SLOTS};
