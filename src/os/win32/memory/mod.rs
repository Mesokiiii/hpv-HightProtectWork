//! RAM-pinned secret memory (`VirtualLock`), working-set trimming, and compiler-barrier zeroization.

mod region;
#[cfg(windows)]
mod region_win;
pub mod vlock;
pub mod working_set;
pub mod zeroize;

pub use vlock::LockedSecret;
pub use working_set::{set_below_normal_priority, set_normal_priority, trim_working_set};
pub use zeroize::secure_zeroize;
