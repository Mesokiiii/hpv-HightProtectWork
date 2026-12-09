//! Cross-subsystem self-test orchestration and end-to-end integration tests.

pub mod stages;
pub mod wiring;

#[cfg(test)]
mod e2e_tests;
