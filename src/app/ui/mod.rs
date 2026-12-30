//! Native zero-dependency Win32 dark-mode GUI, system tray, and dashboard view model.

pub mod dashboard;
pub mod theme;
pub mod tray;
pub mod win32_controls;
mod win32_dispatch;
mod win32_events;
pub mod win32_window;

#[cfg(test)]
mod tests;
