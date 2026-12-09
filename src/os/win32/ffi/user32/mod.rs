//! Minimal Win32 GUI, System Tray (`shell32`), GDI, and DWM dark-mode FFI bindings.

pub mod consts;
pub mod funcs;
pub mod gdi_dwm;
pub mod tray;
pub mod types;

pub use consts::*;
pub use funcs::*;
pub use gdi_dwm::*;
pub use tray::*;
pub use types::*;
