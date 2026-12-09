//! Common Win32 GUI message, window style, popup menu, cursor/icon, and GDI constants.

#![allow(non_upper_case_globals)]

use super::super::types::{DWORD, LPCWSTR, UINT};

// Window Messages
pub const WM_DESTROY: UINT = 0x0002;
pub const WM_SIZE: UINT = 0x0005;
pub const WM_PAINT: UINT = 0x000F;
pub const WM_CLOSE: UINT = 0x0010;
pub const WM_QUIT: UINT = 0x0012;
pub const WM_ERASEBKGND: UINT = 0x0014;
pub const WM_SETFONT: UINT = 0x0030;
pub const WM_COMMAND: UINT = 0x0111;
pub const WM_TIMER: UINT = 0x0113;
pub const WM_CTLCOLORBTN: UINT = 0x0135;
pub const WM_CTLCOLORDLG: UINT = 0x0136;
pub const WM_CTLCOLORSTATIC: UINT = 0x0138;
pub const WM_LBUTTONUP: UINT = 0x0202;
pub const WM_LBUTTONDBLCLK: UINT = 0x0203;
pub const WM_RBUTTONUP: UINT = 0x0205;
pub const WM_CONTEXTMENU: UINT = 0x007B;
pub const WM_APP: UINT = 0x8000;

// Window Styles & Positioning
pub const CS_VREDRAW: UINT = 0x0001;
pub const CS_HREDRAW: UINT = 0x0002;
pub const WS_OVERLAPPED: DWORD = 0x0000_0000;
pub const WS_CAPTION: DWORD = 0x00C0_0000;
pub const WS_SYSMENU: DWORD = 0x0008_0000;
pub const WS_THICKFRAME: DWORD = 0x0004_0000;
pub const WS_MINIMIZEBOX: DWORD = 0x0002_0000;
pub const WS_MAXIMIZEBOX: DWORD = 0x0001_0000;
pub const WS_VISIBLE: DWORD = 0x1000_0000;
pub const WS_CHILD: DWORD = 0x4000_0000;
pub const WS_OVERLAPPEDWINDOW: DWORD =
    WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX;
pub const BS_PUSHBUTTON: DWORD = 0x0000_0000;
pub const BS_OWNERDRAW: DWORD = 0x0000_000B;
pub const SS_LEFT: DWORD = 0x0000_0000;
pub const CW_USEDEFAULT: i32 = -2147483648i32;

// ShowWindow Commands
pub const SW_HIDE: i32 = 0;
pub const SW_SHOWNORMAL: i32 = 1;
pub const SW_SHOW: i32 = 5;
pub const SW_MINIMIZE: i32 = 6;
pub const SW_RESTORE: i32 = 9;

// Window Long Indices
pub const GWLP_USERDATA: i32 = -21;

// Popup Menu Flags
pub const MF_STRING: UINT = 0x0000;
pub const MF_GRAYED: UINT = 0x0001;
pub const MF_CHECKED: UINT = 0x0008;
pub const MF_SEPARATOR: UINT = 0x0800;
pub const TPM_LEFTALIGN: UINT = 0x0000;
pub const TPM_RIGHTBUTTON: UINT = 0x0002;
pub const TPM_BOTTOMALIGN: UINT = 0x0020;
pub const TPM_RETURNCMD: UINT = 0x0100;

// Standard Cursor / Icon Resource IDs (MAKEINTRESOURCEW)
pub const IDC_ARROW: LPCWSTR = 32512usize as LPCWSTR;
pub const IDC_HAND: LPCWSTR = 32649usize as LPCWSTR;
pub const IDI_APPLICATION: LPCWSTR = 32512usize as LPCWSTR;
pub const IDI_SHIELD: LPCWSTR = 32518usize as LPCWSTR;

// GDI / DrawText Constants
pub const TRANSPARENT: i32 = 1;
pub const OPAQUE: i32 = 2;
pub const DEFAULT_GUI_FONT: i32 = 17;
pub const DT_LEFT: UINT = 0x0000;
pub const DT_CENTER: UINT = 0x0001;
pub const DT_VCENTER: UINT = 0x0004;
pub const DT_SINGLELINE: UINT = 0x0020;
