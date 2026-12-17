//! Out-of-Process Windows File Explorer COM Shell Extension DLL for ARC Drive.
//!
//! Provides:
//! - Four `IShellIconOverlayIdentifier` COM handlers displaying live sync status overlays
//!   (`Synced`, `Syncing`, `CloudOnly`, `Error/Conflict`) on mounted ARC Drive and synced local
//!   folder items.
//! - One `IShellExtInit` + `IContextMenu` COM handler exposing `Pin to device`, `Free up space`,
//!   and `Sync this folder with ARC Drive` right-click commands.
//! - Out-of-Process COM Surrogate registration (`AppID` + `DllSurrogate = ""`) so the DLL runs
//!   isolated from `explorer.exe`, plus strict fast-timeout Named Pipe IPC with short-TTL caching
//!   and negative circuit-breaker backoff so File Explorer is never blocked if `arke-syncd` is
//!   stopped or unreachable.

// Tests may unwrap and panic.
#![cfg_attr(
    all(test, windows),
    expect(clippy::unwrap_used, reason = "a failing test should stop right there")
)]

#[cfg(windows)]
pub mod com;
pub mod icons;
pub mod ids;
pub mod ipc;
pub mod menu_logic;
pub mod registration;
