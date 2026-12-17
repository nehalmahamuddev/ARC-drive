//! Single-account ARC Drive background sync daemon (`arke-syncd`) and IPC bridge.

// Tests may unwrap and panic.
#![cfg_attr(
    test,
    expect(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::unwrap_in_result,
        reason = "a failing test should stop right there"
    )
)]

pub mod client;
pub mod daemon;
pub mod folder_sync;
pub mod guard;
pub mod ignore;
pub mod lifecycle;
pub mod mount;
pub mod proto;
pub mod sec;
pub mod server;
pub mod smart_sync;
pub mod vfs;
pub mod writeback;
