//! Single-account ARC Drive background sync daemon (`arke-syncd`) and IPC bridge.

pub mod client;
pub mod daemon;
pub mod proto;
#[cfg(windows)]
pub mod sec;
pub mod server;
