//! Build script for `arke-syncd`.
//!
//! Ensures the optional `winfsp` dependency is delay-loaded on Windows so
//! `arke-syncd.exe` starts cleanly even when WinFsp is not installed yet or
//! resides outside `PATH` (for example under Inno Setup `RedirectionGuard`).

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    #[cfg(all(feature = "winfsp", target_os = "windows"))]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        winfsp::build::winfsp_link_delayload();
    }
}
