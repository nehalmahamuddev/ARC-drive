# Dynamic `tdjson.dll` Loading via `libloading` JSON FFI

---
status: accepted
---

We integrate TDLib by dynamically loading a prebuilt `tdjson.dll` (and platform equivalents) at runtime through a thin Rust `libloading` wrapper over TDLib's C JSON interface (`td_create_client_id`, `td_send`, `td_receive`, `td_execute`), rather than compiling TDLib from C++ source or statically linking via `tdlib-rs` build scripts.

## Considered Options

- **Compile TDLib from C++ source (CMake + vcpkg + OpenSSL/zlib)**: Rejected because building TDLib from source on Windows requires heavy C++ tooling not present in the dev environment, dramatically slows builds, and complicates Arke's cross-platform CI checks.
- **Static link against prebuilt `tdjson.lib` via a heavy binding crate**: Rejected because static linking couples Rust compile-time builds to exact MSVC/ABI toolchains and pulls large generated code into every rebuild.

## Consequences

- `cargo build` and `cargo test` stay fast and portable without requiring CMake or a C++ compiler on developer machines.
- Every `unsafe` FFI boundary is isolated to a tiny wrapper module in `arke-remote`, satisfying Arke's strict `multiple_unsafe_ops_per_block` and `undocumented_unsafe_blocks` clippy rules.
- Releases and local dev runs must ship or locate `tdjson.dll` beside the executable (or in a configured library path), with a clear user-facing error if missing.
