//! Dynamic TDLib JSON FFI layer and high-level Telegram protocol client for ARC Drive v1.
//!
//! Per ADR-0004, TDLib is loaded dynamically at runtime (`tdjson.dll` on Windows,
//! `libtdjson.so` on Linux, `libtdjson.dylib` on macOS) through [`libloading`], isolating all
//! `unsafe` FFI operations inside [`loader`]. All higher-level protocol operations run over the
//! [`TdJsonTransport`] trait so unit tests can drive [`TdClient`] against an in-memory
//! [`MockTdJson`] transport without requiring a native library or live Telegram connection.

pub mod client;
pub mod error;
pub mod loader;
pub mod mock;
pub mod transport;
pub mod types;

pub use client::{TdClient, TdClientConfig, UploadProgressObserver};
pub use error::{
    PREMIUM_MAX_FILE_SIZE, STANDARD_MAX_FILE_SIZE, TdError, TdResult, max_file_size,
    validate_file_size,
};
pub use loader::{DynamicTdJson, TDJSON_LIB_NAME, TdLibSearchConfig};
pub use mock::{MockHandler, MockTdJson};
pub use transport::{ClientId, TdJsonTransport};
pub use types::{
    AuthState, DEFAULT_DRIVE_CHANNEL_DESCRIPTION, DRIVE_CHANNEL_SIGNATURE, DRIVE_CHANNEL_TITLE,
    DownloadOptions, DriveChannel, TdDocument, TdFile, TdLocalFile, TdMessage, TdMessageContent,
    TdRemoteFile, TdlibParameters, UploadDocumentRequest, UserProfile,
};
