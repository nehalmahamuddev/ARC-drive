//! Errors returned by the ARC Drive local store and codecs.

use std::io;

/// Result alias for ARC Drive store operations.
pub type StoreResult<T> = Result<T, StoreError>;

/// Errors produced by the ARC Drive Manifest, Metadata Cache, Upload Queue, and Content Cache.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// A SQLite operation failed.
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// JSON serialization or deserialization failed.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    /// A local filesystem I/O operation failed.
    #[error("io error: {0}")]
    Io(#[from] io::Error),

    /// A Drive path is malformed or attempts traversal outside the Drive root.
    #[error("invalid drive path: {0}")]
    InvalidPath(String),

    /// The Manifest schema version is newer than this client supports.
    #[error("unsupported manifest schema version {found} (max supported: {max_supported})")]
    UnsupportedManifestVersion {
        /// Version found in the serialized Manifest.
        found: u32,
        /// Highest version understood by this build.
        max_supported: u32,
    },

    /// Encoded Caption Metadata exceeded Telegram's caption character limit.
    #[error("caption metadata exceeds Telegram limit ({len} > {max} chars)")]
    CaptionTooLong {
        /// Encoded caption length in UTF-16/Unicode scalar count.
        len: usize,
        /// Maximum allowed caption length.
        max: usize,
    },

    /// Caption Metadata had the ARC Drive prefix but invalid JSON or fields.
    #[error("malformed caption metadata: {0}")]
    MalformedCaption(String),

    /// Target node, Trash entry, or Upload Queue job was not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// An entry already exists at the destination path.
    #[error("already exists: {0}")]
    AlreadyExists(String),

    /// Invalid state transition or argument.
    #[error("invalid operation: {0}")]
    InvalidOperation(String),
}
