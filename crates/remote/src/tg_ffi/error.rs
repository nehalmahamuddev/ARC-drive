//! Typed errors, `FLOOD_WAIT` / retryable classification, and ADR-0003 file size limits.

use std::io;
use std::path::PathBuf;

/// Telegram's native single-file upload limit for standard accounts (2000 MiB = 2,097,152,000 bytes).
///
/// Per ADR-0003, ARC Drive v1 uploads plain, unchunked documents and enforces Telegram's native
/// MTProto limit (at most 4,000 parts of 512 KiB each for standard accounts).
pub const STANDARD_MAX_FILE_SIZE: u64 = 2000 * 1024 * 1024;

/// Telegram's native single-file upload limit for Telegram Premium accounts (4000 MiB = 4,194,304,000 bytes).
///
/// Telegram Premium allows up to 8,000 parts of 512 KiB each per uploaded file.
pub const PREMIUM_MAX_FILE_SIZE: u64 = 4000 * 1024 * 1024;

/// Returns Telegram's native maximum file size in bytes for the given account tier.
pub const fn max_file_size(is_premium: bool) -> u64 {
    if is_premium {
        PREMIUM_MAX_FILE_SIZE
    } else {
        STANDARD_MAX_FILE_SIZE
    }
}

/// Validates that `size` does not exceed Telegram's native per-file limit (ADR-0003).
pub fn validate_file_size(size: u64, is_premium: bool) -> TdResult<()> {
    let limit = max_file_size(is_premium);
    if size > limit {
        return Err(TdError::FileTooLarge {
            size,
            limit,
            is_premium,
        });
    }
    Ok(())
}

/// Result alias for TDLib FFI and protocol operations.
pub type TdResult<T> = Result<T, TdError>;

/// Errors returned by the TDLib FFI loader and high-level Telegram protocol client.
#[derive(Debug, thiserror::Error)]
pub enum TdError {
    /// The native TDLib shared library (`tdjson.dll` / `libtdjson.so` / `libtdjson.dylib`) could
    /// not be located or loaded from any candidate path.
    #[error(
        "TDLib shared library ({library_name}) could not be loaded; searched: {searched_display}. {details}"
    )]
    LibraryNotFound {
        /// Platform library filename (e.g. `tdjson.dll`).
        library_name: &'static str,
        /// Paths attempted in order before failing.
        searched: Vec<PathBuf>,
        /// Formatted list of searched paths for user-facing display.
        searched_display: String,
        /// Underlying loader error summary.
        details: String,
    },

    /// A required C symbol was missing from the loaded TDLib shared library.
    #[error("TDLib library is missing required symbol `{symbol}`: {details}")]
    SymbolNotFound {
        /// Name of the missing C symbol.
        symbol: &'static str,
        /// Underlying loader error message.
        details: String,
    },

    /// A JSON request could not be encoded for FFI (e.g. embedded NUL byte).
    #[error("invalid TDLib request: {0}")]
    InvalidRequest(String),

    /// JSON serialization or deserialization failed.
    #[error("TDLib JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Telegram rate-limited the request (`FLOOD_WAIT`).
    #[error("Telegram rate limit (FLOOD_WAIT): retry after {retry_after_secs}s ({message})")]
    FloodWait {
        /// Minimum seconds to wait before retrying.
        retry_after_secs: u64,
        /// Original TDLib error message.
        message: String,
    },

    /// A transient TDLib or network error that can be retried with backoff.
    #[error("retryable Telegram error ({code}): {message}")]
    Retryable {
        /// TDLib numeric error code.
        code: i32,
        /// TDLib error message.
        message: String,
    },

    /// A non-retryable TDLib API error response (`@type == "error"`).
    #[error("Telegram API error ({code}): {message}")]
    Api {
        /// TDLib numeric error code.
        code: i32,
        /// TDLib error message.
        message: String,
    },

    /// The file exceeds Telegram's native single-file upload limit (ADR-0003).
    #[error(
        "file size ({size} bytes) exceeds Telegram {} limit of {limit} bytes",
        if *.is_premium { "Premium 4 GB" } else { "standard 2 GB" }
    )]
    FileTooLarge {
        /// Actual file size in bytes.
        size: u64,
        /// Applicable Telegram limit in bytes.
        limit: u64,
        /// Whether the account has Telegram Premium.
        is_premium: bool,
    },

    /// Waiting for a correlated TDLib response timed out.
    #[error("timed out waiting for TDLib response to `{method}`")]
    Timeout {
        /// TDLib method name (`@type`) that timed out.
        method: String,
    },

    /// The TDLib response had an unexpected `@type` or was missing a required field.
    #[error("unexpected TDLib response: expected `{expected}`, got `{actual}`")]
    UnexpectedResponse {
        /// Expected TDLib `@type` or structure.
        expected: &'static str,
        /// Actual `@type` or summary received.
        actual: String,
    },

    /// The Drive Channel could not be found.
    #[error("ARC Drive channel not found")]
    ChannelNotFound,

    /// The user cancelled the operation while it was in flight.
    #[error("Telegram operation cancelled")]
    Cancelled,

    /// An operation was attempted while the account was in an incompatible auth state.
    #[error("invalid Telegram auth state: expected {expected}, got {actual}")]
    InvalidAuthState {
        /// Expected state description.
        expected: String,
        /// Actual current state description.
        actual: String,
    },

    /// Local filesystem I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

impl TdError {
    /// Classifies a TDLib `@type == "error"` payload into [`Self::FloodWait`],
    /// [`Self::Retryable`], or [`Self::Api`].
    pub fn classify_td_error(code: i32, message: String) -> Self {
        if let Some(secs) = parse_flood_wait_secs(code, &message) {
            return Self::FloodWait {
                retry_after_secs: secs,
                message,
            };
        }

        if is_transient_td_error(code, &message) {
            return Self::Retryable { code, message };
        }

        Self::Api { code, message }
    }

    /// Returns `true` if the operation should be retried after backoff or flood wait.
    pub const fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::FloodWait { .. } | Self::Retryable { .. } | Self::Timeout { .. }
        )
    }

    /// Returns the required wait duration in seconds if this error is a `FLOOD_WAIT`.
    pub const fn flood_wait_secs(&self) -> Option<u64> {
        match self {
            Self::FloodWait {
                retry_after_secs, ..
            } => Some(*retry_after_secs),
            _ => None,
        }
    }
}

/// Extracts retry-after seconds from TDLib flood-wait errors such as:
/// - `code = 429`, `message = "Too Many Requests: retry after 35"`
/// - `code = 420`, `message = "FLOOD_WAIT_42"`
/// - `message = "FLOOD_PREMIUM_WAIT_10"`
fn parse_flood_wait_secs(code: i32, message: &str) -> Option<u64> {
    if let Some(secs) = extract_trailing_uint(message, "FLOOD_WAIT_") {
        return Some(secs);
    }
    if let Some(secs) = extract_trailing_uint(message, "FLOOD_PREMIUM_WAIT_") {
        return Some(secs);
    }
    if let Some(secs) = extract_case_insensitive_uint(message, "retry after ") {
        return Some(secs);
    }
    if code == 429 {
        // Code 429 is always rate-limiting; default to 1s if no explicit seconds were parsed.
        return Some(1);
    }
    None
}

fn extract_trailing_uint(haystack: &str, marker: &str) -> Option<u64> {
    let idx = haystack.find(marker)?;
    let rest = &haystack[idx + marker.len()..];
    parse_leading_uint(rest)
}

fn extract_case_insensitive_uint(haystack: &str, marker_lower: &str) -> Option<u64> {
    let lower = haystack.to_ascii_lowercase();
    let idx = lower.find(marker_lower)?;
    let rest = &haystack[idx + marker_lower.len()..];
    parse_leading_uint(rest)
}

fn parse_leading_uint(s: &str) -> Option<u64> {
    let digits: String = s.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u64>().ok()
}

fn is_transient_td_error(code: i32, message: &str) -> bool {
    if (500..=599).contains(&code) || code == 408 {
        return true;
    }
    let upper = message.to_ascii_uppercase();
    upper.contains("TIMEOUT")
        || upper.contains("TIMED OUT")
        || upper.contains("NETWORK")
        || upper.contains("CONNECTION")
        || upper.contains("INTERNAL")
        || upper.contains("TEMPORARILY UNAVAILABLE")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_flood_wait_429_retry_after() {
        let err = TdError::classify_td_error(429, "Too Many Requests: retry after 37".into());
        assert_eq!(err.flood_wait_secs(), Some(37));
        assert!(err.is_retryable());
        assert!(matches!(
            err,
            TdError::FloodWait {
                retry_after_secs: 37,
                ..
            }
        ));
    }

    #[test]
    fn classifies_flood_wait_token_format() {
        let err = TdError::classify_td_error(420, "FLOOD_WAIT_120".into());
        assert_eq!(err.flood_wait_secs(), Some(120));
        assert!(err.is_retryable());
    }

    #[test]
    fn classifies_5xx_and_network_as_retryable() {
        let err_500 = TdError::classify_td_error(500, "Internal Server Error".into());
        assert!(err_500.is_retryable());
        assert_eq!(err_500.flood_wait_secs(), None);
        assert!(matches!(err_500, TdError::Retryable { code: 500, .. }));

        let err_net = TdError::classify_td_error(0, "Connection reset by peer".into());
        assert!(err_net.is_retryable());
        assert!(matches!(err_net, TdError::Retryable { .. }));
    }

    #[test]
    fn classifies_client_errors_as_non_retryable_api() {
        let err = TdError::classify_td_error(400, "PHONE_CODE_INVALID".into());
        assert!(!err.is_retryable());
        assert_eq!(err.flood_wait_secs(), None);
        assert!(matches!(err, TdError::Api { code: 400, .. }));
    }

    #[test]
    fn enforces_standard_and_premium_file_size_limits() {
        assert_eq!(max_file_size(false), STANDARD_MAX_FILE_SIZE);
        assert_eq!(max_file_size(true), PREMIUM_MAX_FILE_SIZE);

        // Standard account: exactly at 2000 MiB succeeds; 1 byte over fails.
        assert!(validate_file_size(STANDARD_MAX_FILE_SIZE, false).is_ok());
        let err = validate_file_size(STANDARD_MAX_FILE_SIZE + 1, false).unwrap_err();
        assert!(matches!(
            err,
            TdError::FileTooLarge {
                is_premium: false,
                limit: STANDARD_MAX_FILE_SIZE,
                ..
            }
        ));

        // Premium account: 3 GiB succeeds; 1 byte over 4000 MiB fails.
        assert!(validate_file_size(3 * 1024 * 1024 * 1024, true).is_ok());
        assert!(validate_file_size(PREMIUM_MAX_FILE_SIZE, true).is_ok());
        let err = validate_file_size(PREMIUM_MAX_FILE_SIZE + 1, true).unwrap_err();
        assert!(matches!(
            err,
            TdError::FileTooLarge {
                is_premium: true,
                limit: PREMIUM_MAX_FILE_SIZE,
                ..
            }
        ));
    }
}
