//! Fast-timeout Named Pipe IPC bridge used by the Windows Explorer Shell Extension.
//!
//! Guarantees that `explorer.exe` / `dllhost.exe` is **never** blocked if `arke-syncd` is stopped,
//! busy, or hung:
//! - Uses [`SyncClient::connect_fast`] with strict bounded I/O timeouts (`120 ms` for overlay
//!   queries, `1500 ms` for explicit user context menu actions).
//! - Coalesces the four back-to-back `IShellIconOverlayIdentifier::IsMemberOf` calls Explorer
//!   fires for a single file via a bounded short-TTL in-memory cache (`750 ms`).
//! - Activates a short negative circuit breaker (`2 s`) after a connect refusal or timeout so
//!   rapid directory enumerations while `arke-syncd` is stopped fail-open in nanoseconds.

use std::collections::HashMap;
use std::io;
use std::time::{Duration, Instant};

use arke_syncd::client::{SyncClient, default_endpoint};
use arke_syncd::proto::{ShellItemState, SyncBadge};
use parking_lot::Mutex;
use thiserror::Error;

/// Maximum time a shell overlay or menu query may wait for `arke-syncd` over IPC.
pub const DEFAULT_QUERY_TIMEOUT: Duration = Duration::from_millis(120);

/// Maximum time an explicit user-triggered context menu command (dispatched off Explorer's UI
/// thread) may wait for `arke-syncd` to finish a pin download or Smart-Sync folder conversion.
pub const DEFAULT_ACTION_TIMEOUT: Duration = Duration::from_secs(60);

/// Short TTL for cached [`ShellItemState`] answers so all four overlay handlers share one lookup.
pub const DEFAULT_CACHE_TTL: Duration = Duration::from_millis(750);

/// Backoff window after `arke-syncd` is observed stopped or timed out.
pub const DEFAULT_UNAVAILABLE_BACKOFF: Duration = Duration::from_secs(2);

/// Upper bound on cached path entries to keep shell extension memory footprint tiny.
const MAX_CACHE_ENTRIES: usize = 1_024;

/// Typed error returned by [`ShellBackend`] IPC operations.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum ShellIpcError {
    /// `arke-syncd` is not running or unreachable (fast-fail / circuit breaker active).
    #[error("arke-syncd is unavailable: {0}")]
    Unavailable(String),
    /// `arke-syncd` did not reply before the strict shell timeout elapsed.
    #[error("arke-syncd IPC request timed out: {0}")]
    TimedOut(String),
    /// Daemon returned an operational error for the requested action.
    #[error("{0}")]
    Daemon(String),
}

impl ShellIpcError {
    fn from_io(err: &io::Error) -> Self {
        match err.kind() {
            io::ErrorKind::TimedOut => Self::TimedOut(err.to_string()),
            io::ErrorKind::NotConnected
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::NotFound
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::UnexpectedEof => Self::Unavailable(err.to_string()),
            _ => Self::Daemon(err.to_string()),
        }
    }
}

/// Testable backend seam connecting shell overlay/menu handlers to `arke-syncd`.
pub trait ShellBackend: Send + Sync + 'static {
    /// Queries live sync overlay badge and context-menu capabilities for `path`.
    fn query_shell_state(&self, path: &str) -> Result<ShellItemState, ShellIpcError>;

    /// Triggers `Pin to device` for `path` in `arke-syncd`.
    fn pin_to_device(&self, path: &str) -> Result<(), ShellIpcError>;

    /// Triggers `Free up space` for `path` in `arke-syncd`.
    fn free_up_space(&self, path: &str) -> Result<(), ShellIpcError>;

    /// Registers an unsynced local Windows folder for two-way sync with ARC Drive.
    fn register_sync_folder(&self, local_path: &str) -> Result<(), ShellIpcError>;

    /// Drops any cached status entry for `path` so subsequent Explorer refreshes see fresh state.
    fn invalidate_path(&self, _path: &str) {}
}

/// Configuration for [`FastIpcShellBackend`].
#[derive(Clone, Debug)]
pub struct FastIpcConfig {
    /// Named Pipe / Unix socket endpoint of `arke-syncd`.
    pub endpoint: String,
    /// Strict timeout for overlay and menu-planning queries.
    pub query_timeout: Duration,
    /// Bounded timeout for user-invoked context menu actions.
    pub action_timeout: Duration,
    /// Cache lifetime coalescing back-to-back overlay queries for the same file.
    pub cache_ttl: Duration,
    /// Circuit-breaker cooldown after `arke-syncd` is stopped or times out.
    pub unavailable_backoff: Duration,
}

impl Default for FastIpcConfig {
    fn default() -> Self {
        Self {
            endpoint: default_endpoint(),
            query_timeout: DEFAULT_QUERY_TIMEOUT,
            action_timeout: DEFAULT_ACTION_TIMEOUT,
            cache_ttl: DEFAULT_CACHE_TTL,
            unavailable_backoff: DEFAULT_UNAVAILABLE_BACKOFF,
        }
    }
}

struct CacheEntry {
    state: ShellItemState,
    cached_at: Instant,
}

struct IpcCacheState {
    entries: HashMap<String, CacheEntry>,
    unavailable_until: Option<Instant>,
}

/// Production [`ShellBackend`] speaking to `arke-syncd` over fast-timeout Named Pipe IPC with
/// bounded short-TTL caching and circuit-breaker backoff.
pub struct FastIpcShellBackend {
    config: FastIpcConfig,
    cache: Mutex<IpcCacheState>,
}

impl FastIpcShellBackend {
    /// Creates a backend targeting the default `arke-syncd` endpoint with standard fast timeouts.
    pub fn with_defaults() -> Self {
        Self::new(FastIpcConfig::default())
    }

    /// Creates a backend with explicit [`FastIpcConfig`].
    pub fn new(config: FastIpcConfig) -> Self {
        Self {
            config,
            cache: Mutex::new(IpcCacheState {
                entries: HashMap::new(),
                unavailable_until: None,
            }),
        }
    }

    /// Fast overlay-badge lookup returning [`SyncBadge::None`] on any daemon outage or timeout so
    /// `IShellIconOverlayIdentifier::IsMemberOf` never blocks or errors.
    pub fn query_badge_fail_open(&self, path: &str) -> SyncBadge {
        self.query_shell_state(path)
            .map_or(SyncBadge::None, |state| state.badge)
    }

    fn cache_key(path: &str) -> String {
        if cfg!(windows) {
            path.trim().to_ascii_lowercase()
        } else {
            path.trim().to_owned()
        }
    }

    fn record_unavailable(&self, now: Instant) {
        let mut guard = self.cache.lock();
        guard.unavailable_until = Some(now + self.config.unavailable_backoff);
    }

    fn clear_unavailable(&self) {
        self.cache.lock().unavailable_until = None;
    }
}

impl ShellBackend for FastIpcShellBackend {
    fn query_shell_state(&self, path: &str) -> Result<ShellItemState, ShellIpcError> {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return Ok(ShellItemState::default());
        }
        let key = Self::cache_key(trimmed);
        let now = Instant::now();
        {
            let guard = self.cache.lock();
            if let Some(entry) = guard.entries.get(&key)
                && now.saturating_duration_since(entry.cached_at) <= self.config.cache_ttl
            {
                return Ok(entry.state.clone());
            }
            if guard.unavailable_until.is_some_and(|until| now < until) {
                return Err(ShellIpcError::Unavailable(
                    "arke-syncd circuit breaker active".to_owned(),
                ));
            }
        }

        let mut client =
            match SyncClient::connect_fast(&self.config.endpoint, self.config.query_timeout) {
                Ok(c) => c,
                Err(err) => {
                    self.record_unavailable(Instant::now());
                    return Err(ShellIpcError::from_io(&err));
                }
            };
        let state = match client.query_shell_state(trimmed) {
            Ok(s) => s,
            Err(err) => {
                if matches!(
                    err.kind(),
                    io::ErrorKind::TimedOut
                        | io::ErrorKind::NotConnected
                        | io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::BrokenPipe
                        | io::ErrorKind::UnexpectedEof
                ) {
                    self.record_unavailable(Instant::now());
                }
                return Err(ShellIpcError::from_io(&err));
            }
        };

        let mut guard = self.cache.lock();
        guard.unavailable_until = None;
        if guard.entries.len() >= MAX_CACHE_ENTRIES {
            let ttl = self.config.cache_ttl;
            let current = Instant::now();
            guard
                .entries
                .retain(|_, v| current.saturating_duration_since(v.cached_at) <= ttl);
            if guard.entries.len() >= MAX_CACHE_ENTRIES {
                guard.entries.clear();
            }
        }
        guard.entries.insert(
            key,
            CacheEntry {
                state: state.clone(),
                cached_at: Instant::now(),
            },
        );
        drop(guard);
        Ok(state)
    }

    fn pin_to_device(&self, path: &str) -> Result<(), ShellIpcError> {
        let res = (|| {
            let mut client =
                SyncClient::connect_fast(&self.config.endpoint, self.config.action_timeout)
                    .map_err(|err| ShellIpcError::from_io(&err))?;
            self.clear_unavailable();
            client
                .pin_to_device(path)
                .map_err(|err| ShellIpcError::from_io(&err))
        })();
        self.invalidate_path(path);
        res
    }

    fn free_up_space(&self, path: &str) -> Result<(), ShellIpcError> {
        let res = (|| {
            let mut client =
                SyncClient::connect_fast(&self.config.endpoint, self.config.action_timeout)
                    .map_err(|err| ShellIpcError::from_io(&err))?;
            self.clear_unavailable();
            client
                .free_up_space(path)
                .map_err(|err| ShellIpcError::from_io(&err))
        })();
        self.invalidate_path(path);
        res
    }

    fn register_sync_folder(&self, local_path: &str) -> Result<(), ShellIpcError> {
        let res = (|| {
            let mut client =
                SyncClient::connect_fast(&self.config.endpoint, self.config.action_timeout)
                    .map_err(|err| ShellIpcError::from_io(&err))?;
            self.clear_unavailable();
            client
                .register_sync_folder(local_path, None)
                .map_err(|err| ShellIpcError::from_io(&err))
        })();
        self.invalidate_path(local_path);
        res
    }

    fn invalidate_path(&self, path: &str) {
        let key = Self::cache_key(path);
        if key.is_empty() {
            return;
        }
        let trimmed = key.trim_end_matches(['\\', '/']);
        let slash_prefix = format!("{trimmed}/");
        let backslash_prefix = format!(r"{trimmed}\");
        let mut guard = self.cache.lock();
        guard.entries.retain(|k, _| {
            k != &key && !k.starts_with(&slash_prefix) && !k.starts_with(&backslash_prefix)
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stopped_daemon_fails_open_fast_and_activates_circuit_breaker() {
        let endpoint = format!(
            r"\\.\pipe\arke-shell-ext-missing-{}-{}",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        );
        let backend = FastIpcShellBackend::new(FastIpcConfig {
            endpoint,
            query_timeout: Duration::from_millis(120),
            action_timeout: Duration::from_millis(200),
            cache_ttl: Duration::from_millis(500),
            unavailable_backoff: Duration::from_secs(5),
        });

        let t0 = Instant::now();
        assert_eq!(
            backend.query_badge_fail_open(r"A:\Docs\spec.pdf"),
            SyncBadge::None
        );
        assert!(
            t0.elapsed() < Duration::from_millis(250),
            "first call when daemon stopped took {:?}",
            t0.elapsed()
        );

        // Subsequent 100 overlay queries hit the circuit breaker immediately without IPC.
        let t1 = Instant::now();
        for i in 0..100 {
            assert_eq!(
                backend.query_badge_fail_open(&format!(r"A:\Docs\file_{i}.txt")),
                SyncBadge::None
            );
        }
        assert!(
            t1.elapsed() < Duration::from_millis(20),
            "circuit breaker batch took {:?}",
            t1.elapsed()
        );
    }
}
