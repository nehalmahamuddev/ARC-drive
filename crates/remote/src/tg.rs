//! High-level ARC Drive v1 orchestrator combining [`TdClient`] and [`DriveStore`].
//!
//! Coordinates Telegram authentication (phone + OTP, 2FA, QR, logout), private `ARC Drive`
//! Drive Channel discovery/creation, pinned Manifest hydration & 3-way merge, Caption Metadata
//! recovery + virtual `/Inbox`, offline SQLite Metadata Cache + FTS5 search, bounded 2 GiB LRU
//! Content Cache, SHA-256 deduplicated uploads with active+Trash reference counting, durable
//! Upload Queue retries, live-edit save-back, and throttled Manifest commits.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arke_core::{Entry, EntryKind};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};

use crate::error::{RemoteError, RemoteResult};
use crate::tg_ffi::{
    AuthState, DriveChannel, TdClient, TdClientConfig, TdError, TdJsonTransport, TdLibSearchConfig,
    TdlibParameters, UserProfile,
};
use crate::tg_store::{
    DriveNode, DriveStore, DriveStoreConfig, Manifest, MergeConflict, TrashEntry, normalize_path,
};

mod sync;
#[cfg(test)]
mod tests;
mod transfer;

/// Default Telegram Desktop API ID used when no environment override is provided.
pub const DEFAULT_TG_API_ID: i32 = 2040;

/// Default Telegram Desktop API hash used when no environment override is provided.
pub const DEFAULT_TG_API_HASH: &str = "b18441a1ff607e10a989891a5462e627";

/// Canonical virtual Trash folder path inside `tg://drive`.
pub const TRASH_PATH: &str = "/.trash";

/// Default retention window for soft-deleted items in virtual `Trash` (30 days in milliseconds).
pub const TRASH_RETENTION_MS: i64 = 30 * 86_400_000;

/// Local `Metadata Cache` and `Content Cache` presence of a canonical ARC Drive path.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DriveNodePresence {
    /// Path does not currently exist in `Metadata Cache`.
    #[default]
    Missing,
    /// Active file node in `Metadata Cache`.
    File {
        /// `true` when bytes are cached locally in `Content Cache` (or 0-byte).
        cached_locally: bool,
    },
    /// Active folder node in `Metadata Cache` (or drive root `"/"`).
    Folder {
        /// `true` when every descendant file is cached locally (or folder has no files).
        all_cached_locally: bool,
    },
}

/// Read-only local sync/cache status snapshot for one canonical ARC Drive path (used by
/// `arke-syncd` to answer Windows File Explorer overlay queries without network I/O).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DrivePathSyncStatus {
    /// Metadata and local `Content Cache` presence.
    pub presence: DriveNodePresence,
    /// Unfinished `Upload Queue` status for this path or any descendant.
    pub queue: crate::tg_store::QueuePrefixStatus,
}

/// Outcome of an automated or manual 30-day `Trash` retention sweep.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrashPurgeReport {
    /// Number of expired `Trash` entries removed from `Metadata Cache` and `Manifest`.
    pub purged_entries: usize,
    /// `telegram_message_id`s deleted from the `Drive Channel` after their `File Reference`
    /// count across active folders and `Trash` reached zero.
    pub deleted_message_ids: Vec<i64>,
}

/// Canonical virtual Inbox folder path inside `tg://drive` for unmanaged channel files.
pub const INBOX_PATH: &str = crate::tg_store::INBOX_PATH;

/// Default maximum chat list size scanned during Drive Channel discovery.
pub const DEFAULT_CHAT_LIST_LIMIT: i32 = 200;

/// Default page size when scanning Drive Channel history for recovery or `/Inbox`.
pub const DEFAULT_HISTORY_PAGE_SIZE: i32 = 100;

/// Default maximum number of automatic retries on Telegram `FLOOD_WAIT` responses.
pub const DEFAULT_MAX_FLOOD_WAIT_RETRIES: u32 = 3;

/// Telegram API credentials (`api_id` and `api_hash`) passed to TDLib's `setTdlibParameters`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TelegramApiCredentials {
    /// Telegram API ID from `my.telegram.org`.
    pub api_id: i32,
    /// Telegram API hash from `my.telegram.org`.
    pub api_hash: String,
}

impl Default for TelegramApiCredentials {
    fn default() -> Self {
        Self {
            api_id: DEFAULT_TG_API_ID,
            api_hash: DEFAULT_TG_API_HASH.to_owned(),
        }
    }
}

impl TelegramApiCredentials {
    /// Loads Telegram API credentials from `ARC_DRIVE_TG_API_ID` / `TELEGRAM_API_ID` and
    /// `ARC_DRIVE_TG_API_HASH` / `TELEGRAM_API_HASH`, falling back to built-in defaults.
    pub fn from_env_or_default() -> Self {
        let api_id = std::env::var("ARC_DRIVE_TG_API_ID")
            .or_else(|_| std::env::var("TELEGRAM_API_ID"))
            .ok()
            .and_then(|raw| raw.trim().parse::<i32>().ok())
            .filter(|&id| id > 0)
            .unwrap_or(DEFAULT_TG_API_ID);

        let api_hash = std::env::var("ARC_DRIVE_TG_API_HASH")
            .or_else(|_| std::env::var("TELEGRAM_API_HASH"))
            .ok()
            .map(|raw| raw.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_TG_API_HASH.to_owned());

        Self { api_id, api_hash }
    }
}

/// Configuration for creating a [`TelegramDrive`] instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TelegramDriveConfig {
    /// Telegram API ID and hash for TDLib initialization.
    pub credentials: TelegramApiCredentials,
    /// Root per-account local directory holding `metadata.db`, `content_cache/`, `tdlib/`, and
    /// upload staging files. Wiped completely on Logout.
    pub account_dir: PathBuf,
    /// Local SQLite store, Content Cache budget (default 2 GiB), and Manifest throttle policy.
    pub store: DriveStoreConfig,
    /// Number of chats scanned when discovering an existing `ARC Drive` channel.
    pub chat_list_limit: i32,
    /// Number of messages fetched per page during Caption Metadata history recovery.
    pub history_page_size: i32,
    /// Maximum automatic retry attempts when Telegram responds with `FLOOD_WAIT`.
    pub max_flood_wait_retries: u32,
    /// Whether to sleep for the `FLOOD_WAIT` interval between Manifest commit retries.
    ///
    /// Set to `false` in unit tests for instant deterministic backoff verification.
    pub sleep_on_flood_wait: bool,
    /// Whether to connect to Telegram test data centers.
    pub use_test_dc: bool,
    /// Initial online/offline connectivity state.
    pub online: bool,
}

impl TelegramDriveConfig {
    /// Creates a default ARC Drive configuration stored under `account_dir`.
    pub fn new(account_dir: impl Into<PathBuf>) -> Self {
        Self {
            credentials: TelegramApiCredentials::from_env_or_default(),
            account_dir: account_dir.into(),
            store: DriveStoreConfig::default(),
            chat_list_limit: DEFAULT_CHAT_LIST_LIMIT,
            history_page_size: DEFAULT_HISTORY_PAGE_SIZE,
            max_flood_wait_retries: DEFAULT_MAX_FLOOD_WAIT_RETRIES,
            sleep_on_flood_wait: true,
            use_test_dc: false,
            online: true,
        }
    }
}

/// Result returned by [`TelegramDrive::logout`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogoutSummary {
    /// Number of pending uploads that existed in the durable Upload Queue when logout ran.
    pub pending_uploads_discarded: u64,
    /// Whether TDLib's `logOut` RPC completed successfully.
    pub tdlib_logged_out: bool,
    /// Local account directory that was wiped from disk.
    pub wiped_dir: PathBuf,
}

/// Summary returned by [`TelegramDrive::sync`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncReport {
    /// Active private `ARC Drive` channel.
    pub channel: DriveChannel,
    /// Resulting Manifest revision hydrated into SQLite.
    pub manifest_revision: u64,
    /// Pinned Manifest message ID in the Drive Channel, if one exists.
    pub manifest_message_id: Option<i64>,
    /// True when the pinned Manifest was missing or corrupted and rebuilt from Caption Metadata.
    pub recovered_from_history: bool,
    /// Number of managed files recovered from Caption Metadata (0 when hydrated from pin).
    pub recovered_managed_files: usize,
    /// Number of unmanaged files surfaced in virtual `/Inbox` during recovery.
    pub recovered_inbox_files: usize,
    /// Any last-write-wins conflicts resolved when merging local and remote Manifests.
    pub merge_conflicts: Vec<MergeConflict>,
}

/// Summary returned when committing and pinning a Manifest revision to Telegram.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestFlushResult {
    /// Revision number written to Telegram.
    pub revision: u64,
    /// Message ID of the newly pinned Manifest message.
    pub message_id: i64,
    /// Conflicts resolved via compare-and-merge if another device committed concurrently.
    pub conflicts: Vec<MergeConflict>,
}

/// Details of a single completed file upload or deduplicated reference creation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadOutcome {
    /// Final canonical Drive path after applying [`crate::tg_store::CollisionPolicy`].
    pub path: String,
    /// File size in bytes.
    pub size: u64,
    /// Lowercase hex SHA-256 content hash.
    pub sha256: String,
    /// Telegram message ID referenced by this file in the Drive Channel.
    pub message_id: i64,
    /// Telegram remote file identifier.
    pub telegram_file_id: String,
    /// True when an identical SHA-256 was already stored and network upload was skipped (ADR-0005).
    pub deduplicated: bool,
    /// Superseded Telegram message ID that reached ref-count 0 and was deleted, if any.
    pub deleted_superseded_message_id: Option<i64>,
}

/// Outcome of processing a single job from the durable Upload Queue.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum QueueStepOutcome {
    /// No eligible jobs are ready right now.
    Empty,
    /// Drive is currently offline; queued jobs remain untouched for later retry.
    Offline,
    /// Job was skipped due to [`crate::tg_store::CollisionPolicy::Skip`].
    Skipped {
        /// Queue job identifier.
        job_id: i64,
        /// Existing target Drive path.
        target_path: String,
    },
    /// Job completed (either via SHA-256 dedup or lossless Telegram document upload).
    Uploaded {
        /// Queue job identifier.
        job_id: i64,
        /// Upload details.
        outcome: UploadOutcome,
    },
    /// Job hit a retryable error (`FLOOD_WAIT` or transient network failure) and was scheduled for
    /// backoff retry.
    DeferredRetry {
        /// Queue job identifier.
        job_id: i64,
        /// Delay in milliseconds until `next_retry_at`.
        retry_after_ms: u64,
        /// Diagnostic error text.
        error: String,
    },
    /// Job exceeded Telegram's native 2 GB / 4 GB single-file limit (ADR-0003) and was rejected.
    RejectedTooLarge {
        /// Queue job identifier.
        job_id: i64,
        /// Actual file size in bytes.
        size: u64,
        /// Applicable Telegram account limit in bytes.
        limit: u64,
        /// Whether the account has Telegram Premium.
        is_premium: bool,
    },
}

/// Runtime identity and authorization snapshot synchronized from a remote [`TelegramDrive`] host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteDriveState {
    /// Current TDLib authorization state.
    pub auth_state: AuthState,
    /// Authenticated Telegram user profile, when signed in.
    pub user_profile: Option<UserProfile>,
    /// Discovered or created private `ARC Drive` channel, when loaded.
    pub drive_channel: Option<DriveChannel>,
    /// Whether the host daemon considers Telegram connectivity online.
    pub is_online: bool,
    /// Whether the signed-in account has Telegram Premium (4 GiB vs 2 GiB file limit).
    pub is_premium: bool,
    /// Single-file upload limit in bytes (`STANDARD_MAX_FILE_SIZE` or `PREMIUM_MAX_FILE_SIZE`).
    pub max_file_size: u64,
}

impl Default for RemoteDriveState {
    fn default() -> Self {
        Self {
            auth_state: AuthState::WaitTdlibParameters,
            user_profile: None,
            drive_channel: None,
            is_online: true,
            is_premium: false,
            max_file_size: crate::tg_ffi::STANDARD_MAX_FILE_SIZE,
        }
    }
}

/// Remote backend delegate for [`TelegramDrive`] when TDLib (`td.binlog`) is owned exclusively by
/// an out-of-process daemon (`arke-syncd`) while both processes share SQLite WAL `DriveStore`.
pub trait TelegramDriveRemote: Send + Sync {
    /// Fetches the latest runtime auth/profile/channel snapshot from the host daemon.
    fn remote_state(&self) -> RemoteResult<RemoteDriveState>;
    /// Initializes TDLib parameters on the host daemon and returns the updated state.
    fn init_tdlib(&self) -> RemoteResult<RemoteDriveState>;
    /// Refreshes authorization state on the host daemon.
    fn refresh_auth_state(&self) -> RemoteResult<RemoteDriveState>;
    /// Submits the phone number for OTP login.
    fn submit_phone_number(&self, phone_number: &str) -> RemoteResult<RemoteDriveState>;
    /// Submits the SMS/Telegram OTP verification code.
    fn submit_auth_code(&self, code: &str) -> RemoteResult<RemoteDriveState>;
    /// Submits the 2FA cloud password.
    fn submit_2fa_password(&self, password: &str) -> RemoteResult<RemoteDriveState>;
    /// Initiates QR code login and returns the `tg://login?token=...` URI.
    fn request_qr_login(&self) -> RemoteResult<String>;
    /// Polls incoming TDLib updates for QR confirmation and returns the updated state.
    fn poll_auth_state(&self, timeout_secs: f64) -> RemoteResult<RemoteDriveState>;
    /// Fetches the signed-in user's profile (`getMe`).
    fn refresh_profile(&self) -> RemoteResult<UserProfile>;
    /// Logs out of TDLib and wipes the per-account directory on the host daemon.
    fn logout(&self, force: bool) -> RemoteResult<LogoutSummary>;
    /// Notifies the host daemon about an explicit online/offline toggle.
    fn set_online(&self, online: bool) -> RemoteResult<()>;
    /// Ensures the private `ARC Drive` Telegram channel exists or is discovered.
    fn ensure_drive_channel(&self) -> RemoteResult<DriveChannel>;
    /// Synchronizes local metadata against the pinned Manifest (or channel history recovery).
    fn sync_at(&self, now_ms: i64) -> RemoteResult<SyncReport>;
    /// Scans Drive Channel history for unmanaged documents into virtual `/Inbox`.
    fn sync_inbox_at(&self, now_ms: i64) -> RemoteResult<usize>;
    /// Reconciles a missing Telegram message by removing its broken reference.
    fn reconcile_missing_message_at(&self, drive_path: &str, now_ms: i64) -> RemoteResult<bool>;
    /// Flushes dirty Manifest edits if throttle thresholds are met.
    fn maybe_flush_manifest_at(&self, now_ms: i64) -> RemoteResult<Option<ManifestFlushResult>>;
    /// Immediately flushes dirty Manifest edits to Telegram.
    fn flush_manifest_now_at(&self, now_ms: i64) -> RemoteResult<ManifestFlushResult>;
    /// Downloads/fetches the thumbnail bytes for `drive_path`.
    fn thumbnail(&self, drive_path: &str) -> RemoteResult<Option<Vec<u8>>>;
    /// Ensures `drive_path` is downloaded into Content Cache and returns its path.
    fn fetch_to_cache(&self, drive_path: &str, max: u64) -> RemoteResult<PathBuf>;
    /// Creates a folder in metadata and flushes the Manifest.
    fn mkdir_at(&self, drive_path: &str, now_ms: i64) -> RemoteResult<()>;
    /// Renames or moves a file/folder subtree and flushes the Manifest.
    fn rename_at(&self, from_path: &str, to_path: &str, now_ms: i64) -> RemoteResult<()>;
    /// Soft-deletes an active entry into virtual Trash and flushes the Manifest.
    fn move_to_trash_at(&self, drive_path: &str, now_ms: i64) -> RemoteResult<Vec<TrashEntry>>;
    /// Restores a Trash entry and flushes the Manifest.
    fn restore_from_trash_at(
        &self,
        trash_id: &str,
        target_path_override: Option<&str>,
        now_ms: i64,
    ) -> RemoteResult<DriveNode>;
    /// Permanently deletes one Trash entry (ref-counted Telegram deletion).
    fn permanently_delete_trash_entry_at(
        &self,
        trash_id: &str,
        now_ms: i64,
    ) -> RemoteResult<Vec<i64>>;
    /// Empties virtual Trash (ref-counted Telegram deletion).
    fn empty_trash_at(&self, now_ms: i64) -> RemoteResult<Vec<i64>>;
    /// Purges expired Trash entries older than `retention_ms`.
    fn purge_expired_trash_at(
        &self,
        now_ms: i64,
        retention_ms: i64,
    ) -> RemoteResult<TrashPurgeReport>;
    /// Permanently deletes an active path bypassing Trash.
    fn permanent_delete_at(&self, drive_path: &str, now_ms: i64) -> RemoteResult<Vec<i64>>;
    /// Updates the Content Cache budget on the host daemon.
    fn set_content_cache_budget(&self, max_bytes: u64) -> RemoteResult<()>;
    /// Marks whether the UI currently owns an active foreground upload batch.
    fn set_foreground_upload(&self, active: bool) -> RemoteResult<()>;
    /// Processes a single queued upload job immediately with live byte progress streaming.
    fn process_upload_job(
        &self,
        job_id: i64,
        observer: Option<&dyn crate::tg_ffi::UploadProgressObserver>,
    ) -> RemoteResult<QueueStepOutcome>;
    /// Processes the next ready upload job from the queue.
    fn process_upload_queue_once_at(&self, now_ms: i64) -> RemoteResult<QueueStepOutcome>;
}

enum DriveTransport {
    Local(Arc<TdClient>),
    RemoteProxy(Arc<dyn TelegramDriveRemote>),
}

struct DriveRuntimeState {
    user_profile: Option<UserProfile>,
    drive_channel: Option<DriveChannel>,
    last_synced_manifest: Option<Manifest>,
    staging_seq: u64,
    /// Epoch-ms deadline until which throttled Manifest flushes back off after a Telegram
    /// `FLOOD_WAIT` on `sendMessage` or `pinChatMessage`.
    manifest_cooldown_until_ms: i64,
    remote_state_cache: Option<RemoteDriveState>,
}

/// RAII guard marking an active foreground upload batch on a [`TelegramDrive`].
///
/// While at least one guard is held, throttled Manifest flushes and background queue workers yield
/// so multi-file folder uploads never stall on repeated `pinChatMessage` rate limits or race on
/// newly enqueued jobs.
pub struct ForegroundUploadGuard<'a> {
    drive: &'a TelegramDrive,
}

impl Drop for ForegroundUploadGuard<'_> {
    fn drop(&mut self) {
        let prev = self.drive.foreground_uploads.fetch_sub(1, Ordering::AcqRel);
        if prev == 1
            && let Some(proxy) = self.drive.remote_proxy()
        {
            let _ = proxy.set_foreground_upload(false);
        }
    }
}

/// ARC Drive v1 orchestrator bridging [`TdClient`] and per-account [`DriveStore`].
pub struct TelegramDrive {
    transport: DriveTransport,
    config: TelegramDriveConfig,
    store: RwLock<Option<DriveStore>>,
    online: AtomicBool,
    init_lock: Mutex<()>,
    pub(crate) channel_lock: Mutex<()>,
    pub(crate) manifest_lock: Mutex<()>,
    foreground_uploads: AtomicUsize,
    remote_foreground_upload: AtomicBool,
    runtime: Mutex<DriveRuntimeState>,
}

impl std::fmt::Debug for TelegramDrive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let rt = self.runtime.lock();
        let auth = match &self.transport {
            DriveTransport::Local(client) => client.auth_state(),
            DriveTransport::RemoteProxy(_) => rt
                .remote_state_cache
                .as_ref()
                .map_or(AuthState::Closed, |s| s.auth_state.clone()),
        };
        f.debug_struct("TelegramDrive")
            .field("account_dir", &self.config.account_dir)
            .field("online", &self.online.load(Ordering::Relaxed))
            .field("auth_state", &auth)
            .field("has_profile", &rt.user_profile.is_some())
            .field("has_channel", &rt.drive_channel.is_some())
            .finish_non_exhaustive()
    }
}

impl TelegramDrive {
    /// Creates a new [`TelegramDrive`] around an already-constructed [`TdClient`].
    ///
    /// Opens the per-account SQLite [`DriveStore`] and automatically recovers any uploads left in
    /// `Uploading` state from a prior crash or unclean shutdown.
    pub fn with_client(client: Arc<TdClient>, config: TelegramDriveConfig) -> RemoteResult<Self> {
        let store = DriveStore::open(&config.account_dir, config.store)?;
        let _ = store.upload_queue().recover_interrupted(now_epoch_ms())?;
        let online = AtomicBool::new(config.online);
        Ok(Self {
            transport: DriveTransport::Local(client),
            config,
            store: RwLock::new(Some(store)),
            online,
            init_lock: Mutex::new(()),
            channel_lock: Mutex::new(()),
            manifest_lock: Mutex::new(()),
            foreground_uploads: AtomicUsize::new(0),
            remote_foreground_upload: AtomicBool::new(false),
            runtime: Mutex::new(DriveRuntimeState {
                user_profile: None,
                drive_channel: None,
                last_synced_manifest: None,
                staging_seq: 0,
                manifest_cooldown_until_ms: 0,
                remote_state_cache: None,
            }),
        })
    }

    /// Creates a [`TelegramDrive`] backed by a remote host delegate (such as `arke-syncd`) while
    /// sharing only the multi-process SQLite WAL [`DriveStore`].
    pub fn with_remote_proxy(
        proxy: Arc<dyn TelegramDriveRemote>,
        config: TelegramDriveConfig,
    ) -> RemoteResult<Self> {
        let store = DriveStore::open(&config.account_dir, config.store)?;
        let online = AtomicBool::new(config.online);
        let initial_state = proxy.remote_state().ok();
        let user_profile = initial_state.as_ref().and_then(|s| s.user_profile.clone());
        let drive_channel = initial_state.as_ref().and_then(|s| s.drive_channel.clone());
        Ok(Self {
            transport: DriveTransport::RemoteProxy(proxy),
            config,
            store: RwLock::new(Some(store)),
            online,
            init_lock: Mutex::new(()),
            channel_lock: Mutex::new(()),
            manifest_lock: Mutex::new(()),
            foreground_uploads: AtomicUsize::new(0),
            remote_foreground_upload: AtomicBool::new(false),
            runtime: Mutex::new(DriveRuntimeState {
                user_profile,
                drive_channel,
                last_synced_manifest: None,
                staging_seq: 0,
                manifest_cooldown_until_ms: 0,
                remote_state_cache: initial_state,
            }),
        })
    }

    /// Creates a new [`TelegramDrive`] using a custom [`TdJsonTransport`] (e.g. `MockTdJson`).
    pub fn with_transport(
        transport: Arc<dyn TdJsonTransport>,
        client_config: TdClientConfig,
        config: TelegramDriveConfig,
    ) -> RemoteResult<Self> {
        let client = Arc::new(TdClient::with_config(transport, client_config)?);
        Self::with_client(client, config)
    }

    /// Loads `tdjson.dll` / `libtdjson` using the default ADR-0004 search order and creates a
    /// [`TelegramDrive`].
    pub fn from_dynamic_default(config: TelegramDriveConfig) -> RemoteResult<Self> {
        let client = Arc::new(TdClient::from_dynamic_default()?);
        Self::with_client(client, config)
    }

    /// Loads `tdjson.dll` / `libtdjson` using `search` configuration and creates a
    /// [`TelegramDrive`].
    pub fn from_dynamic(
        search: &TdLibSearchConfig,
        config: TelegramDriveConfig,
    ) -> RemoteResult<Self> {
        let client = Arc::new(TdClient::from_dynamic(search)?);
        Self::with_client(client, config)
    }

    /// Returns the underlying local [`TdClient`], or `None` when running as an IPC proxy.
    pub fn client(&self) -> Option<&Arc<TdClient>> {
        match &self.transport {
            DriveTransport::Local(client) => Some(client),
            DriveTransport::RemoteProxy(_) => None,
        }
    }

    pub(crate) fn local_client(&self) -> RemoteResult<&Arc<TdClient>> {
        self.client()
            .ok_or_else(|| RemoteError::Server("remote proxy mode has no local TdClient".into()))
    }

    pub(crate) fn remote_proxy(&self) -> Option<&Arc<dyn TelegramDriveRemote>> {
        match &self.transport {
            DriveTransport::Local(_) => None,
            DriveTransport::RemoteProxy(proxy) => Some(proxy),
        }
    }

    /// Returns `true` when TDLib operations are proxied to an external daemon such as `arke-syncd`.
    pub fn is_remote_proxy(&self) -> bool {
        self.remote_proxy().is_some()
    }

    fn apply_remote_state(&self, state: RemoteDriveState) -> AuthState {
        let auth = state.auth_state.clone();
        let mut rt = self.runtime.lock();
        if state.user_profile.is_some() {
            rt.user_profile.clone_from(&state.user_profile);
        } else if !matches!(auth, AuthState::Ready) {
            rt.user_profile = None;
        }
        if state.drive_channel.is_some() {
            rt.drive_channel.clone_from(&state.drive_channel);
        } else if !matches!(auth, AuthState::Ready) {
            rt.drive_channel = None;
        }
        rt.remote_state_cache = Some(state);
        auth
    }

    /// Returns the active [`TelegramDriveConfig`].
    pub const fn config(&self) -> &TelegramDriveConfig {
        &self.config
    }

    /// Returns the per-account local root directory.
    pub fn account_dir(&self) -> &Path {
        &self.config.account_dir
    }

    /// Returns whether this Drive instance currently considers itself online.
    pub fn is_online(&self) -> bool {
        self.online.load(Ordering::Relaxed)
    }

    /// Updates the online/offline connectivity flag.
    pub fn set_online(&self, online: bool) {
        self.online.store(online, Ordering::Relaxed);
        if let Some(proxy) = self.remote_proxy() {
            let _ = proxy.set_online(online);
        }
    }

    /// Updates the remote-client foreground upload indicator (called by `arke-syncd` when `arc-drive.exe`
    /// begins or finishes a foreground batch).
    pub fn set_remote_foreground_upload(&self, active: bool) {
        self.remote_foreground_upload
            .store(active, Ordering::Release);
    }

    /// Marks the start of a foreground upload batch and returns an RAII guard that clears the
    /// active count on drop.
    pub fn begin_foreground_upload(&self) -> ForegroundUploadGuard<'_> {
        let prev = self.foreground_uploads.fetch_add(1, Ordering::AcqRel);
        if prev == 0
            && let Some(proxy) = self.remote_proxy()
        {
            let _ = proxy.set_foreground_upload(true);
        }
        ForegroundUploadGuard { drive: self }
    }

    /// Returns `true` while one or more foreground upload batches are actively running.
    pub fn has_foreground_uploads(&self) -> bool {
        self.foreground_uploads.load(Ordering::Acquire) > 0
            || self.remote_foreground_upload.load(Ordering::Acquire)
    }

    /// Returns the cached authenticated [`UserProfile`], if loaded via `getMe`.
    pub fn user_profile(&self) -> Option<UserProfile> {
        let cached = self.runtime.lock().user_profile.clone();
        if cached.is_some() {
            return cached;
        }
        if let Some(proxy) = self.remote_proxy()
            && let Ok(state) = proxy.remote_state()
        {
            let _ = self.apply_remote_state(state);
            return self.runtime.lock().user_profile.clone();
        }
        None
    }

    /// Returns the cached [`DriveChannel`], if discovered or created.
    pub fn drive_channel(&self) -> Option<DriveChannel> {
        let cached = self.runtime.lock().drive_channel.clone();
        if cached.is_some() {
            return cached;
        }
        if let Some(proxy) = self.remote_proxy()
            && let Ok(state) = proxy.remote_state()
        {
            let _ = self.apply_remote_state(state);
            return self.runtime.lock().drive_channel.clone();
        }
        None
    }

    /// Returns Telegram's native single-file upload size limit for this account
    /// (2000 MiB standard, 4000 MiB Telegram Premium per ADR-0003).
    pub fn max_file_size(&self) -> u64 {
        match &self.transport {
            DriveTransport::Local(client) => client.max_file_size(),
            DriveTransport::RemoteProxy(_) => self
                .runtime
                .lock()
                .remote_state_cache
                .as_ref()
                .map_or(crate::tg_ffi::STANDARD_MAX_FILE_SIZE, |s| s.max_file_size),
        }
    }

    /// Returns whether the authenticated user has Telegram Premium (`false` until `getMe` reports
    /// `is_premium == true`).
    pub fn is_premium(&self) -> bool {
        match &self.transport {
            DriveTransport::Local(client) => client.is_premium(),
            DriveTransport::RemoteProxy(_) => self
                .runtime
                .lock()
                .remote_state_cache
                .as_ref()
                .is_some_and(|s| s.is_premium),
        }
    }

    // ─── Auth & Account lifecycle ─────────────────────────────────────────────────────────────

    /// Initializes TDLib with the configured `api_id`, `api_hash`, and per-account database
    /// directory (`<account_dir>/tdlib`), then returns the resulting [`AuthState`].
    ///
    /// Idempotent and serialized across threads: if TDLib has already moved past
    /// `WaitTdlibParameters` (or reports `Unexpected setTdlibParameters`), returns the active
    /// [`AuthState`] instead of failing.
    pub fn init_tdlib(&self) -> RemoteResult<AuthState> {
        self.require_online()?;
        if let Some(proxy) = self.remote_proxy() {
            return Ok(self.apply_remote_state(proxy.init_tdlib()?));
        }
        let _guard = self.init_lock.lock();
        let client = self.local_client()?;
        if self.auth_state() != AuthState::WaitTdlibParameters {
            return self.refresh_auth_state();
        }
        let mut params = TdlibParameters::new(
            self.config.credentials.api_id,
            self.config.credentials.api_hash.clone(),
            self.config.account_dir.join("tdlib"),
        );
        params.use_test_dc = self.config.use_test_dc;
        match client.set_tdlib_parameters(&params) {
            Ok(()) => {}
            Err(TdError::Api {
                code: 400,
                ref message,
            }) if message.contains("Unexpected setTdlibParameters") => {}
            Err(err) => return Err(err.into()),
        }
        self.refresh_auth_state()
    }

    /// Returns the most recently observed TDLib [`AuthState`] without touching the network.
    pub fn auth_state(&self) -> AuthState {
        match &self.transport {
            DriveTransport::Local(client) => client.auth_state(),
            DriveTransport::RemoteProxy(proxy) => match proxy.remote_state() {
                Ok(state) => self.apply_remote_state(state),
                Err(_) => self
                    .runtime
                    .lock()
                    .remote_state_cache
                    .as_ref()
                    .map_or(AuthState::WaitTdlibParameters, |s| s.auth_state.clone()),
            },
        }
    }

    /// Queries TDLib for the current [`AuthState`] and loads [`UserProfile`] automatically once
    /// [`AuthState::Ready`] is reached.
    pub fn refresh_auth_state(&self) -> RemoteResult<AuthState> {
        self.require_online()?;
        if let Some(proxy) = self.remote_proxy() {
            return Ok(self.apply_remote_state(proxy.refresh_auth_state()?));
        }
        let state = self.local_client()?.get_authorization_state()?;
        if state == AuthState::Ready && self.user_profile().is_none() {
            let _ = self.refresh_profile()?;
        }
        Ok(state)
    }

    /// Submits the user's phone number to begin Phone OTP authentication.
    pub fn submit_phone_number(&self, phone_number: &str) -> RemoteResult<AuthState> {
        self.require_online()?;
        if let Some(proxy) = self.remote_proxy() {
            return Ok(self.apply_remote_state(proxy.submit_phone_number(phone_number)?));
        }
        self.local_client()?
            .set_authentication_phone_number(phone_number)?;
        self.refresh_auth_state()
    }

    /// Submits the SMS/Telegram OTP verification code.
    ///
    /// Automatically loads [`UserProfile`] (`is_premium`) if authorization transitions directly to
    /// [`AuthState::Ready`].
    pub fn submit_auth_code(&self, code: &str) -> RemoteResult<AuthState> {
        self.require_online()?;
        if let Some(proxy) = self.remote_proxy() {
            return Ok(self.apply_remote_state(proxy.submit_auth_code(code)?));
        }
        self.local_client()?.check_authentication_code(code)?;
        self.refresh_auth_state()
    }

    /// Submits the account's 2FA cloud password.
    ///
    /// Automatically loads [`UserProfile`] (`is_premium`) once [`AuthState::Ready`] is reached.
    pub fn submit_2fa_password(&self, password: &str) -> RemoteResult<AuthState> {
        self.require_online()?;
        if let Some(proxy) = self.remote_proxy() {
            return Ok(self.apply_remote_state(proxy.submit_2fa_password(password)?));
        }
        self.local_client()?
            .check_authentication_password(password)?;
        self.refresh_auth_state()
    }

    /// Initiates QR code login (`requestQrCodeAuthentication`) and returns the
    /// `tg://login?token=...` URI to display as a QR code.
    pub fn request_qr_login(&self) -> RemoteResult<String> {
        self.require_online()?;
        if let Some(proxy) = self.remote_proxy() {
            return proxy.request_qr_login();
        }
        Ok(self.local_client()?.request_qr_code_authentication(&[])?)
    }

    /// Polls incoming TDLib updates (e.g. while waiting for QR scan confirmation) and returns the
    /// latest [`AuthState`], automatically loading [`UserProfile`] once [`AuthState::Ready`].
    pub fn poll_auth_state(&self, timeout_secs: f64) -> RemoteResult<AuthState> {
        self.require_online()?;
        if let Some(proxy) = self.remote_proxy() {
            return Ok(self.apply_remote_state(proxy.poll_auth_state(timeout_secs)?));
        }
        let client = self.local_client()?;
        let _ = client.poll_updates(timeout_secs)?;
        let state = client.auth_state();
        if state == AuthState::Ready && self.user_profile().is_none() {
            let _ = self.refresh_profile()?;
        }
        Ok(state)
    }

    /// Fetches the authenticated user's profile (`getMe`) and updates cached `is_premium` status.
    pub fn refresh_profile(&self) -> RemoteResult<UserProfile> {
        self.require_online()?;
        if let Some(proxy) = self.remote_proxy() {
            let profile = proxy.refresh_profile()?;
            {
                let mut rt = self.runtime.lock();
                rt.user_profile = Some(profile.clone());
                if let Some(cache) = rt.remote_state_cache.as_mut() {
                    cache.is_premium = profile.is_premium;
                    cache.max_file_size = profile.max_file_size();
                    cache.user_profile = Some(profile.clone());
                }
            }
            return Ok(profile);
        }
        let profile = self.local_client()?.get_me()?;
        self.runtime.lock().user_profile = Some(profile.clone());
        Ok(profile)
    }

    /// Returns the number of pending uploads in the durable Upload Queue (`Queued`, `Uploading`,
    /// `FailedRetryable`).
    ///
    /// Callers should check this before [`Self::logout`] to warn the user about unsynced uploads.
    pub fn pending_uploads_count(&self) -> RemoteResult<u64> {
        self.with_store(|store| Ok(store.upload_queue().pending_count()?))
    }

    /// Logs out of Telegram and permanently wipes all local account data (SQLite Metadata Cache,
    /// FTS5 search index, durable Upload Queue, bounded Content Cache, and TDLib database dir).
    ///
    /// When `force` is `false` and [`Self::pending_uploads_count`] is non-zero, returns an error
    /// without logging out or wiping data so the UI can confirm with the user first.
    pub fn logout(&self, force: bool) -> RemoteResult<LogoutSummary> {
        let pending = match self.pending_uploads_count() {
            Ok(n) => n,
            Err(RemoteError::NeedsLogin) => 0,
            Err(err) => return Err(err),
        };
        if pending > 0 && !force {
            return Err(RemoteError::Server(format!(
                "cannot log out with {pending} pending upload(s); retry with force=true after user confirmation"
            )));
        }

        if let Some(proxy) = self.remote_proxy() {
            {
                let mut rt = self.runtime.lock();
                rt.user_profile = None;
                rt.drive_channel = None;
                rt.last_synced_manifest = None;
                rt.remote_state_cache = None;
            }
            // Drop this process's SQLite handle before `arke-syncd` wipes `<account_dir>`.
            drop(self.store.write().take());
            return proxy.logout(force);
        }

        let client = self.local_client()?;
        let tdlib_logged_out = if self.is_online() {
            match client.log_out() {
                Ok(()) => {
                    // Wait briefly for TDLib to finish transitioning to `Closed` and release
                    // `td.binlog` before wiping the account directory and recreating a client.
                    let _ = client.wait_until_closed(Duration::from_secs(5));
                    true
                }
                Err(TdError::Api { code: 401, .. } | TdError::InvalidAuthState { .. }) => false,
                Err(err) if force => {
                    log::warn!("TDLib logOut failed during forced logout: {err}");
                    false
                }
                Err(err) => return Err(err.into()),
            }
        } else {
            false
        };

        {
            let mut rt = self.runtime.lock();
            rt.user_profile = None;
            rt.drive_channel = None;
            rt.last_synced_manifest = None;
        }

        let taken_store = self.store.write().take();
        if let Some(drive_store) = taken_store {
            drive_store.wipe_account()?;
        } else {
            DriveStore::wipe_account_dir(&self.config.account_dir)?;
        }

        Ok(LogoutSummary {
            pending_uploads_discarded: pending,
            tdlib_logged_out,
            wiped_dir: self.config.account_dir.clone(),
        })
    }

    // ─── Internal helpers shared with submodules ──────────────────────────────────────────────

    pub(crate) fn require_online(&self) -> RemoteResult<()> {
        if !self.is_online() {
            return Err(RemoteError::Unreachable("Telegram Drive (offline)".into()));
        }
        Ok(())
    }

    /// Like [`Self::require_online`], and the account must also be signed in (`AuthState::Ready`):
    /// before that TDLib rejects every request (`setTdlibParameters` first) and local metadata
    /// must not be edited as if it belonged to a signed-in drive.
    pub(crate) fn require_ready(&self) -> RemoteResult<()> {
        self.require_online()?;
        if self.auth_state() != AuthState::Ready {
            return Err(RemoteError::NeedsLogin);
        }
        Ok(())
    }

    pub(crate) fn with_store<T>(
        &self,
        f: impl FnOnce(&DriveStore) -> RemoteResult<T>,
    ) -> RemoteResult<T> {
        let guard = self.store.read();
        let res = guard.as_ref().map_or(Err(RemoteError::NeedsLogin), f);
        drop(guard);
        res
    }

    pub(crate) fn next_staging_path(&self, suffix: &str) -> PathBuf {
        let seq = {
            let mut rt = self.runtime.lock();
            rt.staging_seq = rt.staging_seq.saturating_add(1);
            rt.staging_seq
        };
        self.config
            .account_dir
            .join("staging")
            .join(format!("upload-{}-{seq}.{suffix}", std::process::id()))
    }
}

pub(crate) fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

pub(crate) fn epoch_ms_to_system_time(ms: i64) -> Option<SystemTime> {
    if ms >= 0 {
        UNIX_EPOCH.checked_add(Duration::from_millis(ms.cast_unsigned()))
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_millis(ms.unsigned_abs()))
    }
}

pub(crate) fn node_to_entry(node: &DriveNode) -> Entry {
    let kind = if node.is_folder {
        EntryKind::Dir
    } else {
        EntryKind::File
    };
    let size = if node.is_folder { 0 } else { node.size };
    Entry::new(
        node.name.as_str(),
        kind,
        size,
        epoch_ms_to_system_time(node.modified_at),
        0,
    )
}

pub(crate) fn trash_entry_to_entry(trash: &TrashEntry) -> Entry {
    let kind = if trash.is_folder {
        EntryKind::Dir
    } else {
        EntryKind::File
    };
    let size = trash.file.as_ref().map_or(0, |f| f.size);
    let leaf = trash
        .original_path
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(trash.id.as_str());
    Entry::new(
        leaf,
        kind,
        size,
        epoch_ms_to_system_time(trash.deleted_at),
        0,
    )
}

pub(crate) fn normalize_drive_path(path: &str) -> RemoteResult<String> {
    Ok(normalize_path(path)?)
}
