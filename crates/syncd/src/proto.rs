//! Versioned length-prefixed IPC wire protocol between `arke-syncd` and clients (`arke.exe`).
//!
//! Transport is a byte stream (Windows Named Pipe restricted to the current user SID; Unix domain
//! socket on non-Windows). Every frame is prefixed with a 4-byte little-endian payload length and
//! capped at [`MAX_FRAME`] bytes. The first message on every connection is [`Request::Hello`].

use std::io::{self, Read, Write};

use arke_remote::error::RemoteError;
use arke_remote::tg::{
    LogoutSummary, ManifestFlushResult, QueueStepOutcome, RemoteDriveState, SyncReport,
    TrashPurgeReport,
};
use arke_remote::tg_ffi::{DriveChannel, UserProfile};
use arke_remote::tg_store::{DriveNode, TrashEntry};
use serde::{Deserialize, Serialize};

/// Protocol version exchanged in [`Request::Hello`] / [`Reply::Hello`]; both sides must match.
pub const VERSION: u32 = 1;

/// Default Windows Named Pipe name for the single-account `arke-syncd` daemon.
#[cfg(windows)]
pub const PIPE_NAME: &str = r"\\.\pipe\arke-syncd";

/// Default Unix domain socket filename for `arke-syncd` under the user runtime directory.
#[cfg(not(windows))]
pub const SOCKET_NAME: &str = "arke-syncd.sock";

/// Maximum accepted wire frame payload in bytes (32 MiB).
pub const MAX_FRAME: usize = 32 * 1024 * 1024;

/// Structured error kind preserved across the `arke-syncd` IPC boundary for [`RemoteError`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemoteRpcError {
    /// Connecting to Telegram failed (offline/unreachable).
    Unreachable(String),
    /// Timed out waiting for Telegram/TDLib.
    Timeout,
    /// Connection dropped mid-operation.
    Lost,
    /// Account is not signed in yet (`AuthState != Ready`).
    NeedsLogin,
    /// Authentication credentials were rejected.
    LoginFailed,
    /// Target path or entry does not exist.
    NotFound,
    /// Permission denied.
    Denied,
    /// Target path already exists.
    Exists,
    /// File exceeds size limit.
    TooLarge,
    /// Operation was cancelled cooperatively by the caller.
    Cancelled,
    /// Server/storage/local error message.
    Server(String),
}

impl From<&RemoteError> for RemoteRpcError {
    fn from(err: &RemoteError) -> Self {
        match err {
            RemoteError::NoSuchHost(h) | RemoteError::Unreachable(h) => {
                Self::Unreachable(h.clone())
            }
            RemoteError::Timeout => Self::Timeout,
            RemoteError::Lost => Self::Lost,
            RemoteError::NeedsLogin => Self::NeedsLogin,
            RemoteError::LoginFailed => Self::LoginFailed,
            RemoteError::NotFound => Self::NotFound,
            RemoteError::Denied => Self::Denied,
            RemoteError::Exists => Self::Exists,
            RemoteError::TooLarge => Self::TooLarge,
            RemoteError::Cancelled => Self::Cancelled,
            other => Self::Server(other.to_string()),
        }
    }
}

impl From<RemoteRpcError> for RemoteError {
    fn from(err: RemoteRpcError) -> Self {
        match err {
            RemoteRpcError::Unreachable(h) => Self::Unreachable(h),
            RemoteRpcError::Timeout => Self::Timeout,
            RemoteRpcError::Lost => Self::Lost,
            RemoteRpcError::NeedsLogin => Self::NeedsLogin,
            RemoteRpcError::LoginFailed => Self::LoginFailed,
            RemoteRpcError::NotFound => Self::NotFound,
            RemoteRpcError::Denied => Self::Denied,
            RemoteRpcError::Exists => Self::Exists,
            RemoteRpcError::TooLarge => Self::TooLarge,
            RemoteRpcError::Cancelled => Self::Cancelled,
            RemoteRpcError::Server(msg) => Self::Server(msg),
        }
    }
}

/// High-level connectivity and authentication state of the active ARC Drive session.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectionState {
    /// Verifying TDLib availability and stored Telegram session.
    #[default]
    Checking,
    /// Signed in and connected to Telegram (`AuthState::Ready`).
    Connected {
        /// Display label of the signed-in account (`@username`, full name, or phone).
        account_label: String,
    },
    /// Offline; `has_cached_session` indicates whether the local `Metadata Cache` is browsable.
    Offline {
        /// Whether a verified local `Metadata Cache` is available offline.
        has_cached_session: bool,
    },
    /// Not signed in (or session revoked/expired remotely).
    SignedOut {
        /// `true` when a previously verified session expired or was revoked remotely.
        expired: bool,
    },
    /// Unrecoverable setup or runtime error until resolved.
    Error {
        /// User-readable diagnostic summary.
        reason: String,
    },
}

/// Authoritative snapshot of the background sync daemon's live state.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    /// Active ARC Drive session connectivity state.
    pub connection: ConnectionState,
    /// `true` when background `Upload Queue` draining and remote sync ticks are globally paused.
    pub paused: bool,
    /// Number of durable jobs currently waiting in the SQLite `Upload Queue`.
    pub pending_uploads: u64,
    /// Number of transfers currently in flight (active uploads and hydrations/downloads).
    #[serde(default)]
    pub active_transfers: u64,
    /// Smoothed real-time upload speed in bytes per second.
    #[serde(default)]
    pub upload_bytes_per_sec: u64,
    /// Smoothed real-time download/hydration speed in bytes per second.
    #[serde(default)]
    pub download_bytes_per_sec: u64,
    /// Total number of structured entries currently recorded in the daemon Error Log.
    #[serde(default)]
    pub error_log_count: u64,
    /// Monotonic revision bumped on every Error Log insertion, removal, or clear.
    #[serde(default)]
    pub error_log_revision: u64,
    /// Mounted Windows virtual drive root (e.g. `"A:\\"`), or `None` when unmounted.
    pub mounted_drive: Option<String>,
    /// Most recent transient or terminal sync error, if any.
    pub last_error: Option<String>,
    /// Active roots currently paused by the unmount or mass-delete protection guard.
    #[serde(default)]
    pub paused_roots: Vec<PausedRootInfo>,
    /// Pending mass-delete confirmation alerts awaiting explicit user approval or rejection.
    #[serde(default)]
    pub pending_alerts: Vec<MassDeleteAlert>,
    /// Local paths of connected sync folders currently in Smart Sync (on-demand virtual link) mode.
    #[serde(default)]
    pub smart_synced_folders: Vec<String>,
}

/// Classification of a daemon-recorded operational error or conflict surfaced in Error Logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorCategory {
    /// File exceeded the ADR-0003 Telegram upload size limit (2 GB standard / 4 GB Premium).
    FileTooLarge,
    /// Simultaneous offline local and remote edits produced a preserved conflict copy.
    Conflict,
    /// Transient or terminal remote sync / `Upload Queue` failure.
    SyncFailed,
    /// Virtual drive mount or remount failure.
    MountFailed,
    /// Unmount, external drive disconnect, or abnormal mass-delete burst paused a sync root.
    SafetyGuard,
}

/// Scope protected by the unmount and mass-delete protection guard.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum GuardScope {
    /// The mounted WinFsp ARC Drive virtual volume.
    VirtualDrive,
    /// One selective local sync folder mapped to an ARC Drive remote root.
    LocalFolder {
        /// Absolute local folder path on this machine.
        local_path: String,
        /// Canonical ARC Drive remote root path.
        remote_path: String,
    },
}

/// Direction of a held bulk deletion awaiting user confirmation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PendingDeleteDirection {
    /// Local deletions waiting to move remote items into 30-day virtual `Trash`.
    LocalToRemoteTrash,
    /// Remote deletions waiting to remove unmodified local files on disk.
    RemoteToLocalDisk,
}

/// Reason a specific sync root is currently paused by the safety guard.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RootPauseReason {
    /// The WinFsp virtual drive volume was unmounted.
    VolumeUnmounted,
    /// The external or local volume hosting a synced folder disconnected or became unavailable.
    VolumeDisconnected,
    /// An abnormal burst of deletions exceeded safety thresholds and awaits user confirmation.
    MassDeletePending {
        /// Identifier of the corresponding [`MassDeleteAlert`].
        alert_id: u64,
    },
}

/// Live summary of one sync root paused by the unmount / mass-delete protection guard.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PausedRootInfo {
    /// Protected sync scope (virtual drive or local sync folder).
    pub scope: GuardScope,
    /// Why synchronization is paused for this scope.
    pub reason: RootPauseReason,
    /// Clear user-readable status message.
    pub message: String,
}

/// Actionable confirmation alert recorded when a mass-delete burst pauses a sync root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MassDeleteAlert {
    /// Monotonic daemon-assigned alert identifier.
    pub id: u64,
    /// Unix epoch timestamp in milliseconds when the alert was raised.
    pub timestamp_ms: i64,
    /// Protected sync scope whose sync is paused pending confirmation.
    pub scope: GuardScope,
    /// Whether the held deletions target 30-day virtual `Trash` or local disk.
    pub direction: PendingDeleteDirection,
    /// Number of items in the triggering deletion burst.
    pub affected_count: usize,
    /// Total tracked items in the root before the burst.
    pub total_items: usize,
    /// Up to five representative paths included in the batch deletion.
    pub sample_paths: Vec<String>,
    /// Clear user-readable diagnostic message explaining why sync was paused.
    pub message: String,
}

/// Explicit user decision on a pending [`MassDeleteAlert`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MassDeleteDecision {
    /// Approve the bulk deletion and resume propagation (to 30-day virtual `Trash` or local disk).
    Approve,
    /// Reject the bulk deletion, restore affected items, and resume normal sync.
    RejectAndRestore,
}

/// One structured entry recorded in `arke-syncd`'s Error Log for user inspection and resolution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorLogEntry {
    /// Monotonic daemon-assigned entry identifier (`0` before insertion into the daemon log).
    pub id: u64,
    /// Unix epoch timestamp in milliseconds when the error occurred.
    pub timestamp_ms: i64,
    /// Structured error classification.
    pub category: ErrorCategory,
    /// Canonical ARC Drive path involved, if applicable.
    pub path: Option<String>,
    /// Clear, user-readable diagnostic message.
    pub message: String,
}

/// Live sync status badge displayed by the Windows File Explorer Shell Extension.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SyncBadge {
    /// Unmanaged or ignored path (no overlay icon rendered).
    #[default]
    None,
    /// Tracked item is fully synced and locally available.
    Synced,
    /// Item or folder subtree has pending local edits or active/queued uploads.
    Syncing,
    /// Virtual or Smart-Synced item exists in `Metadata Cache` but is not cached locally.
    CloudOnly,
    /// Item or sync root has a sync failure, conflict, oversized rejection, or safety-guard pause.
    Error,
}

/// Classification of a Windows path relative to ARC Drive and configured local sync folders.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ShellPathKind {
    /// Path lies inside the mounted WinFsp ARC Drive virtual volume.
    VirtualDrive,
    /// Path is (or lies inside) a Smart-Synced local folder linked to ARC Drive.
    SmartSyncedFolder,
    /// Path is (or lies inside) a mirrored two-way synced local folder.
    SyncedLocalFolder,
    /// Path is outside ARC Drive and all configured local sync folders.
    #[default]
    Unmanaged,
}

/// Windows File Explorer context menu capabilities applicable to a queried path.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellMenuCapabilities {
    /// Exposes `Pin to device` (items inside ARC Drive or Smart-Synced folders).
    pub pin_to_device: bool,
    /// Exposes `Free up space` (items inside ARC Drive, Smart-Synced folders, or enabled synced
    /// local folder roots).
    pub free_up_space: bool,
    /// Exposes `Sync this folder with ARC Drive` (eligible unsynced local Windows folders).
    pub sync_folder: bool,
}

/// Resolved overlay badge and context-menu capabilities for one filesystem path queried by the
/// Out-of-Process Windows Explorer Shell Extension.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellItemState {
    /// Live sync overlay badge to display in Windows File Explorer.
    pub badge: SyncBadge,
    /// Relationship of the path to ARC Drive and configured local sync folders.
    pub kind: ShellPathKind,
    /// Canonical ARC Drive path (`"/..."`) when managed by ARC Drive.
    pub drive_path: Option<String>,
    /// `true` when the queried path refers to a directory.
    pub is_folder: bool,
    /// Context menu commands enabled for this path.
    pub actions: ShellMenuCapabilities,
}

/// Configuration for one user-connected local folder synced two-way with ARC Drive.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncFolderConfig {
    /// Absolute local folder path on this machine (e.g. `D:\Projects`).
    pub local_path: String,
    /// Canonical ARC Drive remote root (e.g. `"/Computers/MY-PC/Projects"` or `"/Work/Projects"`).
    pub remote_path: String,
    /// Whether two-way synchronization is currently active for this folder.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// `true` once `Free up space` transitioned this folder into a cloud-backed WinFsp virtual
    /// placeholder route (on-demand hydration through the single mounted virtual drive).
    #[serde(default)]
    pub smart_synced: bool,
}

const fn default_true() -> bool {
    true
}

/// Push event delivered to clients that issued [`Request::Subscribe`].
#[expect(
    clippy::large_enum_variant,
    reason = "StatusChanged is the primary event variant; ShuttingDown is emitted once at daemon exit"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DaemonEvent {
    /// The daemon's live [`DaemonStatus`] changed.
    StatusChanged(DaemonStatus),
    /// The daemon is shutting down cleanly after flushing pending `Manifest` changes.
    ShuttingDown,
}

/// Request sent from a client (`arke.exe` or CLI) to `arke-syncd`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Request {
    /// Mandatory first message on every connection to negotiate protocol [`VERSION`].
    Hello {
        /// Client's protocol version.
        version: u32,
    },
    /// Query the daemon's current [`DaemonStatus`] snapshot.
    Status,
    /// Subscribe to live [`DaemonEvent`] updates; the connection streams [`Reply::Event`] and
    /// periodic [`Reply::Ping`] frames until closed.
    Subscribe,
    /// Globally pause background `Upload Queue` draining and remote sync ticks.
    Pause,
    /// Globally resume background `Upload Queue` draining and remote sync ticks.
    Resume,
    /// Update and persist the ARC Drive `Content Cache` maximum disk budget in bytes.
    SetCacheBudget {
        /// New maximum disk budget in bytes.
        max_bytes: u64,
    },
    /// Download and pin `drive_path` in the `Content Cache` (`Pin to device`).
    PinToDevice {
        /// Canonical ARC Drive path (e.g. `"/Docs/spec.pdf"`).
        drive_path: String,
    },
    /// Evict `drive_path` from the local `Content Cache` (`Free up space`).
    FreeUpSpace {
        /// Canonical ARC Drive path (e.g. `"/Docs/spec.pdf"`).
        drive_path: String,
    },
    /// Mount or remount the ARC Drive virtual volume on `letter` (or auto-select free letter when `None`).
    SetDriveLetter {
        /// Preferred uppercase ASCII letter (`A`–`Z`), or `None` for automatic selection.
        letter: Option<char>,
    },
    /// Cleanly unmount the active ARC Drive virtual volume without deleting cloud data.
    UnmountDrive,
    /// Query structured daemon Error Log entries (oversized files, conflicts, sync failures).
    ErrorLogs,
    /// Clear a specific Error Log entry by `id`, or all entries when `id` is `None`.
    ClearErrorLog {
        /// Specific entry ID to remove, or `None` to clear the entire Error Log.
        id: Option<u64>,
    },
    /// Retry or acknowledge a specific actionable Error Log entry by `id`.
    RetryErrorLog {
        /// Specific entry ID to retry.
        id: u64,
    },
    /// Query configured selective local sync folders and global exclusion patterns.
    SyncFolders,
    /// Replace configured selective local sync folders and global exclusion patterns.
    SetSyncFolders {
        /// Local folders connected for two-way sync with ARC Drive.
        folders: Vec<SyncFolderConfig>,
        /// User-defined Settings exclusion patterns merged with built-in rules and `.arkeignore`.
        exclude_patterns: Vec<String>,
    },
    /// Query pending mass-delete confirmation alerts awaiting user approval or rejection.
    MassDeleteAlerts,
    /// Explicitly approve or reject/restore a pending [`MassDeleteAlert`].
    ResolveMassDelete {
        /// Identifier of the alert to resolve.
        alert_id: u64,
        /// User's explicit approval or rejection/restore choice.
        decision: MassDeleteDecision,
    },
    /// Query live sync overlay badge and context-menu capabilities for a Windows Explorer path.
    QueryShellState {
        /// Absolute local or virtual-drive path provided by Windows File Explorer.
        path: String,
    },
    /// Atomically register an unsynced local Windows folder for two-way sync with ARC Drive
    /// (defaulting to `/Computers/<PC-Name>/<Folder>` when `remote_path` is `None`).
    RegisterSyncFolder {
        /// Absolute local folder path on this machine.
        local_path: String,
        /// Optional custom canonical ARC Drive remote root path.
        remote_path: Option<String>,
    },
    /// Reload TDLib dynamic library (optionally checking `tdlib_dir`) when downloaded during onboarding.
    TgReloadTdlib {
        /// Optional directory where `tdjson.dll` / `libtdjson` was freshly installed.
        tdlib_dir: Option<String>,
    },
    /// Query runtime TDLib auth/profile/channel snapshot.
    TgRemoteState,
    /// Initialize TDLib parameters on the daemon and return updated [`RemoteDriveState`].
    TgInitTdlib,
    /// Refresh current TDLib authorization state.
    TgRefreshAuthState,
    /// Submit phone number for OTP login.
    TgSubmitPhoneNumber {
        /// E.164 phone number string.
        phone_number: String,
    },
    /// Submit SMS/Telegram OTP verification code.
    TgSubmitAuthCode {
        /// Verification code digits.
        code: String,
    },
    /// Submit 2FA cloud password.
    TgSubmit2faPassword {
        /// Cloud password.
        password: String,
    },
    /// Start QR login (`requestQrCodeAuthentication`) and return the `tg://login?token=...` link.
    TgRequestQrLogin,
    /// Poll TDLib updates for QR confirmation.
    TgPollAuthState {
        /// Poll timeout in milliseconds.
        timeout_ms: u64,
    },
    /// Refresh authenticated Telegram user profile (`getMe`).
    TgRefreshProfile,
    /// Log out of Telegram and wipe per-account local data on the daemon.
    TgLogout {
        /// Force logout even if pending uploads exist.
        force: bool,
    },
    /// Update daemon `TelegramDrive` online/offline toggle.
    TgSetOnline {
        /// Desired online connectivity state.
        online: bool,
    },
    /// Discover or create the private `ARC Drive` Telegram channel.
    TgEnsureDriveChannel,
    /// Synchronize SQLite Metadata Cache with Telegram pinned Manifest / channel history.
    TgSync {
        /// Caller timestamp (epoch ms).
        now_ms: i64,
    },
    /// Scan Drive Channel history for unmanaged files into virtual `/Inbox`.
    TgSyncInbox {
        /// Caller timestamp (epoch ms).
        now_ms: i64,
    },
    /// Reconcile a missing Telegram message by removing its broken metadata reference.
    TgReconcileMissingMessage {
        /// Canonical Drive path.
        drive_path: String,
        /// Caller timestamp (epoch ms).
        now_ms: i64,
    },
    /// Flush dirty Manifest mutations if batch/throttle thresholds are met.
    TgMaybeFlushManifest {
        /// Caller timestamp (epoch ms).
        now_ms: i64,
    },
    /// Immediately commit and pin the local Manifest to Telegram.
    TgFlushManifestNow {
        /// Caller timestamp (epoch ms).
        now_ms: i64,
    },
    /// Fetch thumbnail bytes for `drive_path`.
    TgThumbnail {
        /// Canonical Drive path.
        drive_path: String,
    },
    /// Ensure `drive_path` is downloaded into Content Cache and return its local path.
    TgFetchToCache {
        /// Canonical Drive path.
        drive_path: String,
        /// Maximum allowed file size in bytes.
        max: u64,
    },
    /// Create a folder in metadata and flush the Manifest.
    TgMkdir {
        /// Canonical folder path.
        drive_path: String,
        /// Caller timestamp (epoch ms).
        now_ms: i64,
    },
    /// Rename or move a file or folder subtree and flush the Manifest.
    TgRename {
        /// Source canonical path.
        from_path: String,
        /// Destination canonical path.
        to_path: String,
        /// Caller timestamp (epoch ms).
        now_ms: i64,
    },
    /// Soft-delete a file or folder subtree to virtual Trash and flush the Manifest.
    TgMoveToTrash {
        /// Canonical Drive path.
        drive_path: String,
        /// Caller timestamp (epoch ms).
        now_ms: i64,
    },
    /// Restore a Trash entry and flush the Manifest.
    TgRestoreFromTrash {
        /// Trash entry UUID/identifier.
        trash_id: String,
        /// Optional destination override path.
        target_path_override: Option<String>,
        /// Caller timestamp (epoch ms).
        now_ms: i64,
    },
    /// Permanently delete a single Trash entry (ref-counted Telegram deletion).
    TgPermanentlyDeleteTrashEntry {
        /// Trash entry identifier.
        trash_id: String,
        /// Caller timestamp (epoch ms).
        now_ms: i64,
    },
    /// Empty virtual Trash (ref-counted Telegram deletion).
    TgEmptyTrash {
        /// Caller timestamp (epoch ms).
        now_ms: i64,
    },
    /// Purge expired Trash entries older than `retention_ms`.
    TgPurgeExpiredTrash {
        /// Caller timestamp (epoch ms).
        now_ms: i64,
        /// Retention window in milliseconds.
        retention_ms: i64,
    },
    /// Permanently delete an active Drive path bypassing Trash.
    TgPermanentDelete {
        /// Canonical Drive path.
        drive_path: String,
        /// Caller timestamp (epoch ms).
        now_ms: i64,
    },
    /// Update whether the UI owns an active foreground upload batch.
    TgSetForegroundUpload {
        /// `true` while a foreground batch is running.
        active: bool,
    },
    /// Cancel an active streamed upload job on the daemon.
    TgCancelUpload {
        /// Queued upload job identifier.
        job_id: i64,
    },
    /// Process a specific queued upload job while streaming progress frames.
    TgProcessUploadJob {
        /// Queued upload job identifier.
        job_id: i64,
    },
    /// Process the next eligible upload job from the durable Upload Queue.
    TgProcessUploadQueueOnce {
        /// Caller timestamp (epoch ms).
        now_ms: i64,
    },
    /// Request a graceful daemon shutdown (flushes pending `Manifest` changes before exiting).
    Shutdown,
}

/// Reply sent from `arke-syncd` back to a client.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reply {
    /// Handshake response to [`Request::Hello`].
    Hello {
        /// Daemon's protocol version.
        version: u32,
    },
    /// Response to [`Request::Status`].
    Status(DaemonStatus),
    /// Response to [`Request::ErrorLogs`] (newest-first).
    ErrorLogs(Vec<ErrorLogEntry>),
    /// Response to [`Request::SyncFolders`].
    SyncFolders {
        /// Configured local sync folders.
        folders: Vec<SyncFolderConfig>,
        /// Global Settings exclusion patterns.
        exclude_patterns: Vec<String>,
    },
    /// Response to [`Request::MassDeleteAlerts`].
    MassDeleteAlerts(Vec<MassDeleteAlert>),
    /// Response to [`Request::QueryShellState`].
    ShellState(ShellItemState),
    /// Live notification pushed to a [`Request::Subscribe`] client.
    Event(DaemonEvent),
    /// Structured [`RemoteError`] returned by a `Tg*` request.
    RemoteError(RemoteRpcError),
    /// Response to auth/runtime state `Tg*` requests.
    TgDriveState(RemoteDriveState),
    /// Response to [`Request::TgRequestQrLogin`].
    TgQrLink(String),
    /// Response to [`Request::TgRefreshProfile`].
    TgProfile(UserProfile),
    /// Response to [`Request::TgLogout`].
    TgLogoutSummary(LogoutSummary),
    /// Response to [`Request::TgEnsureDriveChannel`].
    TgChannel(DriveChannel),
    /// Response to [`Request::TgSync`].
    TgSyncReport(SyncReport),
    /// Response to [`Request::TgSyncInbox`].
    TgCount(usize),
    /// Response to [`Request::TgReconcileMissingMessage`].
    TgBool(bool),
    /// Response to [`Request::TgMaybeFlushManifest`].
    TgMaybeManifestFlush(Option<ManifestFlushResult>),
    /// Response to [`Request::TgFlushManifestNow`].
    TgManifestFlush(ManifestFlushResult),
    /// Response to [`Request::TgThumbnail`].
    TgThumbnail(Option<Vec<u8>>),
    /// Response to [`Request::TgFetchToCache`].
    TgPath(String),
    /// Response to [`Request::TgMoveToTrash`].
    TgTrashList(Vec<TrashEntry>),
    /// Response to [`Request::TgRestoreFromTrash`].
    TgDriveNode(DriveNode),
    /// Response to [`Request::TgPermanentlyDeleteTrashEntry`], `TgEmptyTrash`, `TgPermanentDelete`.
    TgDeletedIds(Vec<i64>),
    /// Response to [`Request::TgPurgeExpiredTrash`].
    TgTrashPurge(TrashPurgeReport),
    /// Streaming byte progress frame emitted while [`Request::TgProcessUploadJob`] runs.
    TgUploadProgress {
        /// Bytes uploaded so far.
        uploaded: u64,
        /// Total bytes in the file.
        total: u64,
    },
    /// Final outcome of [`Request::TgProcessUploadJob`] or [`Request::TgProcessUploadQueueOnce`].
    TgQueueStep(QueueStepOutcome),
    /// Acknowledgement for state-mutating requests (`Pause`, `Resume`, `Shutdown`).
    Ack,
    /// Periodic keepalive emitted on idle subscription streams.
    Ping,
    /// Error message when a request cannot be satisfied.
    Error(String),
}

/// Validates that a peer's advertised protocol version matches [`VERSION`].
pub fn check_version(version: u32) -> io::Result<()> {
    if version == VERSION {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("incompatible arke-syncd protocol version {version} (expected {VERSION})"),
        ))
    }
}

/// Writes one length-prefixed frame to `writer`.
pub fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame too large: {} > {MAX_FRAME}", payload.len()),
        ));
    }
    let len = u32::try_from(payload.len())
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(payload)?;
    writer.flush()
}

/// Reads one length-prefixed frame from `reader`, rejecting empty or oversized frames.
pub fn read_frame<R: Read>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut header = [0u8; 4];
    reader.read_exact(&mut header)?;
    let len = u32::from_le_bytes(header) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid frame length: {len}"),
        ));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    Ok(buf)
}

/// Serializes and writes a [`Request`] frame.
pub fn write_request<W: Write>(writer: &mut W, req: &Request) -> io::Result<()> {
    let payload =
        serde_json::to_vec(req).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    write_frame(writer, &payload)
}

/// Reads and deserializes a [`Request`] frame.
pub fn read_request<R: Read>(reader: &mut R) -> io::Result<Request> {
    let frame = read_frame(reader)?;
    serde_json::from_slice(&frame).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

/// Serializes and writes a [`Reply`] frame.
pub fn write_reply<W: Write>(writer: &mut W, reply: &Reply) -> io::Result<()> {
    let payload =
        serde_json::to_vec(reply).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    write_frame(writer, &payload)
}

/// Reads and deserializes a [`Reply`] frame.
pub fn read_reply<R: Read>(reader: &mut R) -> io::Result<Reply> {
    let frame = read_frame(reader)?;
    serde_json::from_slice(&frame).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn round_trips_every_request_and_reply_frame() -> io::Result<()> {
        let requests = [
            Request::Hello { version: VERSION },
            Request::Status,
            Request::Subscribe,
            Request::Pause,
            Request::Resume,
            Request::SetCacheBudget {
                max_bytes: 10 * 1024 * 1024 * 1024,
            },
            Request::PinToDevice {
                drive_path: "/Docs/spec.pdf".to_owned(),
            },
            Request::FreeUpSpace {
                drive_path: "/Docs/spec.pdf".to_owned(),
            },
            Request::SetDriveLetter { letter: Some('G') },
            Request::SetDriveLetter { letter: None },
            Request::UnmountDrive,
            Request::ErrorLogs,
            Request::ClearErrorLog { id: Some(42) },
            Request::ClearErrorLog { id: None },
            Request::RetryErrorLog { id: 42 },
            Request::SyncFolders,
            Request::SetSyncFolders {
                folders: vec![SyncFolderConfig {
                    local_path: r"D:\Projects".to_owned(),
                    remote_path: "/Computers/WORKSTATION/Projects".to_owned(),
                    enabled: true,
                    smart_synced: false,
                }],
                exclude_patterns: vec!["node_modules/".to_owned(), "*.log".to_owned()],
            },
            Request::MassDeleteAlerts,
            Request::ResolveMassDelete {
                alert_id: 7,
                decision: MassDeleteDecision::RejectAndRestore,
            },
            Request::QueryShellState {
                path: r"A:\Docs\spec.pdf".to_owned(),
            },
            Request::RegisterSyncFolder {
                local_path: r"D:\Design".to_owned(),
                remote_path: None,
            },
            Request::Shutdown,
        ];
        for req in requests {
            let mut buf = Vec::new();
            write_request(&mut buf, &req)?;
            assert_eq!(read_request(&mut Cursor::new(buf))?, req);
        }

        let snapshot = sample_status_snapshot();
        let replies = [
            Reply::Hello { version: VERSION },
            Reply::Status(snapshot.clone()),
            Reply::ErrorLogs(vec![ErrorLogEntry {
                id: 1,
                timestamp_ms: 1_700_000_000_000,
                category: ErrorCategory::FileTooLarge,
                path: Some("/Videos/clip.mkv".to_owned()),
                message: "exceeds 2 GB limit".to_owned(),
            }]),
            Reply::SyncFolders {
                folders: vec![SyncFolderConfig {
                    local_path: r"D:\Projects".to_owned(),
                    remote_path: "/Computers/WORKSTATION/Projects".to_owned(),
                    enabled: true,
                    smart_synced: true,
                }],
                exclude_patterns: vec!["*.log".to_owned()],
            },
            Reply::MassDeleteAlerts(snapshot.pending_alerts.clone()),
            Reply::ShellState(ShellItemState {
                badge: SyncBadge::CloudOnly,
                kind: ShellPathKind::VirtualDrive,
                drive_path: Some("/Docs/spec.pdf".to_owned()),
                is_folder: false,
                actions: ShellMenuCapabilities {
                    pin_to_device: true,
                    free_up_space: true,
                    sync_folder: false,
                },
            }),
            Reply::Event(DaemonEvent::StatusChanged(snapshot)),
            Reply::Event(DaemonEvent::ShuttingDown),
            Reply::Ack,
            Reply::Ping,
            Reply::Error("version mismatch".to_owned()),
        ];
        for rep in replies {
            let mut buf = Vec::new();
            write_reply(&mut buf, &rep)?;
            assert_eq!(read_reply(&mut Cursor::new(buf))?, rep);
        }
        Ok(())
    }

    fn sample_status_snapshot() -> DaemonStatus {
        DaemonStatus {
            connection: ConnectionState::Connected {
                account_label: "@nehal".to_owned(),
            },
            paused: true,
            pending_uploads: 7,
            active_transfers: 2,
            upload_bytes_per_sec: 1_500_000,
            download_bytes_per_sec: 750_000,
            error_log_count: 1,
            error_log_revision: 1,
            mounted_drive: Some(r"A:\".to_owned()),
            last_error: Some("transient timeout".to_owned()),
            paused_roots: vec![PausedRootInfo {
                scope: GuardScope::VirtualDrive,
                reason: RootPauseReason::VolumeUnmounted,
                message: "Virtual drive unmounted".to_owned(),
            }],
            pending_alerts: vec![MassDeleteAlert {
                id: 1,
                timestamp_ms: 1_700_000_000_000,
                scope: GuardScope::VirtualDrive,
                direction: PendingDeleteDirection::LocalToRemoteTrash,
                affected_count: 105,
                total_items: 150,
                sample_paths: vec!["/Docs/a.txt".to_owned()],
                message: "Paused after 105 deletions".to_owned(),
            }],
            smart_synced_folders: vec![r"D:\Projects".to_owned()],
        }
    }

    #[test]
    fn rejects_oversized_and_truncated_frames() {
        let oversized_len = (MAX_FRAME as u32 + 1).to_le_bytes();
        let err = read_request(&mut Cursor::new(&oversized_len[..]))
            .err()
            .unwrap_or_else(|| io::Error::other("missing error"));
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let truncated = [10u8, 0, 0, 0, b'{', b'}'];
        let err = read_reply(&mut Cursor::new(&truncated[..]))
            .err()
            .unwrap_or_else(|| io::Error::other("missing error"));
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn rejects_incompatible_protocol_version() {
        assert!(check_version(VERSION).is_ok());
        let err = check_version(VERSION + 1)
            .err()
            .unwrap_or_else(|| io::Error::other("missing error"));
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
