//! Single-account ARC Drive background sync daemon engine and backend abstraction.
//!
//! [`SyncDaemon`] owns the background sync loop, global Pause/Resume state, live [`DaemonStatus`]
//! snapshots, subscriber broadcast fan-out, and graceful `Manifest` flush on shutdown.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arke_remote::tg::{DriveNodePresence, DrivePathSyncStatus, QueueStepOutcome, TelegramDrive};
use arke_remote::tg_ffi::AuthState;
use parking_lot::Mutex;
use thiserror::Error;

use crate::folder_sync::LocalFolderSyncManager;
use crate::guard::SafetyGuard;
use crate::ignore::{local_paths_overlap, normalize_local_path_key};
use crate::mount::{DriveLetter, MountManager};
use crate::proto::{
    ConnectionState, DaemonEvent, DaemonStatus, ErrorCategory, ErrorLogEntry, GuardScope,
    MassDeleteAlert, MassDeleteDecision, RootPauseReason, ShellItemState, ShellMenuCapabilities,
    ShellPathKind, SyncBadge, SyncFolderConfig,
};
use crate::smart_sync::{FreeUpOutcome, SmartSyncManager};
use crate::vfs::ArcDriveVfs;
use crate::writeback::WritebackCoordinator;

/// Default interval between background `Upload Queue` / `Manifest` sync ticks.
pub const DEFAULT_SYNC_TICK: Duration = Duration::from_secs(5);

/// Default interval between automated 30-day `Trash` retention purges (24 hours).
pub const TRASH_SWEEP_INTERVAL: Duration = Duration::from_hours(24);

/// Interval between remote `Drive Channel` `Manifest` pull syncs when idle and unpaused.
const REMOTE_SYNC_INTERVAL: Duration = Duration::from_secs(30);

/// Short non-blocking TDLib poll window used to detect session readiness or remote revocation.
const AUTH_POLL_SECS: f64 = 0.02;

/// Faster poll cadence used while debounced VFS writes are waiting to settle.
const WRITEBACK_POLL_TICK: Duration = Duration::from_millis(250);

/// Telemetry refresh cadence while active transfers or non-zero transfer speeds are decaying.
const TELEMETRY_POLL_TICK: Duration = Duration::from_millis(500);

/// Maximum number of structured [`ErrorLogEntry`] items retained in memory by [`SyncDaemon`].
const MAX_ERROR_LOG_ENTRIES: usize = 200;

/// Typed domain error returned by [`SyncBackend`] operations.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum SyncError {
    /// File exceeded the ADR-0003 per-file Telegram upload size limit.
    #[error("upload rejected: file size {size} exceeds limit {limit} (premium={is_premium})")]
    FileTooLarge {
        /// Actual file size in bytes.
        size: u64,
        /// Maximum allowed size in bytes for this account.
        limit: u64,
        /// Whether the signed-in Telegram account has Premium limits.
        is_premium: bool,
    },
    /// Retryable network or Telegram API upload failure scheduled for backoff retry.
    #[error("{error}")]
    UploadFailed {
        /// Canonical ARC Drive target path, if known.
        path: Option<String>,
        /// Diagnostic failure text.
        error: String,
    },
    /// Remote or local store operation failed during a sync tick or `Manifest` flush.
    #[error("{0}")]
    Backend(String),
}

/// Result of a single background sync tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TickOutcome {
    /// No work was pending or ready on this tick.
    Idle,
    /// At least one `Upload Queue` job, remote `Manifest` sync, or flush progressed.
    Progressed,
}

/// Outcome of one automated 30-day `Trash` retention sweep attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrashSweepOutcome {
    /// The sweep ran against the `Metadata Cache` and `Drive Channel` and purged `purged` rows.
    Completed {
        /// Number of expired `Trash` entries removed.
        purged: usize,
    },
    /// Deferred because the session is offline, not yet `Ready`, or running foreground uploads;
    /// the daemon retries on the next tick instead of waiting 24 hours.
    Deferred,
}

/// Real-time transfer counts and byte throughput reported by a [`SyncBackend`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransferTelemetry {
    /// Transfers currently executing (in-flight uploads and downloads/hydrations).
    pub active_transfers: u64,
    /// Real-time upload rate in bytes per second.
    pub upload_bytes_per_sec: u64,
    /// Real-time download/hydration rate in bytes per second.
    pub download_bytes_per_sec: u64,
}

/// Sliding-window throughput meter tracking real-time upload/download speeds and active transfers.
pub struct TransferMeter {
    active_transfers: AtomicU64,
    samples: Mutex<TransferSamples>,
}

struct TransferSamples {
    uploads: VecDeque<(Instant, u64)>,
    downloads: VecDeque<(Instant, u64)>,
}

const RATE_WINDOW: Duration = Duration::from_secs(3);

impl Default for TransferMeter {
    fn default() -> Self {
        Self::new()
    }
}

impl TransferMeter {
    /// Creates a fresh zeroed [`TransferMeter`].
    pub fn new() -> Self {
        Self {
            active_transfers: AtomicU64::new(0),
            samples: Mutex::new(TransferSamples {
                uploads: VecDeque::new(),
                downloads: VecDeque::new(),
            }),
        }
    }

    /// Increments the active transfer count and returns an RAII guard that decrements it on drop.
    pub fn begin_transfer(self: &Arc<Self>) -> ActiveTransferGuard {
        self.active_transfers.fetch_add(1, Ordering::Relaxed);
        ActiveTransferGuard(Arc::clone(self))
    }

    /// Records `bytes` uploaded at `Instant::now()`.
    pub fn record_upload_bytes(&self, bytes: u64) {
        self.record_upload_bytes_at(bytes, Instant::now());
    }

    /// Deterministic timestamp variant of [`Self::record_upload_bytes`].
    pub fn record_upload_bytes_at(&self, bytes: u64, at: Instant) {
        if bytes == 0 {
            return;
        }
        let mut samples = self.samples.lock();
        samples.uploads.push_back((at, bytes));
        prune_samples(&mut samples.uploads, at);
    }

    /// Records `bytes` downloaded/hydrated at `Instant::now()`.
    pub fn record_download_bytes(&self, bytes: u64) {
        self.record_download_bytes_at(bytes, Instant::now());
    }

    /// Deterministic timestamp variant of [`Self::record_download_bytes`].
    pub fn record_download_bytes_at(&self, bytes: u64, at: Instant) {
        if bytes == 0 {
            return;
        }
        let mut samples = self.samples.lock();
        samples.downloads.push_back((at, bytes));
        prune_samples(&mut samples.downloads, at);
    }

    /// Computes a current [`TransferTelemetry`] snapshot at `Instant::now()`.
    pub fn snapshot(&self) -> TransferTelemetry {
        self.snapshot_at(Instant::now())
    }

    /// Deterministic timestamp variant of [`Self::snapshot`].
    pub fn snapshot_at(&self, now: Instant) -> TransferTelemetry {
        let mut samples = self.samples.lock();
        prune_samples(&mut samples.uploads, now);
        prune_samples(&mut samples.downloads, now);
        let up_bytes: u64 = samples.uploads.iter().map(|(_, b)| *b).sum();
        let down_bytes: u64 = samples.downloads.iter().map(|(_, b)| *b).sum();
        drop(samples);
        let window_secs = RATE_WINDOW.as_secs().max(1);
        TransferTelemetry {
            active_transfers: self.active_transfers.load(Ordering::Relaxed),
            upload_bytes_per_sec: up_bytes / window_secs,
            download_bytes_per_sec: down_bytes / window_secs,
        }
    }
}

/// RAII guard returned by [`TransferMeter::begin_transfer`].
pub struct ActiveTransferGuard(Arc<TransferMeter>);

impl Drop for ActiveTransferGuard {
    fn drop(&mut self) {
        let _ = self
            .0
            .active_transfers
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                Some(n.saturating_sub(1))
            });
    }
}

fn prune_samples(samples: &mut VecDeque<(Instant, u64)>, now: Instant) {
    while let Some(&(ts, _)) = samples.front() {
        if now.saturating_duration_since(ts) > RATE_WINDOW {
            let _ = samples.pop_front();
        } else {
            break;
        }
    }
}

/// Backend seam driven by [`SyncDaemon`] (implemented by [`LiveTelegramBackend`] in production
/// and mock backends in tests).
pub trait SyncBackend: Send + Sync + 'static {
    /// Returns the current ARC Drive connectivity and authentication state.
    fn connection_state(&self) -> ConnectionState;

    /// Returns the number of durable jobs waiting in the `Upload Queue`.
    fn pending_uploads(&self) -> u64;

    /// Returns current active transfer counts and real-time upload/download throughput.
    fn transfer_telemetry(&self) -> TransferTelemetry {
        TransferTelemetry::default()
    }

    /// Resets failed `Upload Queue` jobs (optionally filtered to `path_filter`) for immediate retry.
    fn retry_failed_uploads(&self, _path_filter: Option<&str>) -> Result<usize, SyncError> {
        Ok(0)
    }

    /// Executes one background sync step (polling live auth state, draining ready `Upload Queue`
    /// jobs while `!paused`, pulling remote `Manifest` changes, and running throttled commits).
    fn tick_sync(&self, paused: &AtomicBool) -> Result<TickOutcome, SyncError>;

    /// Flushes any pending `Manifest` mutations immediately during graceful shutdown.
    fn flush_manifest(&self) -> Result<(), SyncError>;

    /// Purges virtual `Trash` entries older than 30 days (honoring `File Reference` counts).
    fn purge_expired_trash(&self) -> Result<TrashSweepOutcome, SyncError> {
        Ok(TrashSweepOutcome::Completed { purged: 0 })
    }

    /// Updates and persists the `Content Cache` maximum disk budget in bytes.
    fn set_cache_budget(&self, _max_bytes: u64) -> Result<(), SyncError> {
        Ok(())
    }

    /// Downloads and pins `drive_path` in the `Content Cache` (`Pin to device`).
    fn pin_to_device(&self, _drive_path: &str) -> Result<(), SyncError> {
        Ok(())
    }

    /// Evicts `drive_path` from the `Content Cache` (`Free up space`), rejecting dirty items.
    fn free_up_space(&self, _drive_path: &str) -> Result<(), SyncError> {
        Ok(())
    }

    /// Performs a fast, read-only local status lookup of `drive_path` across `Metadata Cache`,
    /// `Content Cache`, and `Upload Queue` for Windows File Explorer status overlays.
    fn drive_path_sync_status(&self, _drive_path: &str) -> DrivePathSyncStatus {
        DrivePathSyncStatus::default()
    }
}

/// Production [`SyncBackend`] backed by a live [`TelegramDrive`] instance.
pub struct LiveTelegramBackend {
    drive: Arc<TelegramDrive>,
    has_cached_session: bool,
    last_remote_sync: Mutex<Option<Instant>>,
    meter: Arc<TransferMeter>,
}

impl LiveTelegramBackend {
    /// Wraps an initialized [`TelegramDrive`] as a daemon backend.
    pub fn new(drive: Arc<TelegramDrive>, has_cached_session: bool) -> Self {
        Self {
            drive,
            has_cached_session,
            last_remote_sync: Mutex::new(None),
            meter: Arc::new(TransferMeter::new()),
        }
    }

    /// Returns the shared [`TransferMeter`] so VFS hydrations and folder sync downloads report
    /// live throughput alongside background uploads.
    pub fn transfer_meter(&self) -> Arc<TransferMeter> {
        Arc::clone(&self.meter)
    }

    /// Returns a shared handle to the underlying [`TelegramDrive`].
    pub fn drive(&self) -> Arc<TelegramDrive> {
        Arc::clone(&self.drive)
    }

    fn account_label(&self) -> String {
        if let Some(profile) = self.drive.user_profile() {
            if let Some(username) = profile.username.filter(|u| !u.is_empty()) {
                return format!("@{username}");
            }
            let full_name = if profile.last_name.is_empty() {
                profile.first_name
            } else {
                format!("{} {}", profile.first_name, profile.last_name)
            };
            if !full_name.trim().is_empty() {
                return full_name.trim().to_owned();
            }
            if let Some(phone) = profile.phone_number.filter(|p| !p.is_empty()) {
                return phone;
            }
        }
        "Telegram".to_owned()
    }
}

impl SyncBackend for LiveTelegramBackend {
    fn connection_state(&self) -> ConnectionState {
        if !self.drive.is_online() {
            return ConnectionState::Offline {
                has_cached_session: self.has_cached_session,
            };
        }
        match self.drive.auth_state() {
            AuthState::Ready => ConnectionState::Connected {
                account_label: self.account_label(),
            },
            AuthState::WaitTdlibParameters | AuthState::Unknown(_) => ConnectionState::Checking,
            AuthState::WaitPhoneNumber
            | AuthState::WaitOtherDeviceConfirmation { .. }
            | AuthState::WaitCode { .. }
            | AuthState::WaitPassword { .. }
            | AuthState::WaitRegistration => ConnectionState::SignedOut { expired: false },
            AuthState::LoggingOut | AuthState::Closing | AuthState::Closed => {
                ConnectionState::SignedOut { expired: true }
            }
        }
    }

    fn pending_uploads(&self) -> u64 {
        self.drive.pending_uploads_count().unwrap_or(0)
    }

    fn transfer_telemetry(&self) -> TransferTelemetry {
        self.meter.snapshot()
    }

    fn retry_failed_uploads(&self, path_filter: Option<&str>) -> Result<usize, SyncError> {
        self.drive
            .retry_failed_uploads(path_filter)
            .map_err(|err| SyncError::Backend(err.to_string()))
    }

    fn tick_sync(&self, paused: &AtomicBool) -> Result<TickOutcome, SyncError> {
        if !self.drive.is_online() || self.drive.has_foreground_uploads() {
            return Ok(TickOutcome::Idle);
        }

        // Poll TDLib briefly so startup readiness and remote session revocations surface live.
        let _ = self.drive.poll_auth_state(AUTH_POLL_SECS);
        if self.drive.auth_state() != AuthState::Ready {
            return Ok(TickOutcome::Idle);
        }

        let mut progressed = false;

        // Pull remote Manifest updates BEFORE draining local Upload Queue so reconnects reconcile
        // remote edits prior to pushing local changes.
        if !paused.load(Ordering::SeqCst) && !self.drive.has_foreground_uploads() {
            let should_pull = {
                let last = self.last_remote_sync.lock();
                last.is_none_or(|t| t.elapsed() >= REMOTE_SYNC_INTERVAL)
            };
            if should_pull {
                self.drive
                    .sync()
                    .map_err(|err| SyncError::Backend(err.to_string()))?;
                *self.last_remote_sync.lock() = Some(Instant::now());
                progressed = true;
            }
        }

        loop {
            if paused.load(Ordering::SeqCst)
                || self.drive.has_foreground_uploads()
                || self.drive.pending_uploads_count().unwrap_or(0) == 0
            {
                break;
            }
            let _active = self.meter.begin_transfer();
            match self.drive.process_upload_queue_once() {
                Ok(QueueStepOutcome::Uploaded { outcome, .. }) => {
                    if !outcome.deduplicated {
                        self.meter.record_upload_bytes(outcome.size);
                    }
                    progressed = true;
                }
                Ok(QueueStepOutcome::Skipped { .. }) => {}
                Ok(QueueStepOutcome::Empty | QueueStepOutcome::Offline) => break,
                Ok(QueueStepOutcome::DeferredRetry { job_id, error, .. }) => {
                    let path = self
                        .drive
                        .list_upload_queue(false)
                        .ok()
                        .and_then(|jobs| jobs.into_iter().find(|j| j.id == job_id))
                        .map(|j| j.target_drive_path);
                    return Err(SyncError::UploadFailed { path, error });
                }
                Ok(QueueStepOutcome::RejectedTooLarge {
                    size,
                    limit,
                    is_premium,
                    ..
                }) => {
                    return Err(SyncError::FileTooLarge {
                        size,
                        limit,
                        is_premium,
                    });
                }
                Err(err) => return Err(SyncError::Backend(err.to_string())),
            }
        }

        if !paused.load(Ordering::SeqCst)
            && !self.drive.has_foreground_uploads()
            && self
                .drive
                .maybe_flush_manifest()
                .map_err(|err| SyncError::Backend(err.to_string()))?
                .is_some()
        {
            progressed = true;
        }

        if progressed {
            Ok(TickOutcome::Progressed)
        } else {
            Ok(TickOutcome::Idle)
        }
    }

    fn flush_manifest(&self) -> Result<(), SyncError> {
        if self.drive.is_online() && self.drive.auth_state() == AuthState::Ready {
            self.drive
                .flush_manifest_now()
                .map(|_| ())
                .map_err(|err| SyncError::Backend(err.to_string()))?;
        }
        Ok(())
    }

    fn purge_expired_trash(&self) -> Result<TrashSweepOutcome, SyncError> {
        if !self.drive.is_online()
            || self.drive.auth_state() != AuthState::Ready
            || self.drive.has_foreground_uploads()
        {
            return Ok(TrashSweepOutcome::Deferred);
        }
        let report = self
            .drive
            .purge_expired_trash()
            .map_err(|err| SyncError::Backend(err.to_string()))?;
        Ok(TrashSweepOutcome::Completed {
            purged: report.purged_entries,
        })
    }

    fn set_cache_budget(&self, max_bytes: u64) -> Result<(), SyncError> {
        self.drive
            .set_content_cache_max_bytes(max_bytes)
            .map(|_| ())
            .map_err(|err| SyncError::Backend(err.to_string()))
    }

    fn pin_to_device(&self, drive_path: &str) -> Result<(), SyncError> {
        self.drive
            .pin_to_device_recursive(drive_path)
            .map(|_| ())
            .map_err(|err| SyncError::Backend(err.to_string()))
    }

    fn free_up_space(&self, drive_path: &str) -> Result<(), SyncError> {
        self.drive
            .free_up_space_recursive(drive_path)
            .map(|_| ())
            .map_err(|err| SyncError::Backend(err.to_string()))
    }

    fn drive_path_sync_status(&self, drive_path: &str) -> DrivePathSyncStatus {
        self.drive.shell_path_status(drive_path).unwrap_or_default()
    }
}

/// Passive backend used when no Telegram session is currently signed in or TDLib is unavailable.
pub struct IdleBackend {
    state: ConnectionState,
}

impl IdleBackend {
    /// Creates a passive backend reporting `state` with zero queued uploads.
    pub fn new(state: ConnectionState) -> Self {
        Self { state }
    }
}

impl SyncBackend for IdleBackend {
    fn connection_state(&self) -> ConnectionState {
        self.state.clone()
    }

    fn pending_uploads(&self) -> u64 {
        0
    }

    fn tick_sync(&self, _paused: &AtomicBool) -> Result<TickOutcome, SyncError> {
        Ok(TickOutcome::Idle)
    }

    fn flush_manifest(&self) -> Result<(), SyncError> {
        Ok(())
    }

    fn purge_expired_trash(&self) -> Result<TrashSweepOutcome, SyncError> {
        Ok(TrashSweepOutcome::Deferred)
    }

    fn set_cache_budget(&self, _max_bytes: u64) -> Result<(), SyncError> {
        Err(SyncError::Backend("ARC Drive is not signed in".to_owned()))
    }

    fn pin_to_device(&self, _drive_path: &str) -> Result<(), SyncError> {
        Err(SyncError::Backend("ARC Drive is not signed in".to_owned()))
    }

    fn free_up_space(&self, _drive_path: &str) -> Result<(), SyncError> {
        Err(SyncError::Backend("ARC Drive is not signed in".to_owned()))
    }
}

enum LoopCmd {
    Wake,
    Shutdown(flume::Sender<()>),
}

enum ErrorUpdate {
    Keep,
    Clear,
    ClearTransient,
    Set { message: String, sticky: bool },
}

struct DaemonInner {
    status: DaemonStatus,
    last_error_sticky: bool,
    error_log_revision: u64,
    subscribers: Vec<flume::Sender<DaemonEvent>>,
    next_error_id: u64,
    error_logs: VecDeque<ErrorLogEntry>,
}

type TdlibReloadHook = Arc<dyn Fn(Option<&Path>) -> Result<(), String> + Send + Sync>;

/// Owns the single-account background sync loop and broadcasts live status updates to IPC clients.
pub struct SyncDaemon {
    backend: parking_lot::RwLock<Arc<dyn SyncBackend>>,
    telegram_drive: parking_lot::RwLock<Option<Arc<TelegramDrive>>>,
    reload_hook: Mutex<Option<TdlibReloadHook>>,
    active_upload_cancels: Mutex<std::collections::HashMap<i64, Arc<AtomicBool>>>,
    safety_guard: Arc<SafetyGuard>,
    vfs: Mutex<Option<Arc<ArcDriveVfs>>>,
    mount: Mutex<Option<Arc<MountManager>>>,
    account_dir: Mutex<Option<PathBuf>>,
    preferred_drive_letter: Mutex<Option<DriveLetter>>,
    auto_mount_when_signed_in: AtomicBool,
    /// Whether the single automatic mount for the current signed-in session was already tried.
    auto_mount_attempted: AtomicBool,
    user_unmounted: AtomicBool,
    /// Serializes every mount-state change (user `SetDriveLetter`, unmount, automatic mount,
    /// shutdown unmount) so they can never interleave or clobber each other's decisions.
    mount_op_lock: Mutex<()>,
    writeback: Mutex<Option<Arc<WritebackCoordinator>>>,
    folder_sync: Mutex<Option<Arc<LocalFolderSyncManager>>>,
    smart_sync: Mutex<Option<Arc<SmartSyncManager>>>,
    paused: AtomicBool,
    shutting_down: AtomicBool,
    shutdown_complete: AtomicBool,
    inner: Mutex<DaemonInner>,
    cmd_tx: flume::Sender<LoopCmd>,
}

impl SyncDaemon {
    /// Starts the background sync daemon in active (unpaused) mode with the 24-hour `Trash`
    /// retention sweep interval.
    pub fn start(backend: Arc<dyn SyncBackend>, tick: Duration) -> Arc<Self> {
        Self::start_with_intervals(backend, tick, TRASH_SWEEP_INTERVAL, false)
    }

    /// Starts the background sync daemon initially paused.
    pub fn start_paused(backend: Arc<dyn SyncBackend>, tick: Duration) -> Arc<Self> {
        Self::start_with_intervals(backend, tick, TRASH_SWEEP_INTERVAL, true)
    }

    /// Starts the background sync daemon with explicit sync tick and `Trash` sweep intervals.
    pub fn start_with_intervals(
        backend: Arc<dyn SyncBackend>,
        tick: Duration,
        trash_sweep_interval: Duration,
        initially_paused: bool,
    ) -> Arc<Self> {
        let initial = DaemonStatus {
            connection: backend.connection_state(),
            paused: initially_paused,
            pending_uploads: backend.pending_uploads(),
            active_transfers: 0,
            upload_bytes_per_sec: 0,
            download_bytes_per_sec: 0,
            error_log_count: 0,
            error_log_revision: 0,
            mounted_drive: None,
            last_error: None,
            paused_roots: Vec::new(),
            pending_alerts: Vec::new(),
            smart_synced_folders: Vec::new(),
        };
        let (cmd_tx, cmd_rx) = flume::unbounded();
        let safety_guard = SafetyGuard::with_defaults(None);
        let daemon = Arc::new(Self {
            backend: parking_lot::RwLock::new(backend),
            telegram_drive: parking_lot::RwLock::new(None),
            reload_hook: Mutex::new(None),
            active_upload_cancels: Mutex::new(std::collections::HashMap::new()),
            safety_guard: Arc::clone(&safety_guard),
            vfs: Mutex::new(None),
            mount: Mutex::new(None),
            account_dir: Mutex::new(None),
            preferred_drive_letter: Mutex::new(None),
            auto_mount_when_signed_in: AtomicBool::new(false),
            auto_mount_attempted: AtomicBool::new(false),
            user_unmounted: AtomicBool::new(false),
            mount_op_lock: Mutex::new(()),
            writeback: Mutex::new(None),
            folder_sync: Mutex::new(None),
            smart_sync: Mutex::new(None),
            paused: AtomicBool::new(initially_paused),
            shutting_down: AtomicBool::new(false),
            shutdown_complete: AtomicBool::new(false),
            inner: Mutex::new(DaemonInner {
                status: initial,
                last_error_sticky: false,
                error_log_revision: 0,
                subscribers: Vec::new(),
                next_error_id: 1,
                error_logs: VecDeque::new(),
            }),
            cmd_tx,
        });

        let weak_daemon = Arc::downgrade(&daemon);
        safety_guard.set_error_reporter(Arc::new(move |entry| {
            if let Some(d) = weak_daemon.upgrade() {
                let _ = d.record_error(entry);
            }
        }));

        let worker = Arc::clone(&daemon);
        arke_platform::spawn_thread("arke-syncd-loop", move || {
            worker.run_loop(tick, trash_sweep_interval, &cmd_rx);
        });
        daemon
    }

    fn current_backend(&self) -> Arc<dyn SyncBackend> {
        Arc::clone(&self.backend.read())
    }

    /// Attaches the process-owned [`TelegramDrive`] so IPC clients can drive auth and transfers
    /// without opening a competing TDLib (`td.binlog`) lock.
    pub fn attach_telegram_drive(&self, drive: Arc<TelegramDrive>) {
        *self.telegram_drive.write() = Some(drive);
    }

    /// Returns the attached [`TelegramDrive`], if initialized.
    pub fn telegram_drive(&self) -> Option<Arc<TelegramDrive>> {
        self.telegram_drive.read().as_ref().map(Arc::clone)
    }

    /// Replaces the active [`SyncBackend`] (for instance after lazy TDLib download or logout)
    /// and wakes the sync loop immediately.
    pub fn swap_backend(&self, backend: Arc<dyn SyncBackend>) {
        *self.backend.write() = backend;
        self.refresh_status(ErrorUpdate::Keep);
        let _ = self.cmd_tx.send(LoopCmd::Wake);
    }

    /// Registers a factory callback invoked on `TgReloadTdlib` / post-logout reset.
    pub fn set_tdlib_reload_hook<F>(&self, hook: F)
    where
        F: Fn(Option<&Path>) -> Result<(), String> + Send + Sync + 'static,
    {
        *self.reload_hook.lock() = Some(Arc::new(hook));
    }

    /// Returns the latest [`DaemonStatus`] snapshot merged with live transfer telemetry.
    pub fn status(&self) -> DaemonStatus {
        let telemetry = self.current_backend().transfer_telemetry();
        let mut status = self.inner.lock().status.clone();
        status.active_transfers = telemetry.active_transfers;
        status.upload_bytes_per_sec = telemetry.upload_bytes_per_sec;
        status.download_bytes_per_sec = telemetry.download_bytes_per_sec;
        status
    }

    /// Returns `true` when background sync is globally paused.
    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    /// Returns `true` once [`Self::shutdown`] has been requested.
    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    /// Globally pauses background `Upload Queue` draining and remote sync ticks.
    pub fn pause(&self) {
        self.paused.store(true, Ordering::SeqCst);
        self.refresh_status(ErrorUpdate::Keep);
    }

    /// Globally resumes background `Upload Queue` draining and wakes the sync loop immediately.
    pub fn resume(&self) {
        self.paused.store(false, Ordering::SeqCst);
        self.refresh_status(ErrorUpdate::Keep);
        let _ = self.cmd_tx.send(LoopCmd::Wake);
    }

    /// Wakes the background sync loop immediately (e.g., after an external enqueue).
    pub fn wake(&self) {
        let _ = self.cmd_tx.send(LoopCmd::Wake);
    }

    /// Updates and persists the `Content Cache` maximum disk budget in bytes.
    pub fn set_cache_budget(&self, max_bytes: u64) -> Result<(), SyncError> {
        self.current_backend().set_cache_budget(max_bytes)
    }

    /// Downloads and pins `drive_path` (or a local/Smart-Synced file or folder path) in the
    /// `Content Cache` (`Pin to device`), exempt from LRU eviction.
    pub fn pin_to_device(&self, drive_path: &str) -> Result<(), SyncError> {
        let (folders, _) = self.sync_folders();
        let mounted = self.mounted_drive_root();
        let smart_sync = self.smart_sync.lock().clone();
        if let Some(smart_sync) = smart_sync {
            smart_sync
                .pin_path(drive_path, &folders, mounted.as_deref())
                .map_err(|err| SyncError::Backend(err.to_string()))?;
            self.refresh_status(ErrorUpdate::Clear);
            return Ok(());
        }
        let resolved = SmartSyncManager::resolve_to_drive_path(
            drive_path,
            &folders,
            mounted.as_deref(),
        )
        .ok_or_else(|| {
            SyncError::Backend(format!(
                "path '{drive_path}' is not a valid ARC Drive path or connected local sync folder"
            ))
        })?;
        self.current_backend().pin_to_device(&resolved)
    }

    /// Evicts `drive_path` from the `Content Cache` (`Free up space`), or transitions a connected
    /// local sync folder into a Smart-Synced virtual-drive link after verifying all files are
    /// safely persisted in `Drive Channel`.
    pub fn free_up_space(&self, drive_path: &str) -> Result<(), SyncError> {
        let (folders, exclude_patterns) = self.sync_folders();
        let mounted = self.mounted_drive_root();
        let resolved_drive_path =
            SmartSyncManager::resolve_to_drive_path(drive_path, &folders, mounted.as_deref());

        if let Some(ref canonical) = resolved_drive_path
            && self.has_pending_vfs_writes_under(canonical)
        {
            let msg = format!(
                "cannot free up space for '{drive_path}': local edits are still waiting to upload; wait for uploads to finish first"
            );
            let _ = self.record_error(ErrorLogEntry {
                id: 0,
                timestamp_ms: now_epoch_ms(),
                category: ErrorCategory::SyncFailed,
                path: Some(drive_path.to_owned()),
                message: msg.clone(),
            });
            return Err(SyncError::Backend(msg));
        }

        let Some(smart_sync) = self.smart_sync.lock().clone() else {
            let canonical = resolved_drive_path.ok_or_else(|| {
                SyncError::Backend(format!(
                    "path '{drive_path}' is not a valid ARC Drive path or connected local sync folder"
                ))
            })?;
            return self.current_backend().free_up_space(&canonical);
        };

        let folder_sync = self.folder_sync.lock().clone();
        let target_key = normalize_local_path_key(drive_path);
        let matched_folder = folders
            .iter()
            .find(|f| normalize_local_path_key(&f.local_path) == target_key)
            .cloned();

        if let (Some(fs_mgr), Some(folder)) = (&folder_sync, &matched_folder)
            && !folder.smart_synced
        {
            fs_mgr.begin_smart_sync_transition(&folder.local_path);
        }

        match smart_sync.free_up_path(
            drive_path,
            &folders,
            &exclude_patterns,
            mounted.as_deref(),
            Some(&self.safety_guard),
        ) {
            Ok(FreeUpOutcome::FolderConverted(report)) => {
                if let Some(fs_mgr) = folder_sync {
                    fs_mgr.finish_smart_sync_transition(
                        &report.local_path.display().to_string(),
                        true,
                    );
                }
                self.refresh_status(ErrorUpdate::Clear);
                Ok(())
            }
            Ok(FreeUpOutcome::CacheEvicted { .. }) => {
                self.refresh_status(ErrorUpdate::Clear);
                Ok(())
            }
            Err(err) => {
                if let (Some(fs_mgr), Some(folder)) = (&folder_sync, &matched_folder) {
                    fs_mgr.finish_smart_sync_transition(&folder.local_path, folder.smart_synced);
                }
                Err(SyncError::Backend(err.to_string()))
            }
        }
    }

    fn has_pending_vfs_writes_under(&self, drive_path: &str) -> bool {
        let wb = self.writeback.lock().clone();
        if wb.is_some_and(|coord| coord.has_pending_under(drive_path)) {
            return true;
        }
        let vfs = self.vfs.lock().clone();
        vfs.is_some_and(|v| v.has_active_staging_under(drive_path))
    }

    fn retarget_smart_synced_links(&self) {
        let smart_sync = self.smart_sync.lock().clone();
        let mounted = self.mounted_drive_root();
        if let (Some(ss), Some(root)) = (smart_sync, mounted) {
            let (folders, _) = self.sync_folders();
            let _ = ss.retarget_smart_synced_folders(&folders, &root);
        }
    }

    /// Attaches a [`SmartSyncManager`] for Smart Sync (`Free up space` / `Pin to device`) across
    /// connected local folders and the mounted virtual drive.
    pub fn attach_smart_sync_manager(&self, manager: Arc<SmartSyncManager>) {
        *self.smart_sync.lock() = Some(manager);
        self.retarget_smart_synced_links();
    }

    fn mounted_drive_root(&self) -> Option<String> {
        self.mount
            .lock()
            .as_ref()
            .and_then(|mgr| mgr.mounted_root_path())
    }

    /// Returns the shared unmount and mass-delete [`SafetyGuard`] owned by this daemon.
    pub fn safety_guard(&self) -> Arc<SafetyGuard> {
        Arc::clone(&self.safety_guard)
    }

    /// Attaches the mounted [`ArcDriveVfs`] so mass-delete protection and resolution route into it.
    pub fn attach_vfs(&self, vfs: Arc<ArcDriveVfs>) {
        vfs.set_safety_guard(Arc::clone(&self.safety_guard));
        *self.vfs.lock() = Some(vfs);
    }

    /// Attaches a virtual drive [`MountManager`] to this daemon and refreshes status.
    pub fn attach_mount_manager(&self, manager: Arc<MountManager>) {
        *self.mount.lock() = Some(manager);
        self.refresh_status(ErrorUpdate::Keep);
    }

    /// Attaches a debounced VFS [`WritebackCoordinator`] driven by the daemon loop.
    pub fn attach_writeback_coordinator(&self, coordinator: Arc<WritebackCoordinator>) {
        *self.writeback.lock() = Some(coordinator);
        let _ = self.cmd_tx.send(LoopCmd::Wake);
    }

    /// Attaches a selective local folder [`LocalFolderSyncManager`] driven by the daemon loop.
    pub fn attach_folder_sync_manager(&self, manager: Arc<LocalFolderSyncManager>) {
        manager.set_safety_guard(Arc::clone(&self.safety_guard));
        let cmd_tx = self.cmd_tx.clone();
        manager.set_wake_callback(Arc::new(move || {
            let _ = cmd_tx.send(LoopCmd::Wake);
        }));
        *self.folder_sync.lock() = Some(manager);
        self.sync_mounted_drive_to_folder_sync();
        let _ = self.cmd_tx.send(LoopCmd::Wake);
    }

    /// Returns all pending mass-delete confirmation alerts across virtual drive and local folders.
    pub fn mass_delete_alerts(&self) -> Vec<MassDeleteAlert> {
        self.safety_guard.pending_alerts()
    }

    /// Explicitly approves or rejects/restores a pending [`MassDeleteAlert`] and resumes sync.
    pub fn resolve_mass_delete(
        &self,
        alert_id: u64,
        decision: MassDeleteDecision,
    ) -> Result<(), SyncError> {
        let batch = self
            .safety_guard
            .get_pending_batch(alert_id)
            .ok_or_else(|| {
                SyncError::Backend(format!("mass-delete alert #{alert_id} not found"))
            })?;

        match batch.alert.scope {
            GuardScope::VirtualDrive => {
                let vfs = self.vfs.lock().clone().ok_or_else(|| {
                    SyncError::Backend("virtual drive VFS not attached".to_owned())
                })?;
                vfs.resolve_mass_delete(alert_id, decision)
                    .map_err(|err| SyncError::Backend(err.to_string()))?;
            }
            GuardScope::LocalFolder { .. } => {
                let folder_sync = self.folder_sync.lock().clone().ok_or_else(|| {
                    SyncError::Backend("local folder sync manager not configured".to_owned())
                })?;
                folder_sync
                    .resolve_mass_delete(alert_id, decision)
                    .map_err(|err| SyncError::Backend(err.to_string()))?;
            }
        }
        // Remove any corresponding SafetyGuard error-log entry once resolved so no stale duplicate
        // lingers in Error Logs.
        {
            let mut guard = self.inner.lock();
            let before = guard.error_logs.len();
            guard.error_logs.retain(|e| {
                !(e.category == ErrorCategory::SafetyGuard && e.message == batch.alert.message)
            });
            if guard.error_logs.len() != before {
                guard.error_log_revision = guard.error_log_revision.saturating_add(1);
            }
        }
        self.refresh_status(ErrorUpdate::Keep);
        let _ = self.cmd_tx.send(LoopCmd::Wake);
        Ok(())
    }

    /// Replaces the configured selective local sync folders and global Settings exclusion patterns.
    pub fn set_sync_folders(
        &self,
        folders: Vec<SyncFolderConfig>,
        exclude_patterns: Vec<String>,
    ) -> Result<(), SyncError> {
        let manager = self.folder_sync.lock().clone().ok_or_else(|| {
            SyncError::Backend("selective local folder sync manager not configured".to_owned())
        })?;
        manager
            .set_config(folders, exclude_patterns)
            .map_err(|err| SyncError::Backend(err.to_string()))?;
        self.retarget_smart_synced_links();
        self.refresh_status(ErrorUpdate::Keep);
        let _ = self.cmd_tx.send(LoopCmd::Wake);
        Ok(())
    }

    /// Returns the currently configured selective local sync folders and global exclusion patterns.
    pub fn sync_folders(&self) -> (Vec<SyncFolderConfig>, Vec<String>) {
        let manager = self.folder_sync.lock().clone();
        manager.map_or_else(|| (Vec::new(), Vec::new()), |m| m.config())
    }

    /// Atomically registers an unsynced local Windows folder for two-way sync with ARC Drive
    /// (defaulting to `/Computers/<PC-Name>/<Folder>` when `remote_path` is `None`).
    pub fn register_sync_folder(
        &self,
        local_path: &str,
        remote_path: Option<&str>,
    ) -> Result<(), SyncError> {
        let manager = self.folder_sync.lock().clone().ok_or_else(|| {
            SyncError::Backend("selective local folder sync manager not configured".to_owned())
        })?;
        if let Err(err) = manager.register_folder(local_path, remote_path) {
            let msg = err.to_string();
            let _ = self.record_error(ErrorLogEntry {
                id: 0,
                timestamp_ms: now_epoch_ms(),
                category: ErrorCategory::SyncFailed,
                path: Some(local_path.to_owned()),
                message: msg.clone(),
            });
            return Err(SyncError::Backend(msg));
        }
        self.retarget_smart_synced_links();
        self.refresh_status(ErrorUpdate::Keep);
        let _ = self.cmd_tx.send(LoopCmd::Wake);
        Ok(())
    }

    /// Computes live sync overlay badge and context-menu capabilities for a local or virtual path
    /// queried by the Windows File Explorer Shell Extension.
    pub fn query_shell_state(&self, raw_path: &str) -> ShellItemState {
        let trimmed = raw_path.trim();
        if trimmed.is_empty() {
            return ShellItemState::default();
        }
        let folder_mgr = self.folder_sync.lock().clone();
        let folders = folder_mgr.as_ref().map_or_else(Vec::new, |m| m.config().0);
        let mounted = self.mounted_drive_root();
        let norm_input = normalize_local_path_key(trimmed);

        if let Some(matched) = find_matching_sync_folder(&norm_input, &folders) {
            return self.shell_state_for_sync_folder(
                trimmed,
                &norm_input,
                matched,
                &folders,
                mounted.as_deref(),
            );
        }
        if let Some(drive_root) = mounted.as_deref()
            && path_under_root(&norm_input, &normalize_local_path_key(drive_root))
        {
            return self.shell_state_for_virtual_drive(trimmed, &folders, Some(drive_root));
        }

        // Skip slow UNC network shares and non-absolute paths before touching the filesystem.
        if is_unc_network_path(trimmed) || folder_mgr.is_none() {
            return ShellItemState::default();
        }
        let path = Path::new(trimmed);
        if !path.is_absolute() || path.parent().is_none() {
            return ShellItemState::default();
        }
        let is_folder = path.is_dir();
        let can_sync_folder = is_folder
            && !mounted
                .as_deref()
                .is_some_and(|root| local_paths_overlap(trimmed, root))
            && !folders
                .iter()
                .any(|f| local_paths_overlap(trimmed, &f.local_path));
        ShellItemState {
            badge: SyncBadge::None,
            kind: ShellPathKind::Unmanaged,
            drive_path: None,
            is_folder,
            actions: ShellMenuCapabilities {
                pin_to_device: false,
                free_up_space: false,
                sync_folder: can_sync_folder,
            },
        }
    }

    fn shell_state_for_virtual_drive(
        &self,
        raw_path: &str,
        folders: &[SyncFolderConfig],
        mounted_root: Option<&str>,
    ) -> ShellItemState {
        let Some(drive_path) =
            SmartSyncManager::resolve_to_drive_path(raw_path, folders, mounted_root)
        else {
            return ShellItemState::default();
        };
        let drive_status = self.current_backend().drive_path_sync_status(&drive_path);
        let is_folder = match drive_status.presence {
            DriveNodePresence::Folder { .. } => true,
            DriveNodePresence::File { .. } => false,
            DriveNodePresence::Missing => drive_path == "/" || Path::new(raw_path).is_dir(),
        };
        let is_root = drive_path == "/";
        let root_paused = self
            .safety_guard
            .pause_reason(&GuardScope::VirtualDrive)
            .is_some();
        let badge = self.classify_virtual_badge(
            raw_path,
            &drive_path,
            is_folder,
            root_paused,
            drive_status,
        );
        let actions = ShellMenuCapabilities {
            pin_to_device: !is_root && drive_status.presence != DriveNodePresence::Missing,
            free_up_space: !is_root && drive_status.presence != DriveNodePresence::Missing,
            sync_folder: false,
        };
        ShellItemState {
            badge,
            kind: ShellPathKind::VirtualDrive,
            drive_path: Some(drive_path),
            is_folder,
            actions,
        }
    }

    fn shell_state_for_sync_folder(
        &self,
        raw_path: &str,
        norm_input: &str,
        folder: &SyncFolderConfig,
        folders: &[SyncFolderConfig],
        mounted_root: Option<&str>,
    ) -> ShellItemState {
        let Some(drive_path) =
            SmartSyncManager::resolve_to_drive_path(raw_path, folders, mounted_root)
        else {
            return ShellItemState::default();
        };
        let folder_key = normalize_local_path_key(&folder.local_path);
        let is_folder_root = norm_input == folder_key;
        let drive_status = self.current_backend().drive_path_sync_status(&drive_path);
        let is_folder = if is_folder_root {
            true
        } else {
            match drive_status.presence {
                DriveNodePresence::Folder { .. } => true,
                DriveNodePresence::File { .. } => false,
                DriveNodePresence::Missing => Path::new(raw_path).is_dir(),
            }
        };
        let kind = if folder.smart_synced {
            ShellPathKind::SmartSyncedFolder
        } else {
            ShellPathKind::SyncedLocalFolder
        };
        if !folder.enabled {
            return ShellItemState {
                badge: SyncBadge::None,
                kind,
                drive_path: Some(drive_path),
                is_folder,
                actions: ShellMenuCapabilities::default(),
            };
        }

        if !folder.smart_synced && !is_folder_root {
            let mgr = self.folder_sync.lock().clone();
            let ignored =
                mgr.is_some_and(|m| m.is_path_ignored(&folder.local_path, raw_path, is_folder));
            if ignored {
                return ShellItemState {
                    badge: SyncBadge::None,
                    kind,
                    drive_path: Some(drive_path),
                    is_folder,
                    actions: ShellMenuCapabilities::default(),
                };
            }
        }

        let scope = GuardScope::LocalFolder {
            local_path: folder.local_path.clone(),
            remote_path: folder.remote_path.clone(),
        };
        let root_paused = self.safety_guard.pause_reason(&scope).is_some()
            || (folder.smart_synced
                && self
                    .safety_guard
                    .pause_reason(&GuardScope::VirtualDrive)
                    .is_some());

        let badge = if folder.smart_synced {
            self.classify_virtual_badge(raw_path, &drive_path, is_folder, root_paused, drive_status)
        } else {
            self.classify_local_folder_badge(
                raw_path,
                &drive_path,
                is_folder,
                root_paused,
                drive_status,
            )
        };
        let actions = if folder.smart_synced {
            let exists_or_root =
                is_folder_root || drive_status.presence != DriveNodePresence::Missing;
            ShellMenuCapabilities {
                pin_to_device: exists_or_root,
                free_up_space: exists_or_root,
                sync_folder: false,
            }
        } else {
            ShellMenuCapabilities {
                pin_to_device: false,
                free_up_space: is_folder_root,
                sync_folder: false,
            }
        };
        ShellItemState {
            badge,
            kind,
            drive_path: Some(drive_path),
            is_folder,
            actions,
        }
    }

    fn classify_virtual_badge(
        &self,
        raw_path: &str,
        drive_path: &str,
        is_folder: bool,
        root_paused: bool,
        drive_status: DrivePathSyncStatus,
    ) -> SyncBadge {
        if root_paused
            || drive_status.queue.has_failed
            || is_conflict_copy_name(drive_path)
            || self.has_error_log_for_path(raw_path, drive_path, is_folder)
        {
            return SyncBadge::Error;
        }
        if drive_status.queue.has_pending || self.has_pending_vfs_writes_under(drive_path) {
            return SyncBadge::Syncing;
        }
        match drive_status.presence {
            DriveNodePresence::File { cached_locally } => {
                if cached_locally {
                    SyncBadge::Synced
                } else {
                    SyncBadge::CloudOnly
                }
            }
            DriveNodePresence::Folder { all_cached_locally } => {
                if all_cached_locally {
                    SyncBadge::Synced
                } else {
                    SyncBadge::CloudOnly
                }
            }
            DriveNodePresence::Missing => {
                if drive_path == "/" {
                    SyncBadge::Synced
                } else {
                    SyncBadge::None
                }
            }
        }
    }

    fn classify_local_folder_badge(
        &self,
        raw_path: &str,
        drive_path: &str,
        is_folder: bool,
        root_paused: bool,
        drive_status: DrivePathSyncStatus,
    ) -> SyncBadge {
        if root_paused
            || drive_status.queue.has_failed
            || is_conflict_copy_name(drive_path)
            || self.has_error_log_for_path(raw_path, drive_path, is_folder)
        {
            return SyncBadge::Error;
        }
        let mgr = self.folder_sync.lock().clone();
        let local_pending = mgr.is_some_and(|m| m.has_pending_local_under(raw_path));
        if drive_status.queue.has_pending
            || local_pending
            || self.has_pending_vfs_writes_under(drive_path)
        {
            return SyncBadge::Syncing;
        }
        if !is_folder && drive_status.presence == DriveNodePresence::Missing {
            return if Path::new(raw_path).is_file() {
                SyncBadge::Syncing
            } else {
                SyncBadge::None
            };
        }
        SyncBadge::Synced
    }

    fn has_error_log_for_path(&self, raw_path: &str, drive_path: &str, is_folder: bool) -> bool {
        let drive_lower = drive_path.trim_end_matches('/').to_ascii_lowercase();
        let drive_prefix = if drive_lower.is_empty() {
            "/".to_owned()
        } else {
            format!("{drive_lower}/")
        };
        let local_key = normalize_local_path_key(raw_path);
        let local_prefix = if local_key.ends_with('/') {
            local_key.clone()
        } else {
            format!("{local_key}/")
        };

        let guard = self.inner.lock();
        let matched = guard.error_logs.iter().any(|entry| {
            let Some(err_path) = entry.path.as_deref() else {
                return false;
            };
            if err_path.starts_with('/') {
                let err_lower = err_path.trim_end_matches('/').to_ascii_lowercase();
                err_lower == drive_lower
                    || (is_folder
                        && (drive_lower.is_empty() || err_lower.starts_with(&drive_prefix)))
            } else {
                let err_key = normalize_local_path_key(err_path);
                err_key == local_key || (is_folder && err_key.starts_with(&local_prefix))
            }
        });
        drop(guard);
        matched
    }

    /// Records a structured [`ErrorLogEntry`] into the daemon's bounded Error Log and returns its
    /// assigned monotonic entry ID.
    pub fn record_error(&self, entry: ErrorLogEntry) -> u64 {
        self.record_error_inner(entry, true)
    }

    fn record_error_inner(&self, mut entry: ErrorLogEntry, sticky: bool) -> u64 {
        if entry.timestamp_ms == 0 {
            entry.timestamp_ms = now_epoch_ms();
        }
        let message = entry.message.clone();
        let assigned_id = {
            let mut guard = self.inner.lock();
            // Deduplicate identical consecutive error entries (e.g. periodic retryable network
            // failures) by refreshing the timestamp and keeping Error Logs clean.
            if let Some(existing) = guard.error_logs.iter_mut().rev().find(|e| {
                e.category == entry.category && e.path == entry.path && e.message == entry.message
            }) {
                existing.timestamp_ms = entry.timestamp_ms;
                let id = existing.id;
                guard.error_log_revision = guard.error_log_revision.saturating_add(1);
                drop(guard);
                id
            } else {
                let id = guard.next_error_id;
                guard.next_error_id = guard.next_error_id.saturating_add(1);
                entry.id = id;
                guard.error_logs.push_back(entry);
                while guard.error_logs.len() > MAX_ERROR_LOG_ENTRIES {
                    let _ = guard.error_logs.pop_front();
                }
                guard.error_log_revision = guard.error_log_revision.saturating_add(1);
                drop(guard);
                id
            }
        };
        self.refresh_status(ErrorUpdate::Set { message, sticky });
        assigned_id
    }

    /// Returns recorded Error Log entries ordered newest-first.
    pub fn error_logs(&self) -> Vec<ErrorLogEntry> {
        self.inner.lock().error_logs.iter().rev().cloned().collect()
    }

    /// Clears one Error Log entry by `id`, or clears all entries when `id` is `None`.
    pub fn clear_error_log(&self, id: Option<u64>) {
        let mut guard = self.inner.lock();
        match id {
            Some(target) => guard.error_logs.retain(|entry| entry.id != target),
            None => guard.error_logs.clear(),
        }
        guard.error_log_revision = guard.error_log_revision.saturating_add(1);
        let next_latest = guard.error_logs.back().map(|e| e.message.clone());
        drop(guard);
        match next_latest {
            None => self.refresh_status(ErrorUpdate::Clear),
            Some(message) => self.refresh_status(ErrorUpdate::Set {
                message,
                sticky: true,
            }),
        }
    }

    /// Retries or resolves an actionable Error Log entry by `id`:
    /// - [`ErrorCategory::SyncFailed`]: refuses while globally paused so the entry is never
    ///   silently lost; when active, resets failed `Upload Queue` backoff, clears the entry, and
    ///   wakes the background sync loop immediately.
    /// - [`ErrorCategory::MountFailed`]: clears the stale entry and retries mounting the user's
    ///   preferred virtual drive letter (or auto-selects when unset).
    /// - [`ErrorCategory::Conflict`] / [`ErrorCategory::FileTooLarge`] /
    ///   [`ErrorCategory::SafetyGuard`]: acknowledges and clears the entry.
    pub fn retry_error_log(&self, id: u64) -> Result<(), SyncError> {
        let entry = self
            .inner
            .lock()
            .error_logs
            .iter()
            .find(|e| e.id == id)
            .cloned()
            .ok_or_else(|| SyncError::Backend(format!("error log entry #{id} not found")))?;

        match entry.category {
            ErrorCategory::SyncFailed => {
                if self.paused.load(Ordering::SeqCst) {
                    return Err(SyncError::Backend(
                        "sync is paused; resume sync before retrying failed uploads".to_owned(),
                    ));
                }
                let _ = self
                    .current_backend()
                    .retry_failed_uploads(entry.path.as_deref())?;
                self.clear_error_log(Some(id));
                let _ = self.cmd_tx.send(LoopCmd::Wake);
                Ok(())
            }
            ErrorCategory::MountFailed => {
                let preferred = self.preferred_drive_letter.lock().map(DriveLetter::as_char);
                self.clear_error_log(Some(id));
                self.set_drive_letter(preferred)
            }
            ErrorCategory::Conflict | ErrorCategory::FileTooLarge | ErrorCategory::SafetyGuard => {
                self.clear_error_log(Some(id));
                Ok(())
            }
        }
    }

    /// Attaches the per-account directory so drive-letter preferences persist across restarts
    /// and Windows sign-ins (`daemon_config.json`).
    pub fn set_account_dir(&self, account_dir: PathBuf) {
        *self.account_dir.lock() = Some(account_dir);
    }

    /// Configures `preferred` as the target ARC Drive letter and enables automatic mounting
    /// whenever the account is signed in (including immediately on startup if already signed in,
    /// or as soon as TDLib finishes authenticating after Windows sign-in).
    pub fn enable_auto_mount(&self, preferred: Option<char>) {
        let _op = self.mount_op_lock.lock();
        let normalized = crate::lifecycle::normalize_preferred_letter(preferred);
        *self.preferred_drive_letter.lock() = normalized.and_then(|ch| DriveLetter::new(ch).ok());
        self.user_unmounted.store(false, Ordering::SeqCst);
        self.auto_mount_attempted.store(false, Ordering::SeqCst);
        self.auto_mount_when_signed_in.store(true, Ordering::SeqCst);
        // The loop thread performs the mount (serialized, once per signed-in session) as soon as
        // it observes a signed-in connection; waking it avoids a second thread racing it.
        let _ = self.cmd_tx.send(LoopCmd::Wake);
    }

    /// Mounts the configured letter once per signed-in session. Never rewrites
    /// `daemon_config.json`, never overrides an explicit user unmount, and does not retry (or
    /// re-log a failure) on every sync tick; signing out and back in re-arms it.
    fn maybe_auto_mount_if_signed_in(&self) {
        if !self.auto_mount_when_signed_in.load(Ordering::SeqCst)
            || self.user_unmounted.load(Ordering::SeqCst)
            || self.shutting_down.load(Ordering::SeqCst)
        {
            return;
        }
        let is_signed_in = matches!(
            self.current_backend().connection_state(),
            ConnectionState::Connected { .. }
                | ConnectionState::Offline {
                    has_cached_session: true,
                }
        );
        if !is_signed_in {
            self.auto_mount_attempted.store(false, Ordering::SeqCst);
            return;
        }
        if self.auto_mount_attempted.load(Ordering::SeqCst) {
            return;
        }
        let _op = self.mount_op_lock.lock();
        if self.user_unmounted.load(Ordering::SeqCst)
            || self.shutting_down.load(Ordering::SeqCst)
            || self.auto_mount_attempted.swap(true, Ordering::SeqCst)
        {
            return;
        }
        let already_mounted = self
            .mount
            .lock()
            .as_ref()
            .is_some_and(|mgr| mgr.mounted_drive_letter().is_some());
        if already_mounted {
            return;
        }
        let preferred = *self.preferred_drive_letter.lock();
        if let Err(err) = self.mount_locked(preferred) {
            log::info!("arke-syncd auto-mount failed: {err}");
        }
    }

    /// Mounts or cleanly remounts the virtual drive on `letter` (or auto-selects when `None`).
    /// Persists the choice for later sign-ins.
    pub fn set_drive_letter(&self, letter: Option<char>) -> Result<(), SyncError> {
        let parsed = letter
            .map(DriveLetter::new)
            .transpose()
            .map_err(|err| SyncError::Backend(err.to_string()))?;
        if parsed.is_some_and(|l| l.as_char() == 'C') {
            return Err(SyncError::Backend(
                "C: is the system drive and cannot host the ARC Drive volume".to_owned(),
            ));
        }
        let _op = self.mount_op_lock.lock();
        *self.preferred_drive_letter.lock() = parsed;
        self.user_unmounted.store(false, Ordering::SeqCst);
        // An explicit choice supersedes the pending automatic mount for this session.
        self.auto_mount_attempted.store(true, Ordering::SeqCst);
        let account_dir = self.account_dir.lock().clone();
        if let Some(dir) = account_dir
            && let Err(err) = crate::lifecycle::save_configured_drive_letter(
                &dir,
                parsed.map(DriveLetter::as_char),
            )
        {
            log::warn!("arke-syncd failed to persist preferred drive letter: {err}");
        }
        self.mount_locked(parsed)
    }

    /// Remounts on `parsed`; the caller holds `mount_op_lock`.
    fn mount_locked(&self, parsed: Option<DriveLetter>) -> Result<(), SyncError> {
        let manager =
            self.mount.lock().clone().ok_or_else(|| {
                SyncError::Backend("virtual drive mounter not configured".to_owned())
            })?;
        if let Err(err) = manager.remount(parsed) {
            let msg = err.to_string();
            let _ = self.record_error(ErrorLogEntry {
                id: 0,
                timestamp_ms: now_epoch_ms(),
                category: ErrorCategory::MountFailed,
                path: None,
                message: msg.clone(),
            });
            return Err(SyncError::Backend(msg));
        }
        let _ = self
            .safety_guard
            .resume_verified_volume(&GuardScope::VirtualDrive);
        self.sync_mounted_drive_to_folder_sync();
        self.retarget_smart_synced_links();
        self.refresh_status(ErrorUpdate::Clear);
        Ok(())
    }

    /// Cleanly unmounts the virtual drive without touching cloud data or `Trash`, immediately
    /// pausing virtual drive sync under the unmount protection guard.
    pub fn unmount_drive(&self) -> Result<(), SyncError> {
        let _op = self.mount_op_lock.lock();
        self.user_unmounted.store(true, Ordering::SeqCst);
        let manager = self.mount.lock().clone();
        let was_mounted = manager
            .as_ref()
            .and_then(|m| m.mounted_drive_letter())
            .is_some();
        if let Some(mgr) = manager {
            mgr.unmount()
                .map_err(|err| SyncError::Backend(err.to_string()))?;
        }
        if was_mounted {
            let _ = self.safety_guard.pause_for_volume(
                GuardScope::VirtualDrive,
                RootPauseReason::VolumeUnmounted,
                "ARC Drive virtual volume unmounted; sync paused without modifying Manifest or Trash."
                    .to_owned(),
                now_epoch_ms(),
            );
        }
        self.sync_mounted_drive_to_folder_sync();
        self.retarget_smart_synced_links();
        self.refresh_status(ErrorUpdate::Clear);
        Ok(())
    }

    fn sync_mounted_drive_to_folder_sync(&self) {
        let mounted = self
            .mount
            .lock()
            .as_ref()
            .and_then(|mgr| mgr.mounted_drive_letter())
            .map(DriveLetter::root_path);
        let folder_sync = self.folder_sync.lock().clone();
        if let Some(fs_mgr) = folder_sync {
            fs_mgr.set_mounted_virtual_drive(mounted);
        }
    }

    /// Subscribes to live [`DaemonEvent`] transitions. Disconnected receivers are pruned
    /// automatically on subsequent broadcasts.
    pub fn subscribe(&self) -> flume::Receiver<DaemonEvent> {
        let (tx, rx) = flume::unbounded();
        self.inner.lock().subscribers.push(tx);
        rx
    }

    /// Requests a graceful shutdown: halts the sync loop, flushes pending `Manifest` changes once,
    /// broadcasts [`DaemonEvent::ShuttingDown`], and waits up to `timeout` for completion.
    pub fn shutdown(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        if self.shutting_down.swap(true, Ordering::SeqCst) {
            // A shutdown is already in flight (e.g. requested over IPC): still wait for it to
            // finish so the process never exits mid-unmount or mid-flush.
            self.wait_shutdown_complete(deadline);
            return;
        }
        let (done_tx, done_rx) = flume::bounded(1);
        if self.cmd_tx.send(LoopCmd::Shutdown(done_tx)).is_ok() {
            let _ = done_rx.recv_timeout(timeout);
        }
        self.wait_shutdown_complete(deadline);
    }

    fn wait_shutdown_complete(&self, deadline: Instant) {
        while !self.shutdown_complete.load(Ordering::SeqCst) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn run_loop(
        &self,
        tick: Duration,
        trash_sweep_interval: Duration,
        cmd_rx: &flume::Receiver<LoopCmd>,
    ) {
        let mut last_trash_sweep: Option<Instant> = None;

        // Sweep before the first tick wait so expired Trash doesn't linger after long offline gaps.
        if !self.shutting_down.load(Ordering::SeqCst) && !self.paused.load(Ordering::SeqCst) {
            self.run_trash_sweep(&mut last_trash_sweep);
        }

        loop {
            let wait = self.next_poll_wait(tick);
            match cmd_rx.recv_timeout(wait) {
                Ok(LoopCmd::Wake) | Err(flume::RecvTimeoutError::Timeout) => {
                    if self.shutting_down.load(Ordering::SeqCst) {
                        self.finish_shutdown();
                        return;
                    }
                    // Verify virtual volume health: an unexpected external unmount/disconnect
                    // pauses virtual-drive sync immediately without deleting Manifest or Trash.
                    self.check_virtual_drive_health();
                    // Automatically remount the user's configured ARC Drive letter once signed in.
                    self.maybe_auto_mount_if_signed_in();

                    // Settle any debounced VFS writes into the durable Upload Queue when the
                    // virtual volume is not paused by the safety guard.
                    if self
                        .safety_guard
                        .pause_reason(&GuardScope::VirtualDrive)
                        .is_none()
                    {
                        let wb = self.writeback.lock().clone();
                        if let Some(wb) = wb {
                            let _ = wb.flush_due();
                        }
                    }
                    if self.paused.load(Ordering::SeqCst) {
                        self.refresh_status(ErrorUpdate::Keep);
                        continue;
                    }
                    let due_for_sweep =
                        last_trash_sweep.is_none_or(|prev| prev.elapsed() >= trash_sweep_interval);
                    if due_for_sweep {
                        self.run_trash_sweep(&mut last_trash_sweep);
                    }
                    let tick_res = self.current_backend().tick_sync(&self.paused);
                    // Authentication may have just completed inside this tick: mount right away
                    // instead of waiting for the next one.
                    self.maybe_auto_mount_if_signed_in();
                    let fs_mgr = self.folder_sync.lock().clone();
                    if let Some(fs_mgr) = fs_mgr {
                        let report = fs_mgr.sync_once(true);
                        if report.uploaded > 0 {
                            let _ = self.current_backend().tick_sync(&self.paused);
                        }
                    }
                    match tick_res {
                        Ok(_) => self.refresh_status(ErrorUpdate::ClearTransient),
                        Err(err) => {
                            let (category, path) = match &err {
                                SyncError::FileTooLarge { .. } => {
                                    (ErrorCategory::FileTooLarge, None)
                                }
                                SyncError::UploadFailed { path, .. } => {
                                    (ErrorCategory::SyncFailed, path.clone())
                                }
                                SyncError::Backend(_) => (ErrorCategory::SyncFailed, None),
                            };
                            let _ = self.record_error_inner(
                                ErrorLogEntry {
                                    id: 0,
                                    timestamp_ms: now_epoch_ms(),
                                    category,
                                    path,
                                    message: err.to_string(),
                                },
                                false,
                            );
                        }
                    }
                }
                Ok(LoopCmd::Shutdown(done)) => {
                    self.finish_shutdown();
                    let _ = done.send(());
                    return;
                }
                Err(flume::RecvTimeoutError::Disconnected) => {
                    self.finish_shutdown();
                    return;
                }
            }
        }
    }

    fn next_poll_wait(&self, tick: Duration) -> Duration {
        let has_pending_writeback = self
            .writeback
            .lock()
            .as_ref()
            .is_some_and(|wb| wb.pending_count() > 0);
        let has_pending_folders = self
            .folder_sync
            .lock()
            .as_ref()
            .is_some_and(|fs_mgr| fs_mgr.has_pending_local());
        if has_pending_writeback || has_pending_folders {
            return tick.min(WRITEBACK_POLL_TICK);
        }
        let has_active_telemetry = {
            let t = self.current_backend().transfer_telemetry();
            let st = &self.inner.lock().status;
            t.active_transfers > 0
                || t.upload_bytes_per_sec > 0
                || t.download_bytes_per_sec > 0
                || st.active_transfers > 0
                || st.upload_bytes_per_sec > 0
                || st.download_bytes_per_sec > 0
        };
        if has_active_telemetry {
            tick.min(TELEMETRY_POLL_TICK)
        } else {
            tick
        }
    }

    fn check_virtual_drive_health(&self) {
        let mount = self.mount.lock().clone();
        let Some(mgr) = mount else {
            return;
        };
        if mgr.mounted_drive_letter().is_some() {
            if mgr.is_mounted_healthy() {
                if self
                    .safety_guard
                    .resume_verified_volume(&GuardScope::VirtualDrive)
                {
                    self.refresh_status(ErrorUpdate::Keep);
                }
            } else {
                let _ = self.safety_guard.pause_for_volume(
                    GuardScope::VirtualDrive,
                    RootPauseReason::VolumeDisconnected,
                    "ARC Drive virtual volume disconnected unexpectedly; sync paused safely."
                        .to_owned(),
                    now_epoch_ms(),
                );
            }
        }
    }

    fn run_trash_sweep(&self, last_trash_sweep: &mut Option<Instant>) {
        match self.current_backend().purge_expired_trash() {
            Ok(TrashSweepOutcome::Completed { purged }) => {
                *last_trash_sweep = Some(Instant::now());
                if purged > 0 {
                    log::info!("arke-syncd purged {purged} expired Trash entries");
                }
            }
            Ok(TrashSweepOutcome::Deferred) => {
                // Leave `last_trash_sweep` untouched so startup/overdue sweeps run once ready.
            }
            Err(err) => {
                log::warn!("arke-syncd 30-day Trash retention sweep failed: {err}");
            }
        }
    }

    fn finish_shutdown(&self) {
        // Unmount the WinFsp volume first so it is released cleanly even if later steps are slow;
        // none of this deletes anything from the Drive Channel or Trash.
        {
            let _op = self.mount_op_lock.lock();
            if let Some(mgr) = self.mount.lock().clone()
                && let Err(err) = mgr.unmount()
            {
                log::warn!("arke-syncd virtual drive unmount on shutdown failed: {err}");
            }
        }
        let wb = self.writeback.lock().clone();
        if let Some(wb) = wb {
            let _ = wb.flush_due();
        }
        if let Err(err) = self.current_backend().flush_manifest() {
            log::warn!("arke-syncd manifest flush on shutdown failed: {err}");
        }
        self.broadcast(DaemonEvent::ShuttingDown);
        self.shutdown_complete.store(true, Ordering::SeqCst);
    }

    fn refresh_status(&self, error_update: ErrorUpdate) {
        let backend = self.current_backend();
        let connection = backend.connection_state();
        let pending_uploads = backend.pending_uploads();
        let telemetry = backend.transfer_telemetry();
        let paused = self.paused.load(Ordering::SeqCst);
        let mounted_drive = self
            .mount
            .lock()
            .as_ref()
            .and_then(|mgr| mgr.mounted_drive_letter())
            .map(DriveLetter::root_path);

        let smart_synced_folders = self
            .folder_sync
            .lock()
            .as_ref()
            .map_or_else(Vec::new, |mgr| mgr.smart_synced_folder_paths());

        let changed = {
            let mut guard = self.inner.lock();
            let error_log_count = guard.error_logs.len() as u64;
            let error_log_revision = guard.error_log_revision;
            let last_error = match error_update {
                ErrorUpdate::Keep => guard.status.last_error.clone(),
                ErrorUpdate::Clear => {
                    guard.last_error_sticky = false;
                    None
                }
                ErrorUpdate::ClearTransient => {
                    if guard.last_error_sticky {
                        guard.status.last_error.clone()
                    } else {
                        None
                    }
                }
                ErrorUpdate::Set { message, sticky } => {
                    guard.last_error_sticky = sticky;
                    Some(message)
                }
            };
            let next = DaemonStatus {
                connection,
                paused,
                pending_uploads,
                active_transfers: telemetry.active_transfers,
                upload_bytes_per_sec: telemetry.upload_bytes_per_sec,
                download_bytes_per_sec: telemetry.download_bytes_per_sec,
                error_log_count,
                error_log_revision,
                mounted_drive,
                last_error,
                paused_roots: self.safety_guard.paused_roots(),
                pending_alerts: self.safety_guard.pending_alerts(),
                smart_synced_folders,
            };
            if guard.status == next {
                drop(guard);
                None
            } else {
                guard.status = next.clone();
                drop(guard);
                Some(next)
            }
        };

        if let Some(status) = changed {
            self.broadcast(DaemonEvent::StatusChanged(status));
        }
    }

    fn broadcast(&self, event: DaemonEvent) {
        let mut guard = self.inner.lock();
        guard
            .subscribers
            .retain(|tx| tx.send(event.clone()).is_ok());
    }
}

fn find_matching_sync_folder<'a>(
    norm_input: &str,
    folders: &'a [SyncFolderConfig],
) -> Option<&'a SyncFolderConfig> {
    let mut best: Option<(&SyncFolderConfig, usize)> = None;
    for folder in folders {
        let key = normalize_local_path_key(&folder.local_path);
        if key.is_empty() {
            continue;
        }
        if path_under_root(norm_input, &key)
            && best.is_none_or(|(_, prev_len)| key.len() > prev_len)
        {
            best = Some((folder, key.len()));
        }
    }
    best.map(|(f, _)| f)
}

fn path_under_root(norm_input: &str, norm_root: &str) -> bool {
    if norm_root.is_empty() {
        return false;
    }
    if norm_input == norm_root {
        return true;
    }
    let prefix = if norm_root.ends_with('/') {
        norm_root.to_owned()
    } else {
        format!("{norm_root}/")
    };
    norm_input.starts_with(&prefix)
}

fn is_conflict_copy_name(drive_path: &str) -> bool {
    let leaf = drive_path.rsplit('/').next().unwrap_or(drive_path);
    leaf.contains(" (conflict ") && leaf.contains(')')
}

fn is_unc_network_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.starts_with(r"\\?\UNC\") || trimmed.starts_with(r"\\?\unc\") {
        return true;
    }
    if trimmed.starts_with(r"\\?\") || trimmed.starts_with(r"\\.\") {
        return false;
    }
    trimmed.starts_with(r"\\")
}

struct SyncdUploadObserver<'a> {
    cancelled: &'a AtomicBool,
    on_progress: &'a (dyn Fn(u64, u64) + Send + Sync),
}

impl arke_remote::tg_ffi::UploadProgressObserver for SyncdUploadObserver<'_> {
    fn on_progress(&self, uploaded: u64, total: u64) {
        (self.on_progress)(uploaded, total);
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }
}

struct ActiveUploadCancelGuard<'a> {
    map: &'a Mutex<std::collections::HashMap<i64, Arc<AtomicBool>>>,
    job_id: i64,
}

impl Drop for ActiveUploadCancelGuard<'_> {
    fn drop(&mut self) {
        let _ = self.map.lock().remove(&self.job_id);
    }
}

impl SyncDaemon {
    fn require_telegram_drive(&self) -> Result<Arc<TelegramDrive>, crate::proto::RemoteRpcError> {
        if let Some(drive) = self.telegram_drive() {
            return Ok(drive);
        }
        self.tg_reload_tdlib(None)?;
        self.telegram_drive().ok_or_else(|| {
            crate::proto::RemoteRpcError::Server(
                "Telegram Drive is not initialized in arke-syncd".to_owned(),
            )
        })
    }

    fn drive_state_snapshot(drive: &TelegramDrive) -> arke_remote::tg::RemoteDriveState {
        arke_remote::tg::RemoteDriveState {
            auth_state: drive.auth_state(),
            user_profile: drive.user_profile(),
            drive_channel: drive.drive_channel(),
            is_online: drive.is_online(),
            is_premium: drive.is_premium(),
            max_file_size: drive.max_file_size(),
        }
    }

    fn notify_auth_transition(&self, drive: &TelegramDrive) {
        if drive.auth_state() == AuthState::Ready {
            self.refresh_status(ErrorUpdate::ClearTransient);
            let _ = self.cmd_tx.send(LoopCmd::Wake);
        }
    }

    /// Reloads TDLib (optionally checking `tdlib_dir`) when onboarding installs `tdjson.dll`.
    pub fn tg_reload_tdlib(
        &self,
        tdlib_dir: Option<&str>,
    ) -> Result<(), crate::proto::RemoteRpcError> {
        let hook = self.reload_hook.lock().clone();
        if let Some(hook) = hook {
            hook(tdlib_dir.map(Path::new)).map_err(crate::proto::RemoteRpcError::Server)?;
            self.refresh_status(ErrorUpdate::Keep);
            let _ = self.cmd_tx.send(LoopCmd::Wake);
            return Ok(());
        }
        if self.telegram_drive().is_some() {
            Ok(())
        } else {
            Err(crate::proto::RemoteRpcError::Server(
                "TDLib reload is not available in this arke-syncd mode".to_owned(),
            ))
        }
    }

    /// Returns a snapshot of TDLib auth/profile/channel runtime state.
    pub fn tg_remote_state(
        &self,
    ) -> Result<arke_remote::tg::RemoteDriveState, crate::proto::RemoteRpcError> {
        let drive = self.require_telegram_drive()?;
        Ok(Self::drive_state_snapshot(&drive))
    }

    /// Initializes TDLib parameters and returns updated [`arke_remote::tg::RemoteDriveState`].
    pub fn tg_init_tdlib(
        &self,
    ) -> Result<arke_remote::tg::RemoteDriveState, crate::proto::RemoteRpcError> {
        let drive = self.require_telegram_drive()?;
        drive
            .init_tdlib()
            .map_err(|err| crate::proto::RemoteRpcError::from(&err))?;
        self.notify_auth_transition(&drive);
        Ok(Self::drive_state_snapshot(&drive))
    }

    /// Refreshes TDLib authorization state and profile.
    pub fn tg_refresh_auth_state(
        &self,
    ) -> Result<arke_remote::tg::RemoteDriveState, crate::proto::RemoteRpcError> {
        let drive = self.require_telegram_drive()?;
        drive
            .refresh_auth_state()
            .map_err(|err| crate::proto::RemoteRpcError::from(&err))?;
        self.notify_auth_transition(&drive);
        Ok(Self::drive_state_snapshot(&drive))
    }

    /// Submits the phone number for OTP login.
    pub fn tg_submit_phone_number(
        &self,
        phone_number: &str,
    ) -> Result<arke_remote::tg::RemoteDriveState, crate::proto::RemoteRpcError> {
        let drive = self.require_telegram_drive()?;
        drive
            .submit_phone_number(phone_number)
            .map_err(|err| crate::proto::RemoteRpcError::from(&err))?;
        self.notify_auth_transition(&drive);
        Ok(Self::drive_state_snapshot(&drive))
    }

    /// Submits the SMS/Telegram OTP verification code.
    pub fn tg_submit_auth_code(
        &self,
        code: &str,
    ) -> Result<arke_remote::tg::RemoteDriveState, crate::proto::RemoteRpcError> {
        let drive = self.require_telegram_drive()?;
        drive
            .submit_auth_code(code)
            .map_err(|err| crate::proto::RemoteRpcError::from(&err))?;
        self.notify_auth_transition(&drive);
        Ok(Self::drive_state_snapshot(&drive))
    }

    /// Submits the 2FA cloud password.
    pub fn tg_submit_2fa_password(
        &self,
        password: &str,
    ) -> Result<arke_remote::tg::RemoteDriveState, crate::proto::RemoteRpcError> {
        let drive = self.require_telegram_drive()?;
        drive
            .submit_2fa_password(password)
            .map_err(|err| crate::proto::RemoteRpcError::from(&err))?;
        self.notify_auth_transition(&drive);
        Ok(Self::drive_state_snapshot(&drive))
    }

    /// Requests QR authentication and returns the `tg://login?token=...` link.
    pub fn tg_request_qr_login(&self) -> Result<String, crate::proto::RemoteRpcError> {
        let drive = self.require_telegram_drive()?;
        drive
            .request_qr_login()
            .map_err(|err| crate::proto::RemoteRpcError::from(&err))
    }

    /// Polls TDLib updates for QR confirmation and returns the updated state.
    pub fn tg_poll_auth_state(
        &self,
        timeout_ms: u64,
    ) -> Result<arke_remote::tg::RemoteDriveState, crate::proto::RemoteRpcError> {
        let drive = self.require_telegram_drive()?;
        let timeout_secs = Duration::from_millis(timeout_ms).as_secs_f64();
        drive
            .poll_auth_state(timeout_secs)
            .map_err(|err| crate::proto::RemoteRpcError::from(&err))?;
        self.notify_auth_transition(&drive);
        Ok(Self::drive_state_snapshot(&drive))
    }

    /// Fetches the authenticated user's profile (`getMe`).
    pub fn tg_refresh_profile(
        &self,
    ) -> Result<arke_remote::tg_ffi::UserProfile, crate::proto::RemoteRpcError> {
        let drive = self.require_telegram_drive()?;
        drive
            .refresh_profile()
            .map_err(|err| crate::proto::RemoteRpcError::from(&err))
    }

    /// Logs out of Telegram, unmounts virtual drive cleanly, wipes the account dir, and resets
    /// the daemon to a signed-out state ready for a fresh sign-in.
    pub fn tg_logout(
        &self,
        force: bool,
    ) -> Result<arke_remote::tg::LogoutSummary, crate::proto::RemoteRpcError> {
        let Some(drive) = self.telegram_drive() else {
            let account_dir = self.account_dir.lock().clone().unwrap_or_default();
            if !account_dir.as_os_str().is_empty() {
                let _ = arke_remote::tg_store::DriveStore::wipe_account_dir(&account_dir);
            }
            self.swap_backend(Arc::new(IdleBackend::new(ConnectionState::SignedOut {
                expired: false,
            })));
            return Ok(arke_remote::tg::LogoutSummary {
                pending_uploads_discarded: 0,
                tdlib_logged_out: false,
                wiped_dir: account_dir,
            });
        };

        let pending = match drive.pending_uploads_count() {
            Ok(n) => n,
            Err(arke_remote::error::RemoteError::NeedsLogin) => 0,
            Err(err) => return Err(crate::proto::RemoteRpcError::from(&err)),
        };
        if pending > 0 && !force {
            return Err(crate::proto::RemoteRpcError::Server(format!(
                "cannot log out with {pending} pending upload(s); retry with force=true after user confirmation"
            )));
        }

        {
            let _op = self.mount_op_lock.lock();
            let mount_mgr = self.mount.lock().take();
            if let Some(mgr) = mount_mgr {
                let _ = mgr.unmount();
            }
            self.auto_mount_attempted.store(false, Ordering::SeqCst);
            self.user_unmounted.store(false, Ordering::SeqCst);
        }
        *self.writeback.lock() = None;
        *self.folder_sync.lock() = None;
        *self.smart_sync.lock() = None;
        *self.vfs.lock() = None;
        *self.telegram_drive.write() = None;
        *self.backend.write() = Arc::new(IdleBackend::new(ConnectionState::SignedOut {
            expired: false,
        }));

        let summary = drive
            .logout(force)
            .map_err(|err| crate::proto::RemoteRpcError::from(&err))?;
        drop(drive);
        let _ = self.tg_reload_tdlib(None);
        self.refresh_status(ErrorUpdate::Clear);
        Ok(summary)
    }

    /// Updates online/offline connectivity on the attached `TelegramDrive`.
    pub fn tg_set_online(&self, online: bool) -> Result<(), crate::proto::RemoteRpcError> {
        let drive = self.require_telegram_drive()?;
        drive.set_online(online);
        self.refresh_status(ErrorUpdate::Keep);
        let _ = self.cmd_tx.send(LoopCmd::Wake);
        Ok(())
    }

    /// Ensures the private `ARC Drive` channel exists or is discovered.
    pub fn tg_ensure_drive_channel(
        &self,
    ) -> Result<arke_remote::tg_ffi::DriveChannel, crate::proto::RemoteRpcError> {
        let drive = self.require_telegram_drive()?;
        drive
            .ensure_drive_channel()
            .map_err(|err| crate::proto::RemoteRpcError::from(&err))
    }

    /// Synchronizes SQLite Metadata Cache with Telegram Manifest / channel history.
    pub fn tg_sync(
        &self,
        now_ms: i64,
    ) -> Result<arke_remote::tg::SyncReport, crate::proto::RemoteRpcError> {
        let drive = self.require_telegram_drive()?;
        let res = drive
            .sync_at(now_ms)
            .map_err(|err| crate::proto::RemoteRpcError::from(&err));
        self.refresh_status(ErrorUpdate::Keep);
        res
    }

    /// Scans Drive Channel history into virtual `/Inbox`.
    pub fn tg_sync_inbox(&self, now_ms: i64) -> Result<usize, crate::proto::RemoteRpcError> {
        let drive = self.require_telegram_drive()?;
        drive
            .sync_inbox_at(now_ms)
            .map_err(|err| crate::proto::RemoteRpcError::from(&err))
    }

    /// Reconciles a missing Telegram message entry from SQLite.
    pub fn tg_reconcile_missing_message(
        &self,
        drive_path: &str,
        now_ms: i64,
    ) -> Result<bool, crate::proto::RemoteRpcError> {
        let drive = self.require_telegram_drive()?;
        drive
            .reconcile_missing_message_at(drive_path, now_ms)
            .map_err(|err| crate::proto::RemoteRpcError::from(&err))
    }

    /// Flushes dirty Manifest mutations if batch/throttle thresholds are met.
    pub fn tg_maybe_flush_manifest(
        &self,
        now_ms: i64,
    ) -> Result<Option<arke_remote::tg::ManifestFlushResult>, crate::proto::RemoteRpcError> {
        let drive = self.require_telegram_drive()?;
        drive
            .maybe_flush_manifest_at(now_ms)
            .map_err(|err| crate::proto::RemoteRpcError::from(&err))
    }

    /// Immediately commits and pins the local Manifest to Telegram.
    pub fn tg_flush_manifest_now(
        &self,
        now_ms: i64,
    ) -> Result<arke_remote::tg::ManifestFlushResult, crate::proto::RemoteRpcError> {
        let drive = self.require_telegram_drive()?;
        drive
            .flush_manifest_now_at(now_ms)
            .map_err(|err| crate::proto::RemoteRpcError::from(&err))
    }

    /// Fetches thumbnail bytes for `drive_path`.
    pub fn tg_thumbnail(
        &self,
        drive_path: &str,
    ) -> Result<Option<Vec<u8>>, crate::proto::RemoteRpcError> {
        let drive = self.require_telegram_drive()?;
        drive
            .thumbnail(drive_path)
            .map_err(|err| crate::proto::RemoteRpcError::from(&err))
    }

    /// Downloads `drive_path` into Content Cache up to `max` bytes and returns its local path.
    pub fn tg_fetch_to_cache(
        &self,
        drive_path: &str,
        max: u64,
    ) -> Result<String, crate::proto::RemoteRpcError> {
        let drive = self.require_telegram_drive()?;
        drive
            .fetch_to_cache(drive_path, max)
            .map(|p| p.display().to_string())
            .map_err(|err| crate::proto::RemoteRpcError::from(&err))
    }

    /// Creates a folder in metadata and triggers Manifest flush.
    pub fn tg_mkdir(
        &self,
        drive_path: &str,
        now_ms: i64,
    ) -> Result<(), crate::proto::RemoteRpcError> {
        let drive = self.require_telegram_drive()?;
        let res = drive
            .mkdir_at(drive_path, now_ms)
            .map_err(|err| crate::proto::RemoteRpcError::from(&err));
        self.refresh_status(ErrorUpdate::Keep);
        res
    }

    /// Renames or moves a file/folder subtree and triggers Manifest flush.
    pub fn tg_rename(
        &self,
        from_path: &str,
        to_path: &str,
        now_ms: i64,
    ) -> Result<(), crate::proto::RemoteRpcError> {
        let drive = self.require_telegram_drive()?;
        let res = drive
            .rename_at(from_path, to_path, now_ms)
            .map_err(|err| crate::proto::RemoteRpcError::from(&err));
        self.refresh_status(ErrorUpdate::Keep);
        res
    }

    /// Soft-deletes a path into virtual Trash and triggers Manifest flush.
    pub fn tg_move_to_trash(
        &self,
        drive_path: &str,
        now_ms: i64,
    ) -> Result<Vec<arke_remote::tg_store::TrashEntry>, crate::proto::RemoteRpcError> {
        let drive = self.require_telegram_drive()?;
        let res = drive
            .move_to_trash_at(drive_path, now_ms)
            .map_err(|err| crate::proto::RemoteRpcError::from(&err));
        self.refresh_status(ErrorUpdate::Keep);
        res
    }

    /// Restores a Trash entry and triggers Manifest flush.
    pub fn tg_restore_from_trash(
        &self,
        trash_id: &str,
        target_path_override: Option<&str>,
        now_ms: i64,
    ) -> Result<arke_remote::tg_store::DriveNode, crate::proto::RemoteRpcError> {
        let drive = self.require_telegram_drive()?;
        let res = drive
            .restore_from_trash_at(trash_id, target_path_override, now_ms)
            .map_err(|err| crate::proto::RemoteRpcError::from(&err));
        self.refresh_status(ErrorUpdate::Keep);
        res
    }

    /// Permanently deletes a single Trash entry (ref-counted Telegram deletion).
    pub fn tg_permanently_delete_trash_entry(
        &self,
        trash_id: &str,
        now_ms: i64,
    ) -> Result<Vec<i64>, crate::proto::RemoteRpcError> {
        let drive = self.require_telegram_drive()?;
        let res = drive
            .permanently_delete_trash_entry_at(trash_id, now_ms)
            .map_err(|err| crate::proto::RemoteRpcError::from(&err));
        self.refresh_status(ErrorUpdate::Keep);
        res
    }

    /// Empties virtual Trash (ref-counted Telegram deletion).
    pub fn tg_empty_trash(&self, now_ms: i64) -> Result<Vec<i64>, crate::proto::RemoteRpcError> {
        let drive = self.require_telegram_drive()?;
        let res = drive
            .empty_trash_at(now_ms)
            .map_err(|err| crate::proto::RemoteRpcError::from(&err));
        self.refresh_status(ErrorUpdate::Keep);
        res
    }

    /// Purges expired Trash entries older than `retention_ms`.
    pub fn tg_purge_expired_trash(
        &self,
        now_ms: i64,
        retention_ms: i64,
    ) -> Result<arke_remote::tg::TrashPurgeReport, crate::proto::RemoteRpcError> {
        let drive = self.require_telegram_drive()?;
        drive
            .purge_expired_trash_at(now_ms, retention_ms)
            .map_err(|err| crate::proto::RemoteRpcError::from(&err))
    }

    /// Permanently deletes an active path bypassing Trash.
    pub fn tg_permanent_delete(
        &self,
        drive_path: &str,
        now_ms: i64,
    ) -> Result<Vec<i64>, crate::proto::RemoteRpcError> {
        let drive = self.require_telegram_drive()?;
        let res = drive
            .permanent_delete_at(drive_path, now_ms)
            .map_err(|err| crate::proto::RemoteRpcError::from(&err));
        self.refresh_status(ErrorUpdate::Keep);
        res
    }

    /// Sets whether the UI currently owns an active foreground upload batch.
    pub fn tg_set_foreground_upload(
        &self,
        active: bool,
    ) -> Result<(), crate::proto::RemoteRpcError> {
        let drive = self.require_telegram_drive()?;
        drive.set_remote_foreground_upload(active);
        Ok(())
    }

    /// Signals cooperative cancellation for an active streamed `job_id` upload.
    pub fn tg_cancel_upload(&self, job_id: i64) -> Result<(), crate::proto::RemoteRpcError> {
        if let Some(flag) = self.active_upload_cancels.lock().get(&job_id) {
            flag.store(true, Ordering::Relaxed);
        }
        if let Some(drive) = self.telegram_drive() {
            let _ = drive.cancel_upload_job(job_id);
        }
        self.refresh_status(ErrorUpdate::Keep);
        Ok(())
    }

    /// Processes a single queued upload job immediately with live byte progress streaming.
    pub fn tg_process_upload_job(
        &self,
        job_id: i64,
        on_progress: &(dyn Fn(u64, u64) + Send + Sync),
    ) -> Result<arke_remote::tg::QueueStepOutcome, crate::proto::RemoteRpcError> {
        let drive = self.require_telegram_drive()?;
        let cancelled = Arc::new(AtomicBool::new(false));
        {
            self.active_upload_cancels
                .lock()
                .insert(job_id, Arc::clone(&cancelled));
        }
        let _guard = ActiveUploadCancelGuard {
            map: &self.active_upload_cancels,
            job_id,
        };
        let observer = SyncdUploadObserver {
            cancelled: &cancelled,
            on_progress,
        };
        let res = drive
            .process_upload_job_with_progress(job_id, Some(&observer))
            .map_err(|err| crate::proto::RemoteRpcError::from(&err));
        self.refresh_status(ErrorUpdate::Keep);
        res
    }

    /// Processes the next eligible job from the durable Upload Queue.
    pub fn tg_process_upload_queue_once(
        &self,
        now_ms: i64,
    ) -> Result<arke_remote::tg::QueueStepOutcome, crate::proto::RemoteRpcError> {
        let drive = self.require_telegram_drive()?;
        let res = drive
            .process_upload_queue_once_at(now_ms)
            .map_err(|err| crate::proto::RemoteRpcError::from(&err));
        self.refresh_status(ErrorUpdate::Keep);
        res
    }
}

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use parking_lot::Mutex;

    use super::*;
    use crate::proto::{ConnectionState, DaemonEvent};

    struct MockBackend {
        connection: Mutex<ConnectionState>,
        pending: AtomicU64,
        ticks: AtomicUsize,
        flushes: AtomicUsize,
        trash_sweeps: AtomicUsize,
        defer_sweeps: AtomicBool,
        fail_next: AtomicBool,
    }

    impl MockBackend {
        fn connected(pending: u64) -> Arc<Self> {
            Arc::new(Self {
                connection: Mutex::new(ConnectionState::Connected {
                    account_label: "@nehal".to_owned(),
                }),
                pending: AtomicU64::new(pending),
                ticks: AtomicUsize::new(0),
                flushes: AtomicUsize::new(0),
                trash_sweeps: AtomicUsize::new(0),
                defer_sweeps: AtomicBool::new(false),
                fail_next: AtomicBool::new(false),
            })
        }
    }

    impl SyncBackend for MockBackend {
        fn connection_state(&self) -> ConnectionState {
            self.connection.lock().clone()
        }

        fn pending_uploads(&self) -> u64 {
            self.pending.load(Ordering::SeqCst)
        }

        fn tick_sync(&self, paused: &AtomicBool) -> Result<TickOutcome, SyncError> {
            if paused.load(Ordering::SeqCst) {
                return Ok(TickOutcome::Idle);
            }
            self.ticks.fetch_add(1, Ordering::SeqCst);
            if self.fail_next.swap(false, Ordering::SeqCst) {
                return Err(SyncError::Backend("network unreachable".to_owned()));
            }
            let prev = self
                .pending
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1));
            if prev.is_ok() {
                Ok(TickOutcome::Progressed)
            } else {
                Ok(TickOutcome::Idle)
            }
        }

        fn flush_manifest(&self) -> Result<(), SyncError> {
            self.flushes.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn purge_expired_trash(&self) -> Result<TrashSweepOutcome, SyncError> {
            if self.defer_sweeps.load(Ordering::SeqCst) {
                return Ok(TrashSweepOutcome::Deferred);
            }
            self.trash_sweeps.fetch_add(1, Ordering::SeqCst);
            Ok(TrashSweepOutcome::Completed { purged: 0 })
        }
    }

    fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
        let start = Instant::now();
        while start.elapsed() < timeout {
            if pred() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        pred()
    }

    #[test]
    fn pause_halts_upload_queue_draining_and_resume_restarts_immediately() {
        let backend = MockBackend::connected(3);
        let daemon = SyncDaemon::start_paused(
            Arc::clone(&backend) as Arc<dyn SyncBackend>,
            Duration::from_millis(20),
        );

        assert!(daemon.status().paused);
        assert_eq!(daemon.status().pending_uploads, 3);
        std::thread::sleep(Duration::from_millis(80));
        assert_eq!(
            backend.ticks.load(Ordering::SeqCst),
            0,
            "paused daemon must not drain Upload Queue"
        );

        daemon.resume();
        assert!(!daemon.status().paused);
        assert!(
            wait_until(Duration::from_secs(2), || {
                daemon.status().pending_uploads == 0
            }),
            "resumed daemon should drain pending uploads"
        );

        let ticks_before_pause = backend.ticks.load(Ordering::SeqCst);
        daemon.pause();
        std::thread::sleep(Duration::from_millis(40));
        let settled_ticks = backend.ticks.load(Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(80));
        assert_eq!(
            backend.ticks.load(Ordering::SeqCst),
            settled_ticks,
            "re-pausing must halt ticks"
        );
        assert!(settled_ticks >= ticks_before_pause);

        daemon.shutdown(Duration::from_secs(1));
    }

    #[test]
    fn subscribers_receive_live_status_transitions_and_error_recovery() {
        let backend = MockBackend::connected(1);
        backend.fail_next.store(true, Ordering::SeqCst);
        let daemon = SyncDaemon::start_paused(
            Arc::clone(&backend) as Arc<dyn SyncBackend>,
            Duration::from_millis(25),
        );
        let rx = daemon.subscribe();

        daemon.resume();

        let mut saw_error = false;
        let mut saw_recovered = false;
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && !(saw_error && saw_recovered) {
            if let Ok(DaemonEvent::StatusChanged(status)) =
                rx.recv_timeout(Duration::from_millis(100))
            {
                if status.last_error.as_deref() == Some("network unreachable") {
                    saw_error = true;
                }
                if saw_error && status.last_error.is_none() && status.pending_uploads == 0 {
                    saw_recovered = true;
                }
            }
        }
        assert!(saw_error, "subscriber should observe transient sync error");
        assert!(
            saw_recovered,
            "subscriber should observe error clearing after recovery"
        );

        daemon.shutdown(Duration::from_secs(1));
    }

    #[test]
    fn shutdown_flushes_manifest_once_and_notifies_subscribers() {
        let backend = MockBackend::connected(0);
        let daemon = SyncDaemon::start(
            Arc::clone(&backend) as Arc<dyn SyncBackend>,
            Duration::from_millis(50),
        );
        let rx = daemon.subscribe();

        daemon.shutdown(Duration::from_secs(2));
        daemon.shutdown(Duration::from_secs(1));

        assert_eq!(
            backend.flushes.load(Ordering::SeqCst),
            1,
            "graceful shutdown must flush Manifest exactly once"
        );

        let mut saw_shutdown = false;
        while let Ok(ev) = rx.recv_timeout(Duration::from_millis(200)) {
            if ev == DaemonEvent::ShuttingDown {
                saw_shutdown = true;
                break;
            }
        }
        assert!(saw_shutdown, "subscribers must receive ShuttingDown event");
    }

    #[test]
    fn trash_retention_sweep_runs_on_startup_and_periodically_unless_paused() {
        let backend = MockBackend::connected(0);
        let daemon = SyncDaemon::start_with_intervals(
            Arc::clone(&backend) as Arc<dyn SyncBackend>,
            Duration::from_millis(15),
            Duration::from_millis(50),
            false,
        );

        assert!(
            wait_until(Duration::from_secs(2), || {
                backend.trash_sweeps.load(Ordering::SeqCst) >= 2
            }),
            "daemon must run Trash sweep on startup and again after interval"
        );

        daemon.pause();
        std::thread::sleep(Duration::from_millis(30));
        let paused_count = backend.trash_sweeps.load(Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(120));
        assert_eq!(
            backend.trash_sweeps.load(Ordering::SeqCst),
            paused_count,
            "paused daemon must not run periodic Trash sweeps"
        );

        daemon.shutdown(Duration::from_secs(1));
    }

    #[test]
    fn deferred_startup_trash_sweep_retries_immediately_once_ready() {
        let backend = MockBackend::connected(0);
        backend.defer_sweeps.store(true, Ordering::SeqCst);
        let daemon = SyncDaemon::start_with_intervals(
            Arc::clone(&backend) as Arc<dyn SyncBackend>,
            Duration::from_millis(15),
            TRASH_SWEEP_INTERVAL,
            false,
        );

        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(backend.trash_sweeps.load(Ordering::SeqCst), 0);

        // Once session becomes ready, startup sweep must run on the next tick (not wait 24h).
        backend.defer_sweeps.store(false, Ordering::SeqCst);
        assert!(
            wait_until(Duration::from_secs(2), || {
                backend.trash_sweeps.load(Ordering::SeqCst) == 1
            }),
            "deferred startup Trash sweep must run as soon as session is ready"
        );

        daemon.shutdown(Duration::from_secs(1));
    }

    #[test]
    fn daemon_drives_attached_writeback_coordinator_and_records_oversized_errors() {
        use crate::writeback::{WritebackConfig, WritebackCoordinator, WritebackSink};

        struct SmallLimitSink;
        impl WritebackSink for SmallLimitSink {
            fn max_file_size(&self) -> u64 {
                16
            }
            fn is_premium(&self) -> bool {
                false
            }
            fn current_remote_sha256(&self, _drive_path: &str) -> Result<Option<String>, String> {
                Ok(None)
            }
            fn link_dedup_if_available(
                &self,
                _drive_path: &str,
                _local_path: &std::path::Path,
                _sha256: &str,
                _size: u64,
                _mtime_ms: i64,
            ) -> Result<Option<i64>, String> {
                Ok(None)
            }
            fn enqueue_upload(
                &self,
                _local_path: &std::path::Path,
                _target_drive_path: &str,
                _is_live_edit: bool,
                _keep_both: bool,
            ) -> Result<(), String> {
                Ok(())
            }
        }

        let tmp = tempfile::tempdir().expect("tempdir");
        let staged = tmp.path().join("too_big.bin");
        std::fs::write(&staged, vec![1u8; 64]).expect("write");

        let backend = MockBackend::connected(0);
        let daemon = SyncDaemon::start(
            Arc::clone(&backend) as Arc<dyn SyncBackend>,
            Duration::from_millis(25),
        );
        let daemon_for_err = Arc::clone(&daemon);
        let wb = Arc::new(WritebackCoordinator::new(
            Arc::new(SmallLimitSink),
            WritebackConfig {
                debounce: Duration::from_millis(20),
                pc_name: "TEST-PC".to_owned(),
            },
            Arc::new(|_| true),
            Arc::new(move |entry| {
                let _ = daemon_for_err.record_error(entry);
            }),
        ));
        daemon.attach_writeback_coordinator(Arc::clone(&wb));
        wb.record_modified_at("/Big/too_big.bin", &staged, None, Instant::now());
        daemon.wake();

        assert!(
            wait_until(Duration::from_secs(2), || {
                daemon
                    .error_logs()
                    .iter()
                    .any(|e| e.category == ErrorCategory::FileTooLarge)
            }),
            "daemon loop must flush debounced writeback and surface FileTooLarge in Error Logs"
        );

        daemon.shutdown(Duration::from_secs(1));
    }

    #[test]
    fn transfer_meter_tracks_active_count_and_decays_upload_download_rates() {
        let meter = Arc::new(TransferMeter::new());
        let t0 = Instant::now();
        let guard = meter.begin_transfer();
        meter.record_upload_bytes_at(3_000_000, t0);
        meter.record_download_bytes_at(1_500_000, t0 + Duration::from_secs(1));

        let mid = meter.snapshot_at(t0 + Duration::from_secs(1));
        assert_eq!(mid.active_transfers, 1);
        assert_eq!(mid.upload_bytes_per_sec, 1_000_000);
        assert_eq!(mid.download_bytes_per_sec, 500_000);

        drop(guard);
        let decayed = meter.snapshot_at(t0 + Duration::from_secs(5));
        assert_eq!(decayed.active_transfers, 0);
        assert_eq!(decayed.upload_bytes_per_sec, 0);
        assert_eq!(decayed.download_bytes_per_sec, 0);
    }
}
