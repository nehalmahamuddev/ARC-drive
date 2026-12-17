//! Selective local folder two-way synchronization (`Computers/<PC-Name>/<Folder>` or custom
//! ARC Drive remote path).
//!
//! Features:
//! - 2–3s local debounce + Windows file-unlock check (`share_mode(0)`)
//! - Live filesystem watching (`notify`) + periodic reconciliation
//! - SHA-256 deduplication before network upload (ADR-0005)
//! - 30-day virtual `Trash` soft-delete on local delete
//! - Safe remote deletion propagation that preserves locally modified files via conflict naming
//! - Offline dual-edit conflict preservation (`<name> (conflict <PC-Name> <date>).<ext>`)
//! - Built-in temp/lock/OS ignore rules + `.arkeignore` + Settings exclusions
//! - ADR-0003 size-limit guard logged to the daemon Error Log

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arke_remote::tg::TelegramDrive;
use arke_remote::tg_ffi::AuthState;
use arke_remote::tg_store::{CollisionPolicy, EnqueueUpload, hash_file};
use notify::{Event as NotifyEvent, RecommendedWatcher, RecursiveMode, Watcher as _};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::guard::{GuardCheck, SafetyGuard, SystemVolumeProbe, VolumePresenceProbe};
use crate::ignore::{
    IgnoreMatcher, local_paths_overlap, normalize_local_path_key, remote_paths_overlap,
    resolve_remote_folder_path,
};
use crate::proto::{
    ErrorCategory, ErrorLogEntry, GuardScope, MassDeleteDecision, PendingDeleteDirection,
    RootPauseReason, SyncFolderConfig,
};
use crate::writeback::{
    DEFAULT_WRITEBACK_DEBOUNCE, ErrorLogReporter, UnlockChecker, conflict_copy_path,
    default_pc_name, format_utc_date_yyyy_mm_dd, is_file_unlocked, validate_writeback_size,
};

/// Monotonic counter used to name unique atomic download temp files (ignored via `*.tmp`).
static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Typed error returned when validating or updating selective local folder sync configuration.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum FolderSyncError {
    /// Local path is empty, not absolute, or overlaps the mounted virtual drive / another folder.
    #[error("{0}")]
    InvalidConfig(String),
    /// Backend or local filesystem error during synchronization.
    #[error("{0}")]
    SyncFailed(String),
}

/// One active remote file or folder observed beneath a synced folder's ARC Drive remote root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteItem {
    /// Canonical ARC Drive path (e.g. `"/Computers/MY-PC/Projects/spec.md"`).
    pub drive_path: String,
    /// `true` for folders, `false` for files.
    pub is_folder: bool,
    /// File size in bytes (`0` for folders).
    pub size: u64,
    /// Remote modification timestamp in Unix epoch milliseconds.
    pub modified_at_ms: i64,
    /// Synced SHA-256 hex digest for files, if present.
    pub sha256: Option<String>,
    /// Underlying `Drive Channel` message ID (`Some(0)` for 0-byte or placeholder entries).
    pub telegram_message_id: Option<i64>,
}

/// Summary counters returned by a single synchronization pass across all enabled local folders.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FolderSyncReport {
    /// Files linked via SHA-256 deduplication without uploading bytes to Telegram.
    pub deduplicated: usize,
    /// Files enqueued into the durable `Upload Queue`.
    pub uploaded: usize,
    /// Remote files downloaded locally.
    pub downloaded: usize,
    /// Remote items renamed/moved in place.
    pub renamed: usize,
    /// Remote items moved to 30-day virtual `Trash` after local deletion.
    pub trashed_remote: usize,
    /// Unmodified local files removed after remote deletion.
    pub deleted_local: usize,
    /// Offline conflicts preserved via conflict copy naming.
    pub conflicts: usize,
    /// Oversized files skipped per ADR-0003 and recorded in the Error Log.
    pub skipped_too_large: usize,
    /// Local files deferred because they are still debouncing or locked by an editor.
    pub deferred: usize,
}

/// Configuration options for [`LocalFolderSyncManager`].
#[derive(Clone, Debug)]
pub struct FolderSyncOptions {
    /// Quiet period after a local change before syncing (default 2.5s).
    pub debounce: Duration,
    /// Local computer name embedded in default remote paths and conflict filenames.
    pub pc_name: String,
    /// Optional path to persist folder sync baselines across daemon restarts.
    pub state_path: Option<PathBuf>,
    /// Optional path to persist configured folders & Settings exclusion patterns.
    pub config_path: Option<PathBuf>,
    /// Whether to attach OS filesystem watchers (`notify`) to enabled folders.
    pub watch_fs: bool,
}

impl Default for FolderSyncOptions {
    fn default() -> Self {
        Self {
            debounce: DEFAULT_WRITEBACK_DEBOUNCE,
            pc_name: default_pc_name(),
            state_path: None,
            config_path: None,
            watch_fs: true,
        }
    }
}

/// Backend seam used by [`LocalFolderSyncManager`] to interact with ARC Drive (`Metadata Cache`,
/// `Upload Queue`, `Content Cache`, and `Drive Channel`).
pub trait FolderSyncBackend: Send + Sync + 'static {
    /// Maximum allowed single-file upload size in bytes (ADR-0003).
    fn max_file_size(&self) -> u64;

    /// Whether the signed-in account has Telegram Premium upload limits.
    fn is_premium(&self) -> bool;

    /// Returns `true` when remote downloads from Telegram can proceed (online and `Ready`).
    fn is_remote_ready(&self) -> bool;

    /// Lists all active descendant files and folders beneath `remote_root`.
    fn list_remote_subtree(&self, remote_root: &str) -> Result<Vec<RemoteItem>, String>;

    /// Ensures `drive_path` exists as a folder in `Metadata Cache`.
    fn ensure_remote_folder(&self, drive_path: &str) -> Result<(), String>;

    /// Attempts to link `drive_path` to an existing SHA-256 `File Reference` without uploading.
    fn link_dedup_if_available(
        &self,
        drive_path: &str,
        local_path: &Path,
        sha256: &str,
        size: u64,
        mtime_ms: i64,
    ) -> Result<Option<i64>, String>;

    /// Enqueues a durable upload snapshot of `local_path` targeting `target_drive_path`.
    fn enqueue_upload(
        &self,
        local_path: &Path,
        target_drive_path: &str,
        is_live_edit: bool,
        keep_both: bool,
    ) -> Result<(), String>;

    /// Renames or moves a remote item in place in `Metadata Cache`.
    fn rename_remote(&self, from_drive_path: &str, to_drive_path: &str) -> Result<(), String>;

    /// Moves a remote file or folder into 30-day virtual `Trash` (never permanent delete).
    fn move_remote_to_trash(&self, drive_path: &str) -> Result<(), String>;

    /// Restores the most recent virtual `Trash` entry whose original path matches `drive_path`
    /// (used when rejecting a guarded mass-delete burst).
    fn restore_remote_from_trash(&self, _drive_path: &str) -> Result<bool, String> {
        Ok(false)
    }

    /// Downloads `drive_path` into `dest_local_path` (served from `Content Cache` or Telegram).
    fn download_remote_file(&self, drive_path: &str, dest_local_path: &Path) -> Result<(), String>;
}

/// Production [`FolderSyncBackend`] backed by a live [`TelegramDrive`].
pub struct TelegramFolderSyncBackend {
    drive: Arc<TelegramDrive>,
    meter: Option<Arc<crate::daemon::TransferMeter>>,
}

impl TelegramFolderSyncBackend {
    /// Wraps `drive` as a selective folder sync backend.
    pub fn new(drive: Arc<TelegramDrive>) -> Self {
        Self { drive, meter: None }
    }

    /// Attaches a shared [`crate::daemon::TransferMeter`] so remote-to-local sync downloads report
    /// live download speed to the daemon status tile.
    #[must_use]
    pub fn with_transfer_meter(mut self, meter: Arc<crate::daemon::TransferMeter>) -> Self {
        self.meter = Some(meter);
        self
    }
}

impl FolderSyncBackend for TelegramFolderSyncBackend {
    fn max_file_size(&self) -> u64 {
        self.drive.max_file_size()
    }

    fn is_premium(&self) -> bool {
        self.drive.is_premium()
    }

    fn is_remote_ready(&self) -> bool {
        self.drive.is_online() && self.drive.auth_state() == AuthState::Ready
    }

    fn list_remote_subtree(&self, remote_root: &str) -> Result<Vec<RemoteItem>, String> {
        let nodes = self
            .drive
            .list_subtree(remote_root)
            .map_err(|err| err.to_string())?;
        Ok(nodes
            .into_iter()
            .map(|n| RemoteItem {
                drive_path: n.path,
                is_folder: n.is_folder,
                size: n.size,
                modified_at_ms: n.modified_at,
                sha256: n.sha256,
                telegram_message_id: n.telegram_message_id,
            })
            .collect())
    }

    fn ensure_remote_folder(&self, drive_path: &str) -> Result<(), String> {
        self.drive
            .vfs_mkdir(drive_path)
            .map(|_| ())
            .map_err(|err| err.to_string())
    }

    fn link_dedup_if_available(
        &self,
        drive_path: &str,
        local_path: &Path,
        sha256: &str,
        size: u64,
        mtime_ms: i64,
    ) -> Result<Option<i64>, String> {
        self.drive
            .vfs_link_dedup_file(drive_path, local_path, sha256, size, mtime_ms)
            .map_err(|err| err.to_string())
    }

    fn enqueue_upload(
        &self,
        local_path: &Path,
        target_drive_path: &str,
        is_live_edit: bool,
        keep_both: bool,
    ) -> Result<(), String> {
        let snapshot = self
            .drive
            .vfs_stage_upload_snapshot(local_path)
            .map_err(|err| err.to_string())?;
        let policy = if keep_both {
            CollisionPolicy::KeepBoth
        } else {
            CollisionPolicy::Replace
        };
        let res = self.drive.enqueue_upload(EnqueueUpload {
            local_source_path: snapshot.clone(),
            target_drive_path: target_drive_path.to_owned(),
            collision_policy: policy,
            is_live_edit,
        });
        if let Err(err) = res {
            let _ = fs::remove_file(snapshot);
            return Err(err.to_string());
        }
        Ok(())
    }

    fn rename_remote(&self, from_drive_path: &str, to_drive_path: &str) -> Result<(), String> {
        self.drive
            .vfs_rename(from_drive_path, to_drive_path)
            .map_err(|err| err.to_string())
    }

    fn move_remote_to_trash(&self, drive_path: &str) -> Result<(), String> {
        self.drive
            .vfs_move_to_trash(drive_path)
            .map(|_| ())
            .map_err(|err| err.to_string())
    }

    fn restore_remote_from_trash(&self, drive_path: &str) -> Result<bool, String> {
        self.drive
            .vfs_restore_from_trash_by_path(drive_path)
            .map(|count| count > 0)
            .map_err(|err| err.to_string())
    }

    fn download_remote_file(&self, drive_path: &str, dest_local_path: &Path) -> Result<(), String> {
        let already_cached = self.drive.is_file_cached(drive_path);
        let _active = (!already_cached)
            .then(|| {
                self.meter
                    .as_ref()
                    .map(crate::daemon::TransferMeter::begin_transfer)
            })
            .flatten();
        let cached = self
            .drive
            .fetch_to_cache(drive_path, u64::MAX)
            .map_err(|err| err.to_string())?;
        if !already_cached
            && let Some(meter) = &self.meter
            && let Ok(meta) = fs::metadata(&cached)
        {
            meter.record_download_bytes(meta.len());
        }
        atomic_copy_to_local(&cached, dest_local_path).map_err(|err| err.to_string())
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedConfig {
    folders: Vec<SyncFolderConfig>,
    exclude_patterns: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BaselineEntry {
    is_folder: bool,
    sha256: Option<String>,
    pending_upload_sha: Option<String>,
    size: u64,
    local_mtime_ms: i64,
    remote_mtime_ms: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedState {
    /// Keyed by canonical remote root -> relative POSIX path -> last-synced baseline.
    folders: BTreeMap<String, BTreeMap<String, BaselineEntry>>,
}

/// Callback invoked by live filesystem watchers so the daemon wakes immediately when local
/// files change instead of waiting for the idle sync tick.
pub type WakeCallback = Arc<dyn Fn() + Send + Sync>;

#[derive(Clone, Copy)]
struct SyncTickContext {
    now: Instant,
    epoch_ms: i64,
    remote_allowed: bool,
}

#[derive(Clone, Copy)]
struct FileTarget<'a> {
    rel: &'a str,
    abs_path: &'a Path,
    drive_path: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LocalStat {
    is_folder: bool,
    size: u64,
    mtime_ms: i64,
}

struct FolderRuntime {
    config: SyncFolderConfig,
    local_root: PathBuf,
    baseline: BTreeMap<String, BaselineEntry>,
    last_observed: BTreeMap<String, LocalStat>,
    pending_local: BTreeMap<String, Instant>,
    logged_oversized: BTreeMap<String, (u64, i64)>,
    in_transition: bool,
    watcher: Option<RecommendedWatcher>,
    watch_rx: Option<flume::Receiver<(String, Instant)>>,
}

struct ManagerState {
    folders: Vec<FolderRuntime>,
    exclude_patterns: Vec<String>,
    mounted_virtual_drive: Option<String>,
    persisted_baselines: PersistedState,
    wake_callback: Option<WakeCallback>,
}

/// Manages selective local folder two-way synchronization for `arke-syncd`.
pub struct LocalFolderSyncManager {
    backend: Arc<dyn FolderSyncBackend>,
    options: FolderSyncOptions,
    unlock_checker: UnlockChecker,
    error_reporter: ErrorLogReporter,
    safety_guard: Mutex<Arc<SafetyGuard>>,
    volume_probe: Mutex<Arc<dyn VolumePresenceProbe>>,
    state: Mutex<ManagerState>,
}

impl LocalFolderSyncManager {
    /// Creates a new [`LocalFolderSyncManager`] with explicit options, unlock checker, and error
    /// reporter. Automatically reloads persisted baselines and folder config if paths exist.
    pub fn new(
        backend: Arc<dyn FolderSyncBackend>,
        options: FolderSyncOptions,
        unlock_checker: UnlockChecker,
        error_reporter: ErrorLogReporter,
    ) -> Self {
        let persisted_baselines = options
            .state_path
            .as_deref()
            .and_then(load_json_file::<PersistedState>)
            .unwrap_or_default();
        let persisted_config = options
            .config_path
            .as_deref()
            .and_then(load_json_file::<PersistedConfig>)
            .unwrap_or_default();
        let default_guard = SafetyGuard::with_defaults(Some(Arc::clone(&error_reporter)));

        let mgr = Self {
            backend,
            options,
            unlock_checker,
            error_reporter,
            safety_guard: Mutex::new(default_guard),
            volume_probe: Mutex::new(Arc::new(SystemVolumeProbe)),
            state: Mutex::new(ManagerState {
                folders: Vec::new(),
                exclude_patterns: Vec::new(),
                mounted_virtual_drive: None,
                persisted_baselines,
                wake_callback: None,
            }),
        };

        if (!persisted_config.folders.is_empty() || !persisted_config.exclude_patterns.is_empty())
            && let Err(err) =
                mgr.set_config(persisted_config.folders, persisted_config.exclude_patterns)
        {
            log::warn!("arke-syncd failed to restore persisted sync folders: {err}");
        }
        mgr
    }

    /// Creates a manager with default 2.5s debounce and OS file-unlock checks.
    pub fn with_defaults(
        backend: Arc<dyn FolderSyncBackend>,
        state_path: Option<PathBuf>,
        config_path: Option<PathBuf>,
        error_reporter: ErrorLogReporter,
    ) -> Self {
        Self::new(
            backend,
            FolderSyncOptions {
                state_path,
                config_path,
                ..FolderSyncOptions::default()
            },
            Arc::new(is_file_unlocked),
            error_reporter,
        )
    }

    /// Installs a shared [`SafetyGuard`] used to coordinate unmount, drive-disconnect, and
    /// mass-delete alerts with `SyncDaemon`.
    pub fn set_safety_guard(&self, guard: Arc<SafetyGuard>) {
        *self.safety_guard.lock() = guard;
    }

    /// Returns the active [`SafetyGuard`] attached to this folder sync manager.
    pub fn safety_guard(&self) -> Arc<SafetyGuard> {
        Arc::clone(&self.safety_guard.lock())
    }

    /// Installs a custom [`VolumePresenceProbe`] (primarily for deterministic external-drive
    /// disconnect/reconnect tests).
    pub fn set_volume_probe(&self, probe: Arc<dyn VolumePresenceProbe>) {
        *self.volume_probe.lock() = probe;
    }

    /// Registers a wake callback invoked immediately by live filesystem watchers so the daemon
    /// switches to fast debounce polling right away instead of waiting for an idle tick.
    pub fn set_wake_callback(&self, wake: WakeCallback) {
        let mut guard = self.state.lock();
        guard.wake_callback = Some(Arc::clone(&wake));
        if self.options.watch_fs {
            for rt in &mut guard.folders {
                let is_smart = rt.config.smart_synced
                    || crate::smart_sync::is_path_directory_link(&rt.local_root);
                if rt.config.enabled && !is_smart && !rt.in_transition && rt.local_root.is_dir() {
                    let (watcher, watch_rx) =
                        start_folder_watcher(&rt.local_root, Some(Arc::clone(&wake)));
                    rt.watcher = watcher;
                    rt.watch_rx = watch_rx;
                }
            }
        }
        drop(guard);
    }

    /// Updates the currently mounted virtual drive root (e.g. `Some("A:\\")`) so overlapping
    /// local sync folders inside the virtual drive are rejected.
    pub fn set_mounted_virtual_drive(&self, mounted_root: Option<String>) {
        self.state.lock().mounted_virtual_drive = mounted_root;
    }

    /// Validates and replaces the active set of selective sync folders and global Settings
    /// Replaces the configured selective local sync folders and global Settings exclusion patterns.
    pub fn set_config(
        &self,
        folders: Vec<SyncFolderConfig>,
        exclude_patterns: Vec<String>,
    ) -> Result<(), FolderSyncError> {
        let mut guard = self.state.lock();
        let (active_scopes, persisted_cfg, state_snapshot) =
            self.apply_config_locked(&mut guard, folders, exclude_patterns)?;
        drop(guard);
        self.finish_config_update(&active_scopes, &persisted_cfg, &state_snapshot);
        Ok(())
    }

    /// Atomically registers an unsynced local folder under `self.state.lock()`, preventing
    /// lost-update races and disambiguating colliding default `/Computers/<PC-Name>/<Folder>`
    /// remote paths when `custom_remote` is `None`.
    pub fn register_folder(
        &self,
        local_path: &str,
        custom_remote: Option<&str>,
    ) -> Result<SyncFolderConfig, FolderSyncError> {
        let trimmed = local_path.trim();
        let path = Path::new(trimmed);
        if trimmed.is_empty() || !path.is_absolute() || !path.is_dir() {
            return Err(FolderSyncError::InvalidConfig(format!(
                "cannot sync '{local_path}': path must be an existing absolute local folder"
            )));
        }
        if path.parent().is_none() {
            return Err(FolderSyncError::InvalidConfig(format!(
                "cannot sync drive root '{local_path}'; select a folder inside the drive"
            )));
        }

        let target_key = normalize_local_path_key(trimmed);
        let mut guard = self.state.lock();
        let mut folders: Vec<SyncFolderConfig> =
            guard.folders.iter().map(|rt| rt.config.clone()).collect();
        let exclude_patterns = guard.exclude_patterns.clone();

        if let Some(existing) = folders
            .iter_mut()
            .find(|f| normalize_local_path_key(&f.local_path) == target_key)
        {
            if existing.enabled {
                return Ok(existing.clone());
            }
            existing.enabled = true;
            let result = existing.clone();
            let (active_scopes, persisted_cfg, state_snapshot) =
                self.apply_config_locked(&mut guard, folders, exclude_patterns)?;
            drop(guard);
            self.finish_config_update(&active_scopes, &persisted_cfg, &state_snapshot);
            return Ok(result);
        }

        let base_remote = resolve_remote_folder_path(path, custom_remote, &self.options.pc_name)
            .map_err(|err| FolderSyncError::InvalidConfig(err.to_string()))?;
        let remote_path = if custom_remote.map(str::trim).is_some_and(|s| !s.is_empty()) {
            base_remote
        } else {
            disambiguate_remote_path(&base_remote, &folders)
        };
        let added = SyncFolderConfig {
            local_path: trimmed.to_owned(),
            remote_path,
            enabled: true,
            smart_synced: false,
        };
        folders.push(added.clone());
        let (active_scopes, persisted_cfg, state_snapshot) =
            self.apply_config_locked(&mut guard, folders, exclude_patterns)?;
        drop(guard);
        self.finish_config_update(&active_scopes, &persisted_cfg, &state_snapshot);
        Ok(added)
    }

    fn apply_config_locked(
        &self,
        guard: &mut ManagerState,
        folders: Vec<SyncFolderConfig>,
        exclude_patterns: Vec<String>,
    ) -> Result<(Vec<GuardScope>, PersistedConfig, PersistedState), FolderSyncError> {
        let mut validated = validate_and_normalize_folders(
            &folders,
            &self.options.pc_name,
            guard.mounted_virtual_drive.as_deref(),
        )?;
        // Preserve live `smart_synced` status from existing runtimes even if a folder resides on a
        // temporarily disconnected volume when Settings pushes a config update.
        let previously_smart: BTreeSet<String> = guard
            .folders
            .iter()
            .filter(|rt| rt.config.smart_synced)
            .map(|rt| normalize_local_path_key(&rt.config.local_path))
            .collect();
        for cfg in &mut validated {
            if previously_smart.contains(&normalize_local_path_key(&cfg.local_path)) {
                cfg.smart_synced = true;
            }
        }

        // Snapshot existing live baselines back into `persisted_baselines` keyed by `(local, remote)`
        // and prune any folders that were removed so remapping a different local folder to the same
        // remote path never inherits stale baselines.
        let active_keys: BTreeSet<String> = validated.iter().map(folder_baseline_key).collect();
        for rt in &guard.folders {
            let key = folder_baseline_key(&rt.config);
            if active_keys.contains(&key) {
                guard
                    .persisted_baselines
                    .folders
                    .insert(key, rt.baseline.clone());
            }
        }
        guard
            .persisted_baselines
            .folders
            .retain(|k, _| active_keys.contains(k));

        let wake_cb = guard.wake_callback.clone();
        let mut new_runtimes = Vec::with_capacity(validated.len());
        for cfg in &validated {
            let key = folder_baseline_key(cfg);
            let baseline = guard
                .persisted_baselines
                .folders
                .get(&key)
                .cloned()
                .unwrap_or_default();
            let local_root = PathBuf::from(&cfg.local_path);
            let is_smart =
                cfg.smart_synced || crate::smart_sync::is_path_directory_link(&local_root);
            let (watcher, watch_rx) =
                if self.options.watch_fs && cfg.enabled && !is_smart && local_root.is_dir() {
                    start_folder_watcher(&local_root, wake_cb.clone())
                } else {
                    (None, None)
                };
            new_runtimes.push(FolderRuntime {
                config: cfg.clone(),
                local_root,
                baseline,
                last_observed: BTreeMap::new(),
                pending_local: BTreeMap::new(),
                logged_oversized: BTreeMap::new(),
                in_transition: false,
                watcher,
                watch_rx,
            });
        }

        guard.folders = new_runtimes;
        guard.exclude_patterns.clone_from(&exclude_patterns);
        let state_snapshot = guard.persisted_baselines.clone();
        let active_scopes: Vec<GuardScope> = validated.iter().map(folder_scope).collect();
        let persisted_cfg = PersistedConfig {
            folders: validated,
            exclude_patterns,
        };
        Ok((active_scopes, persisted_cfg, state_snapshot))
    }

    fn finish_config_update(
        &self,
        active_scopes: &[GuardScope],
        persisted_cfg: &PersistedConfig,
        state_snapshot: &PersistedState,
    ) {
        self.safety_guard()
            .prune_removed_local_scopes(active_scopes);

        if let Some(path) = self.options.config_path.as_deref()
            && let Err(err) = save_json_atomic(path, persisted_cfg)
        {
            log::warn!("arke-syncd failed to persist sync folder config: {err}");
        }
        if let Some(path) = self.options.state_path.as_deref()
            && let Err(err) = save_json_atomic(path, state_snapshot)
        {
            log::warn!("arke-syncd failed to persist pruned folder sync state: {err}");
        }
    }

    /// Returns the currently configured sync folders and global Settings exclusion patterns.
    pub fn config(&self) -> (Vec<SyncFolderConfig>, Vec<String>) {
        let guard = self.state.lock();
        let folders = guard.folders.iter().map(|rt| rt.config.clone()).collect();
        let patterns = guard.exclude_patterns.clone();
        drop(guard);
        (folders, patterns)
    }

    /// Returns local paths of all currently Smart-Synced connected folders.
    pub fn smart_synced_folder_paths(&self) -> Vec<String> {
        let guard = self.state.lock();
        let paths = guard
            .folders
            .iter()
            .filter(|rt| rt.config.smart_synced)
            .map(|rt| rt.config.local_path.clone())
            .collect();
        drop(guard);
        paths
    }

    /// Marks `local_path` as undergoing a Smart Sync transition and drops its OS watcher so
    /// neither Windows directory handles nor background `sync_once` ticks race with the atomic
    /// folder-to-link swap.
    pub fn begin_smart_sync_transition(&self, local_path: &str) {
        let target_key = normalize_local_path_key(local_path);
        let mut guard = self.state.lock();
        for rt in &mut guard.folders {
            if normalize_local_path_key(&rt.config.local_path) == target_key {
                rt.in_transition = true;
                rt.watcher = None;
                rt.watch_rx = None;
            }
        }
        drop(guard);
    }

    /// Finishes a Smart Sync transition for `local_path`, clearing `in_transition`, updating
    /// `smart_synced`, adjusting live watchers, and persisting the updated folder configuration.
    pub fn finish_smart_sync_transition(&self, local_path: &str, smart_synced: bool) {
        let target_key = normalize_local_path_key(local_path);
        let persisted_cfg = {
            let mut guard = self.state.lock();
            let wake_cb = guard.wake_callback.clone();
            let mut matched = false;
            for rt in &mut guard.folders {
                if normalize_local_path_key(&rt.config.local_path) == target_key {
                    matched = true;
                    rt.in_transition = false;
                    rt.config.smart_synced = smart_synced;
                    if smart_synced {
                        rt.pending_local.clear();
                        rt.watcher = None;
                        rt.watch_rx = None;
                    } else if self.options.watch_fs
                        && rt.config.enabled
                        && rt.watcher.is_none()
                        && rt.local_root.is_dir()
                    {
                        let (watcher, watch_rx) =
                            start_folder_watcher(&rt.local_root, wake_cb.clone());
                        rt.watcher = watcher;
                        rt.watch_rx = watch_rx;
                    }
                }
            }
            if !matched {
                return;
            }
            PersistedConfig {
                folders: guard.folders.iter().map(|rt| rt.config.clone()).collect(),
                exclude_patterns: guard.exclude_patterns.clone(),
            }
        };

        if let Some(path) = self.options.config_path.as_deref()
            && let Err(err) = save_json_atomic(path, &persisted_cfg)
        {
            log::warn!("arke-syncd failed to persist Smart Sync folder state: {err}");
        }
    }

    /// Returns the local computer name used when computing `/Computers/<PC-Name>/<Folder>`.
    pub fn pc_name(&self) -> &str {
        &self.options.pc_name
    }

    /// Returns `true` when at least one local change is waiting for debounce or file unlock.
    pub fn has_pending_local(&self) -> bool {
        let guard = self.state.lock();
        let pending = guard.folders.iter().any(|rt| {
            rt.config.enabled
                && (!rt.pending_local.is_empty()
                    || rt.watch_rx.as_ref().is_some_and(|rx| !rx.is_empty()))
        });
        drop(guard);
        pending
    }

    /// Returns `true` when `local_path` (or any descendant beneath it) currently has a pending
    /// debounced or deferred local edit inside a configured sync folder.
    pub fn has_pending_local_under(&self, local_path: &str) -> bool {
        let target_key = normalize_local_path_key(local_path);
        if target_key.is_empty() {
            return false;
        }
        let target_prefix = if target_key.ends_with('/') {
            target_key.clone()
        } else {
            format!("{target_key}/")
        };
        let guard = self.state.lock();
        let matched = guard.folders.iter().any(|rt| {
            if !rt.config.enabled {
                return false;
            }
            let root = Path::new(&rt.config.local_path);
            rt.pending_local.keys().any(|rel| {
                let candidate = normalize_local_path_key(&root.join(rel).display().to_string());
                candidate == target_key || candidate.starts_with(&target_prefix)
            })
        });
        drop(guard);
        matched
    }

    /// Returns `true` when `candidate_path` inside `folder_root` is ignored by built-in rules,
    /// `.arkeignore`, or global Settings exclusion patterns (case-insensitive prefix stripping on
    /// Windows).
    pub fn is_path_ignored(&self, folder_root: &str, candidate_path: &str, is_dir: bool) -> bool {
        let excludes = {
            let guard = self.state.lock();
            guard.exclude_patterns.clone()
        };
        let root_key = normalize_local_path_key(folder_root);
        let cand_key = normalize_local_path_key(candidate_path);
        if root_key.is_empty() || cand_key == root_key {
            return false;
        }
        let prefix = if root_key.ends_with('/') {
            root_key
        } else {
            format!("{root_key}/")
        };
        let Some(rel) = cand_key.strip_prefix(&prefix) else {
            return false;
        };
        let rel_trimmed = rel.trim_matches('/');
        if rel_trimmed.is_empty() {
            return false;
        }
        let matcher = IgnoreMatcher::for_folder(Path::new(folder_root), &excludes);
        matcher.is_ignored(rel_trimmed, is_dir)
    }

    /// Executes one two-way synchronization pass across all enabled local folders using
    /// `Instant::now()`.
    pub fn sync_once(&self, remote_allowed: bool) -> FolderSyncReport {
        self.sync_once_at(Instant::now(), now_epoch_ms(), remote_allowed)
    }

    /// Deterministic timestamp variant of [`Self::sync_once`] for testing debounce, conflict dates,
    /// and offline/online transitions.
    pub fn sync_once_at(
        &self,
        now: Instant,
        epoch_ms: i64,
        remote_allowed: bool,
    ) -> FolderSyncReport {
        let mut total = FolderSyncReport::default();
        let mut guard = self.state.lock();
        let exclude_patterns = guard.exclude_patterns.clone();
        let mut state_dirty = false;

        let ctx = SyncTickContext {
            now,
            epoch_ms,
            remote_allowed,
        };
        let safety_guard = self.safety_guard();
        let volume_probe = Arc::clone(&self.volume_probe.lock());
        let wake_cb = guard.wake_callback.clone();

        for rt in &mut guard.folders {
            if !rt.config.enabled || rt.in_transition {
                continue;
            }
            if rt.config.smart_synced || crate::smart_sync::is_path_directory_link(&rt.local_root) {
                // Smart-Synced folders route directly through the WinFsp virtual drive; skip
                // two-way local mirroring so we never duplicate writes or mistake a link for data.
                rt.pending_local.clear();
                rt.watcher = None;
                rt.watch_rx = None;
                continue;
            }
            let scope = folder_scope(&rt.config);
            if !volume_probe.is_root_available(&rt.local_root) {
                // External drive disconnected or folder missing: pause immediately without
                // propagating any deletions to Manifest or Trash!
                rt.pending_local.clear();
                rt.watcher = None;
                rt.watch_rx = None;
                let _ = safety_guard.pause_for_volume(
                    scope,
                    RootPauseReason::VolumeDisconnected,
                    format!(
                        "Paused sync for '{}': volume or folder is disconnected/unavailable. Reconnect to resume.",
                        rt.config.local_path
                    ),
                    epoch_ms,
                );
                continue;
            }

            if let Some(reason) = safety_guard.pause_reason(&scope) {
                match reason {
                    RootPauseReason::VolumeDisconnected | RootPauseReason::VolumeUnmounted => {
                        // Verify the reconnected volume matches previously tracked content (not
                        // an empty mount stub or unrelated drive) before resuming normal sync.
                        let tracked_files = rt.baseline.values().filter(|b| !b.is_folder).count();
                        let baseline_verified = tracked_files == 0
                            || rt
                                .baseline
                                .keys()
                                .any(|rel| join_rel(&rt.local_root, rel).exists());
                        if !baseline_verified {
                            // Keep paused safely until the expected volume returns (or the user
                            // explicitly reconfigures the folder).
                            continue;
                        }
                        if safety_guard.resume_verified_volume(&scope)
                            && self.options.watch_fs
                            && rt.watcher.is_none()
                        {
                            let (watcher, watch_rx) =
                                start_folder_watcher(&rt.local_root, wake_cb.clone());
                            rt.watcher = watcher;
                            rt.watch_rx = watch_rx;
                        }
                    }
                    RootPauseReason::MassDeletePending { .. } => {
                        // Remain paused until user explicitly approves or rejects/restores.
                        continue;
                    }
                }
            }

            let (folder_report, changed_baseline) =
                self.reconcile_folder(rt, &exclude_patterns, ctx);
            accumulate_report(&mut total, folder_report);
            if changed_baseline {
                state_dirty = true;
            }
        }

        let snapshot_to_save = if state_dirty {
            let state = &mut *guard;
            for rt in &state.folders {
                state
                    .persisted_baselines
                    .folders
                    .insert(folder_baseline_key(&rt.config), rt.baseline.clone());
            }
            Some(state.persisted_baselines.clone())
        } else {
            None
        };
        drop(guard);

        if let (Some(path), Some(snapshot)) = (self.options.state_path.as_deref(), snapshot_to_save)
            && let Err(err) = save_json_atomic(path, &snapshot)
        {
            log::warn!("arke-syncd failed to persist folder sync state: {err}");
        }
        total
    }

    fn reconcile_folder(
        &self,
        rt: &mut FolderRuntime,
        exclude_patterns: &[String],
        ctx: SyncTickContext,
    ) -> (FolderSyncReport, bool) {
        let mut report = FolderSyncReport::default();
        let mut baseline_dirty = false;

        let matcher = IgnoreMatcher::for_folder(&rt.local_root, exclude_patterns);

        // 1. Drain live watcher notifications (carrying receipt timestamps) into the debounce queue.
        drain_watcher_events(rt, &matcher);

        // 2. Scan local filesystem and update debounce timestamps for any newly changed/missing paths.
        let local_items = scan_local_tree(&rt.local_root, &matcher);
        update_local_debounce(rt, &local_items, ctx.now);

        // 3. Read current remote subtree from Metadata Cache.
        let remote_list = match self.backend.list_remote_subtree(&rt.config.remote_path) {
            Ok(list) => list,
            Err(err) => {
                self.record_error(
                    ErrorCategory::SyncFailed,
                    Some(rt.config.remote_path.clone()),
                    format!("failed to list remote sync folder: {err}"),
                    ctx.epoch_ms,
                );
                return (report, false);
            }
        };
        let remote_prefix = format!("{}/", rt.config.remote_path.trim_end_matches('/'));
        let mut remote_items: BTreeMap<String, RemoteItem> = BTreeMap::new();
        for item in remote_list {
            if let Some(rel) = item.drive_path.strip_prefix(&remote_prefix)
                && !rel.is_empty()
                && !matcher.is_ignored(rel, item.is_folder)
            {
                remote_items.insert(rel.to_owned(), item);
            }
        }

        // 4. Promote any in-flight uploads that have now reached Metadata Cache.
        for (rel, base) in &mut rt.baseline {
            if let Some(pending_sha) = base.pending_upload_sha.clone()
                && let Some(remote) = remote_items.get(rel)
                && remote.sha256.as_deref() == Some(pending_sha.as_str())
            {
                base.sha256 = Some(pending_sha);
                base.pending_upload_sha = None;
                base.remote_mtime_ms = remote.modified_at_ms;
                baseline_dirty = true;
            }
        }

        // 5. Reconcile folders (create missing remote/local folders first).
        baseline_dirty |=
            self.reconcile_folders_create(rt, &local_items, &remote_items, ctx, &mut report);

        // 6. Detect local file renames/moves (matched by identical SHA-256) before processing
        //    individual deletes and creates.
        let handled_by_rename =
            self.reconcile_local_renames(rt, &local_items, &mut remote_items, ctx, &mut report);
        if !handled_by_rename.is_empty() {
            baseline_dirty = true;
        }

        // 6.5. Mass-delete protection guard (both local->Trash and remote->local directions):
        //      if abnormal deletion threshold (>50% of root or >100 items in 5s) trips, pause
        //      this root immediately BEFORE propagating any deletions.
        if !self.check_folder_deletion_guard(
            rt,
            &local_items,
            &remote_items,
            &handled_by_rename,
            ctx,
        ) {
            return (report, baseline_dirty);
        }

        // 7. Reconcile all non-folder file paths across union of local, remote, and baseline.
        let all_file_rels = collect_all_file_rels(&local_items, &remote_items, &rt.baseline);

        for rel in all_file_rels {
            if handled_by_rename.contains(&rel) {
                continue;
            }
            let local_stat = local_items.get(&rel).copied().filter(|s| !s.is_folder);
            let remote_item = remote_items.get(&rel).filter(|i| !i.is_folder);
            if self.reconcile_single_file(rt, &rel, local_stat, remote_item, ctx, &mut report) {
                baseline_dirty = true;
            }
        }

        // 8. Reconcile folder deletions (deepest-first so child removals settle first).
        baseline_dirty |=
            self.reconcile_folders_delete(rt, &local_items, &remote_items, ctx, &mut report);

        (report, baseline_dirty)
    }

    /// Evaluates candidate local-to-Trash and remote-to-local file deletions against
    /// [`SafetyGuard`]. Returns `true` when safe to proceed, or `false` if the root was paused.
    fn check_folder_deletion_guard(
        &self,
        rt: &FolderRuntime,
        local_items: &BTreeMap<String, LocalStat>,
        remote_items: &BTreeMap<String, RemoteItem>,
        handled_by_rename: &BTreeSet<String>,
        ctx: SyncTickContext,
    ) -> bool {
        let safety_guard = self.safety_guard();
        let scope = folder_scope(&rt.config);
        let total_tracked_files = rt.baseline.values().filter(|b| !b.is_folder).count();
        let (local_deletes, remote_deletes) =
            self.collect_candidate_deletes(rt, local_items, remote_items, handled_by_rename, ctx);

        // Check whether EITHER direction would trip BEFORE recording the other direction into
        // `burst_history`, so unpropagated deletions never pollute burst counters.
        if !remote_deletes.is_empty()
            && safety_guard.would_exceed(
                &scope,
                PendingDeleteDirection::RemoteToLocalDisk,
                remote_deletes.len(),
                total_tracked_files,
                ctx.now,
            )
        {
            let count = remote_deletes.len();
            let _ = safety_guard.check_or_record_deletions(
                &scope,
                PendingDeleteDirection::RemoteToLocalDisk,
                remote_deletes,
                count,
                total_tracked_files,
                ctx.now,
                ctx.epoch_ms,
            );
            return false;
        }

        if !local_deletes.is_empty() {
            let count = local_deletes.len();
            if !matches!(
                safety_guard.check_or_record_deletions(
                    &scope,
                    PendingDeleteDirection::LocalToRemoteTrash,
                    local_deletes,
                    count,
                    total_tracked_files,
                    ctx.now,
                    ctx.epoch_ms,
                ),
                GuardCheck::Allow
            ) {
                return false;
            }
        }

        if !remote_deletes.is_empty() {
            let count = remote_deletes.len();
            if !matches!(
                safety_guard.check_or_record_deletions(
                    &scope,
                    PendingDeleteDirection::RemoteToLocalDisk,
                    remote_deletes,
                    count,
                    total_tracked_files,
                    ctx.now,
                    ctx.epoch_ms,
                ),
                GuardCheck::Allow
            ) {
                return false;
            }
        }

        true
    }

    fn collect_candidate_deletes(
        &self,
        rt: &FolderRuntime,
        local_items: &BTreeMap<String, LocalStat>,
        remote_items: &BTreeMap<String, RemoteItem>,
        handled_by_rename: &BTreeSet<String>,
        ctx: SyncTickContext,
    ) -> (Vec<String>, Vec<String>) {
        let mut local_deletes = Vec::new();
        for (rel, base) in &rt.baseline {
            if base.is_folder
                || handled_by_rename.contains(rel)
                || local_items.contains_key(rel)
                || !self.is_debounced(rt, rel, ctx.now)
            {
                continue;
            }
            let Some(rem) = remote_items.get(rel) else {
                continue;
            };
            let expected_base = base
                .sha256
                .as_deref()
                .or(base.pending_upload_sha.as_deref());
            if expected_base.is_some()
                && rem.sha256.is_some()
                && expected_base != rem.sha256.as_deref()
            {
                continue;
            }
            local_deletes.push(rel.clone());
        }

        let mut remote_deletes = Vec::new();
        if ctx.remote_allowed && self.backend.is_remote_ready() {
            for (rel, base) in &rt.baseline {
                if base.is_folder
                    || base.pending_upload_sha.is_some()
                    || handled_by_rename.contains(rel)
                    || remote_items.contains_key(rel)
                    || !local_items.contains_key(rel)
                {
                    continue;
                }
                let abs = join_rel(&rt.local_root, rel);
                if !(self.unlock_checker)(&abs) {
                    continue;
                }
                if let Ok(sha) = hash_file(&abs)
                    && base.sha256.as_deref() == Some(sha.as_str())
                {
                    remote_deletes.push(rel.clone());
                }
            }
        }
        (local_deletes, remote_deletes)
    }

    /// Applies an explicit user [`MassDeleteDecision`] for a pending [`GuardScope::LocalFolder`]
    /// alert: either approving propagation to 30-day virtual `Trash`/local disk, or rejecting and
    /// restoring affected files before resuming normal sync.
    pub fn resolve_mass_delete(
        &self,
        alert_id: u64,
        decision: MassDeleteDecision,
    ) -> Result<(), FolderSyncError> {
        let safety_guard = self.safety_guard();
        let batch = safety_guard.get_pending_batch(alert_id).ok_or_else(|| {
            FolderSyncError::SyncFailed(format!("mass-delete alert #{alert_id} not found"))
        })?;
        let GuardScope::LocalFolder {
            ref local_path,
            ref remote_path,
        } = batch.alert.scope
        else {
            return Err(FolderSyncError::InvalidConfig(format!(
                "alert #{alert_id} does not belong to a local sync folder"
            )));
        };

        let mut guard = self.state.lock();
        let rt = guard
            .folders
            .iter_mut()
            .find(|f| f.config.local_path == *local_path && f.config.remote_path == *remote_path)
            .ok_or_else(|| {
                FolderSyncError::SyncFailed(format!(
                    "sync folder '{local_path}' is no longer configured"
                ))
            })?;

        let epoch_ms = now_epoch_ms();
        match batch.alert.direction {
            PendingDeleteDirection::LocalToRemoteTrash => {
                self.resolve_local_to_trash_batch(rt, &batch, decision, epoch_ms)?;
            }
            PendingDeleteDirection::RemoteToLocalDisk => {
                self.resolve_remote_to_local_batch(rt, &batch, decision, epoch_ms)?;
            }
        }

        let state_snapshot = {
            let state = &mut *guard;
            for folder_rt in &state.folders {
                state.persisted_baselines.folders.insert(
                    folder_baseline_key(&folder_rt.config),
                    folder_rt.baseline.clone(),
                );
            }
            state.persisted_baselines.clone()
        };
        drop(guard);

        if let Some(path) = self.options.state_path.as_deref()
            && let Err(err) = save_json_atomic(path, &state_snapshot)
        {
            log::warn!("arke-syncd failed to persist resolved folder sync state: {err}");
        }
        let _ = safety_guard.finish_alert(alert_id);
        Ok(())
    }

    fn resolve_local_to_trash_batch(
        &self,
        rt: &mut FolderRuntime,
        batch: &crate::guard::PendingDeleteBatch,
        decision: MassDeleteDecision,
        epoch_ms: i64,
    ) -> Result<(), FolderSyncError> {
        match decision {
            MassDeleteDecision::Approve => {
                for rel in &batch.held_paths {
                    let drive_path = join_remote(&rt.config.remote_path, rel);
                    self.backend
                        .move_remote_to_trash(&drive_path)
                        .map_err(FolderSyncError::SyncFailed)?;
                    rt.baseline.remove(rel);
                    rt.pending_local.remove(rel);
                }
            }
            MassDeleteDecision::RejectAndRestore => {
                for rel in &batch.burst_propagated_paths {
                    let drive_path = join_remote(&rt.config.remote_path, rel);
                    if let Err(err) = self.backend.restore_remote_from_trash(&drive_path) {
                        log::warn!("failed to restore '{drive_path}' from Trash: {err}");
                    }
                }
                for rel in batch
                    .burst_propagated_paths
                    .iter()
                    .chain(batch.held_paths.iter())
                {
                    let drive_path = join_remote(&rt.config.remote_path, rel);
                    let abs_path = join_rel(&rt.local_root, rel);
                    self.backend
                        .download_remote_file(&drive_path, &abs_path)
                        .map_err(FolderSyncError::SyncFailed)?;
                    let meta = fs::metadata(&abs_path).ok();
                    let size = meta.as_ref().map_or(0, fs::Metadata::len);
                    let mtime_ms = meta
                        .as_ref()
                        .and_then(metadata_mtime_ms)
                        .unwrap_or(epoch_ms);
                    let sha = hash_file(&abs_path).ok();
                    rt.baseline.insert(
                        rel.clone(),
                        BaselineEntry {
                            is_folder: false,
                            sha256: sha,
                            pending_upload_sha: None,
                            size,
                            local_mtime_ms: mtime_ms,
                            remote_mtime_ms: mtime_ms,
                        },
                    );
                    rt.last_observed.insert(
                        rel.clone(),
                        LocalStat {
                            is_folder: false,
                            size,
                            mtime_ms,
                        },
                    );
                    rt.pending_local.remove(rel);
                }
            }
        }
        Ok(())
    }

    fn resolve_remote_to_local_batch(
        &self,
        rt: &mut FolderRuntime,
        batch: &crate::guard::PendingDeleteBatch,
        decision: MassDeleteDecision,
        epoch_ms: i64,
    ) -> Result<(), FolderSyncError> {
        match decision {
            MassDeleteDecision::Approve => {
                for rel in &batch.held_paths {
                    let abs_path = join_rel(&rt.local_root, rel);
                    if abs_path.exists() {
                        fs::remove_file(&abs_path)
                            .map_err(|e| FolderSyncError::SyncFailed(e.to_string()))?;
                    }
                    rt.baseline.remove(rel);
                    rt.last_observed.remove(rel);
                    rt.pending_local.remove(rel);
                }
            }
            MassDeleteDecision::RejectAndRestore => {
                // Recover any files already deleted locally earlier in the same 5-second burst
                // from ARC Drive's virtual Trash and re-download them locally.
                for rel in &batch.burst_propagated_paths {
                    let drive_path = join_remote(&rt.config.remote_path, rel);
                    let abs_path = join_rel(&rt.local_root, rel);
                    if self
                        .backend
                        .restore_remote_from_trash(&drive_path)
                        .unwrap_or(false)
                        && self
                            .backend
                            .download_remote_file(&drive_path, &abs_path)
                            .is_ok()
                    {
                        let meta = fs::metadata(&abs_path).ok();
                        let size = meta.as_ref().map_or(0, fs::Metadata::len);
                        let mtime_ms = meta
                            .as_ref()
                            .and_then(metadata_mtime_ms)
                            .unwrap_or(epoch_ms);
                        let sha = hash_file(&abs_path).ok();
                        rt.baseline.insert(
                            rel.clone(),
                            BaselineEntry {
                                is_folder: false,
                                sha256: sha,
                                pending_upload_sha: None,
                                size,
                                local_mtime_ms: mtime_ms,
                                remote_mtime_ms: mtime_ms,
                            },
                        );
                        rt.last_observed.insert(
                            rel.clone(),
                            LocalStat {
                                is_folder: false,
                                size,
                                mtime_ms,
                            },
                        );
                    }
                }
                for rel in &batch.held_paths {
                    let abs_path = join_rel(&rt.local_root, rel);
                    let drive_path = join_remote(&rt.config.remote_path, rel);
                    if !abs_path.is_file() {
                        continue;
                    }
                    let meta = fs::metadata(&abs_path)
                        .map_err(|e| FolderSyncError::SyncFailed(e.to_string()))?;
                    let size = meta.len();
                    let mtime_ms = metadata_mtime_ms(&meta).unwrap_or(epoch_ms);
                    let sha = hash_file(&abs_path)
                        .map_err(|e| FolderSyncError::SyncFailed(e.to_string()))?;
                    self.backend
                        .enqueue_upload(&abs_path, &drive_path, false, false)
                        .map_err(FolderSyncError::SyncFailed)?;
                    rt.baseline.insert(
                        rel.clone(),
                        BaselineEntry {
                            is_folder: false,
                            sha256: None,
                            pending_upload_sha: Some(sha),
                            size,
                            local_mtime_ms: mtime_ms,
                            remote_mtime_ms: mtime_ms,
                        },
                    );
                    rt.pending_local.remove(rel);
                }
            }
        }
        Ok(())
    }

    fn reconcile_folders_create(
        &self,
        rt: &mut FolderRuntime,
        local_items: &BTreeMap<String, LocalStat>,
        remote_items: &BTreeMap<String, RemoteItem>,
        ctx: SyncTickContext,
        report: &mut FolderSyncReport,
    ) -> bool {
        let mut dirty = false;

        // Remote folders missing locally -> create locally immediately.
        for (rel, item) in remote_items {
            if !item.is_folder {
                continue;
            }
            if local_items.contains_key(rel) || rt.baseline.contains_key(rel) {
                continue;
            }
            let abs = join_rel(&rt.local_root, rel);
            if let Err(err) = fs::create_dir_all(&abs) {
                self.record_error(
                    ErrorCategory::SyncFailed,
                    Some(item.drive_path.clone()),
                    format!("failed to create local folder: {err}"),
                    ctx.epoch_ms,
                );
                continue;
            }
            let mtime_ms = file_mtime_ms(&abs).unwrap_or(ctx.epoch_ms);
            rt.baseline.insert(
                rel.clone(),
                BaselineEntry {
                    is_folder: true,
                    sha256: None,
                    pending_upload_sha: None,
                    size: 0,
                    local_mtime_ms: mtime_ms,
                    remote_mtime_ms: item.modified_at_ms,
                },
            );
            rt.last_observed.insert(
                rel.clone(),
                LocalStat {
                    is_folder: true,
                    size: 0,
                    mtime_ms,
                },
            );
            dirty = true;
        }

        // Local folders missing remotely -> wait for debounce, then ensure_remote_folder.
        let mut local_dirs: Vec<&String> = local_items
            .iter()
            .filter(|(_, s)| s.is_folder)
            .map(|(k, _)| k)
            .collect();
        local_dirs.sort_by_key(|k| k.len());

        for rel in local_dirs {
            if remote_items.contains_key(rel) {
                if !rt.baseline.contains_key(rel) {
                    let stat = local_items[rel];
                    rt.baseline.insert(
                        rel.clone(),
                        BaselineEntry {
                            is_folder: true,
                            sha256: None,
                            pending_upload_sha: None,
                            size: 0,
                            local_mtime_ms: stat.mtime_ms,
                            remote_mtime_ms: remote_items[rel].modified_at_ms,
                        },
                    );
                    dirty = true;
                }
                rt.pending_local.remove(rel);
                continue;
            }
            if rt.baseline.contains_key(rel) {
                // Handled in folder deletion pass (remote deleted folder).
                continue;
            }
            if !self.is_debounced(rt, rel, ctx.now) {
                report.deferred += 1;
                continue;
            }
            let drive_path = join_remote(&rt.config.remote_path, rel);
            if let Err(err) = self.backend.ensure_remote_folder(&drive_path) {
                self.record_error(
                    ErrorCategory::SyncFailed,
                    Some(drive_path),
                    format!("failed to create remote folder: {err}"),
                    ctx.epoch_ms,
                );
                continue;
            }
            let stat = local_items[rel];
            rt.baseline.insert(
                rel.clone(),
                BaselineEntry {
                    is_folder: true,
                    sha256: None,
                    pending_upload_sha: None,
                    size: 0,
                    local_mtime_ms: stat.mtime_ms,
                    remote_mtime_ms: ctx.epoch_ms,
                },
            );
            rt.pending_local.remove(rel);
            dirty = true;
        }
        dirty
    }

    fn reconcile_folders_delete(
        &self,
        rt: &mut FolderRuntime,
        local_items: &BTreeMap<String, LocalStat>,
        remote_items: &BTreeMap<String, RemoteItem>,
        ctx: SyncTickContext,
        report: &mut FolderSyncReport,
    ) -> bool {
        let mut dirty = false;
        let mut baseline_dirs: Vec<String> = rt
            .baseline
            .iter()
            .filter(|(_, b)| b.is_folder)
            .map(|(k, _)| k.clone())
            .collect();
        // Deepest-first so nested folders remove cleanly before parents.
        baseline_dirs.sort_by_key(|a| std::cmp::Reverse(a.len()));

        for rel in baseline_dirs {
            let abs = join_rel(&rt.local_root, &rel);
            let has_local = local_items.contains_key(&rel) || abs.is_dir();
            let has_remote = remote_items.contains_key(&rel);
            if !has_local && has_remote {
                let child_prefix = format!("{rel}/");
                // Guard: never trash a remote folder if Step 7 kept/restored any live child
                // beneath it (e.g. a conflicted remote edit or brand-new remote file).
                let has_live_baseline_child =
                    rt.baseline.keys().any(|k| k.starts_with(&child_prefix));
                if has_live_baseline_child {
                    rt.pending_local.remove(&rel);
                    continue;
                }
                if !self.is_debounced(rt, &rel, ctx.now) {
                    report.deferred += 1;
                    continue;
                }
                let drive_path = join_remote(&rt.config.remote_path, &rel);
                if let Err(err) = self.backend.move_remote_to_trash(&drive_path) {
                    self.record_error(
                        ErrorCategory::SyncFailed,
                        Some(drive_path),
                        format!("failed to move deleted folder to Trash: {err}"),
                        ctx.epoch_ms,
                    );
                    continue;
                }
                rt.baseline.remove(&rel);
                rt.pending_local.remove(&rel);
                report.trashed_remote += 1;
                dirty = true;
            } else if has_local && !has_remote {
                if !ctx.remote_allowed || !self.backend.is_remote_ready() {
                    continue;
                }
                // Safe remove: only remove the directory if it is now empty (preserves any
                // locally modified, untracked, or conflict-preserved files inside!).
                if fs::remove_dir(&abs).is_ok() {
                    rt.baseline.remove(&rel);
                    rt.last_observed.remove(&rel);
                    rt.pending_local.remove(&rel);
                    report.deleted_local += 1;
                    dirty = true;
                }
            } else if !has_local && !has_remote {
                rt.baseline.remove(&rel);
                rt.pending_local.remove(&rel);
                dirty = true;
            } else {
                // Local folder was recreated during Step 7 (e.g. conflicted remote child restored).
                rt.pending_local.remove(&rel);
            }
        }
        dirty
    }

    fn reconcile_local_renames(
        &self,
        rt: &mut FolderRuntime,
        local_items: &BTreeMap<String, LocalStat>,
        remote_items: &mut BTreeMap<String, RemoteItem>,
        ctx: SyncTickContext,
        report: &mut FolderSyncReport,
    ) -> BTreeSet<String> {
        let mut handled = BTreeSet::new();

        // Candidate deleted baseline files whose remote version is still untouched.
        let mut deleted_by_sha: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (rel, base) in &rt.baseline {
            if base.is_folder || local_items.contains_key(rel) {
                continue;
            }
            if !self.is_debounced(rt, rel, ctx.now) {
                continue;
            }
            let Some(base_sha) = base.sha256.as_ref() else {
                continue;
            };
            let Some(remote) = remote_items.get(rel) else {
                continue;
            };
            if remote.sha256.as_deref() == Some(base_sha.as_str()) {
                deleted_by_sha
                    .entry(base_sha.clone())
                    .or_default()
                    .push(rel.clone());
            }
        }
        if deleted_by_sha.is_empty() {
            return handled;
        }

        // Candidate newly created local files (not in baseline and not on remote).
        for (new_rel, stat) in local_items {
            if stat.is_folder
                || rt.baseline.contains_key(new_rel)
                || remote_items.contains_key(new_rel)
            {
                continue;
            }
            if !self.is_debounced(rt, new_rel, ctx.now) {
                continue;
            }
            let abs = join_rel(&rt.local_root, new_rel);
            if !(self.unlock_checker)(&abs) {
                continue;
            }
            if self.check_size_limit(stat.size).is_err() {
                continue;
            }
            let Ok(sha) = hash_file(&abs) else {
                continue;
            };
            let Some(old_rel) = deleted_by_sha.get_mut(&sha).and_then(Vec::pop) else {
                continue;
            };

            let from_drive = join_remote(&rt.config.remote_path, &old_rel);
            let to_drive = join_remote(&rt.config.remote_path, new_rel);
            if let Some(parent_rel) = parent_rel_path(new_rel) {
                let _ = self
                    .backend
                    .ensure_remote_folder(&join_remote(&rt.config.remote_path, parent_rel));
            }
            if let Err(err) = self.backend.rename_remote(&from_drive, &to_drive) {
                self.record_error(
                    ErrorCategory::SyncFailed,
                    Some(to_drive),
                    format!("failed to rename remote file '{from_drive}': {err}"),
                    ctx.epoch_ms,
                );
                continue;
            }

            if let Some(mut old_base) = rt.baseline.remove(&old_rel) {
                old_base.local_mtime_ms = stat.mtime_ms;
                old_base.size = stat.size;
                rt.baseline.insert(new_rel.clone(), old_base);
            }
            if let Some(mut rem) = remote_items.remove(&old_rel) {
                rem.drive_path = to_drive;
                remote_items.insert(new_rel.clone(), rem);
            }
            rt.pending_local.remove(&old_rel);
            rt.pending_local.remove(new_rel);
            handled.insert(old_rel);
            handled.insert(new_rel.clone());
            report.renamed += 1;
        }
        handled
    }

    fn reconcile_single_file(
        &self,
        rt: &mut FolderRuntime,
        rel: &str,
        local_stat: Option<LocalStat>,
        remote_item: Option<&RemoteItem>,
        ctx: SyncTickContext,
        report: &mut FolderSyncReport,
    ) -> bool {
        let drive_path = join_remote(&rt.config.remote_path, rel);
        let abs_path = join_rel(&rt.local_root, rel);
        let target = FileTarget {
            rel,
            abs_path: &abs_path,
            drive_path: &drive_path,
        };

        match (local_stat, remote_item) {
            (Some(lstat), Some(rem)) => {
                self.reconcile_both_present(rt, target, lstat, rem, ctx, report)
            }
            (Some(lstat), None) => self.reconcile_local_only(rt, target, lstat, ctx, report),
            (None, Some(rem)) => self.reconcile_remote_only(rt, target, rem, ctx, report),
            (None, None) => {
                rt.pending_local.remove(rel);
                rt.baseline.remove(rel).is_some()
            }
        }
    }

    fn reconcile_both_present(
        &self,
        rt: &mut FolderRuntime,
        target: FileTarget<'_>,
        lstat: LocalStat,
        rem: &RemoteItem,
        ctx: SyncTickContext,
        report: &mut FolderSyncReport,
    ) -> bool {
        let base = rt.baseline.get(target.rel).cloned();
        let remote_sha = rem.sha256.as_deref();
        let base_sha = base
            .as_ref()
            .and_then(|b| b.sha256.as_deref().or(b.pending_upload_sha.as_deref()));
        let pending_sha = base.as_ref().and_then(|b| b.pending_upload_sha.as_deref());

        // Fast path: unchanged local stat and unchanged remote hash.
        if let Some(ref b) = base
            && b.pending_upload_sha.is_none()
            && b.size == lstat.size
            && b.local_mtime_ms == lstat.mtime_ms
            && base_sha.is_some()
            && base_sha == remote_sha
            && !rt.pending_local.contains_key(target.rel)
        {
            return false;
        }

        // Wait for debounce/unlock before hashing if local is actively changing.
        let local_potentially_dirty = base.as_ref().is_none_or(|b| {
            b.size != lstat.size
                || b.local_mtime_ms != lstat.mtime_ms
                || rt.pending_local.contains_key(target.rel)
        });
        if local_potentially_dirty {
            if !self.is_debounced(rt, target.rel, ctx.now) {
                report.deferred += 1;
                return false;
            }
            if !(self.unlock_checker)(target.abs_path) {
                report.deferred += 1;
                return false;
            }
            // Reject oversized files BEFORE hashing multi-GB payloads on every tick.
            if let Err(msg) = self.check_size_limit(lstat.size) {
                self.record_oversized_once(rt, target, lstat, msg, ctx.epoch_ms, report);
                return false;
            }
        }

        let Ok(local_sha) = hash_file(target.abs_path) else {
            return false;
        };

        // Already identical content on both sides -> converge baseline.
        if remote_sha == Some(local_sha.as_str()) {
            rt.pending_local.remove(target.rel);
            rt.baseline.insert(
                target.rel.to_owned(),
                BaselineEntry {
                    is_folder: false,
                    sha256: Some(local_sha),
                    pending_upload_sha: None,
                    size: lstat.size,
                    local_mtime_ms: lstat.mtime_ms,
                    remote_mtime_ms: rem.modified_at_ms,
                },
            );
            return true;
        }

        let local_changed = base_sha != Some(local_sha.as_str());
        let remote_changed = base_sha != remote_sha && remote_sha.is_some();

        // In-flight local upload waiting for Upload Queue drain while remote hasn't moved.
        if pending_sha == Some(local_sha.as_str()) && !remote_changed {
            rt.pending_local.remove(target.rel);
            return false;
        }

        if local_changed && remote_changed {
            if !ctx.remote_allowed || !self.backend.is_remote_ready() {
                return false;
            }
            return self.resolve_dual_edit_conflict(
                rt,
                target,
                lstat,
                &local_sha,
                rem,
                ctx.epoch_ms,
                report,
            );
        }

        if local_changed {
            return self.push_local_file(rt, target, lstat, &local_sha, true, ctx.epoch_ms, report);
        }

        if remote_changed && ctx.remote_allowed && self.backend.is_remote_ready() {
            return self.pull_remote_file(rt, target, rem, ctx.epoch_ms, report);
        }

        false
    }

    fn reconcile_local_only(
        &self,
        rt: &mut FolderRuntime,
        target: FileTarget<'_>,
        lstat: LocalStat,
        ctx: SyncTickContext,
        report: &mut FolderSyncReport,
    ) -> bool {
        if let Some(base) = rt.baseline.get(target.rel).cloned() {
            // If we already enqueued a brand-new upload that hasn't landed in Metadata Cache yet,
            // check whether the user edited it again; otherwise wait for the upload job.
            if let Some(pending_sha) = base.pending_upload_sha.as_deref() {
                if !rt.pending_local.contains_key(target.rel)
                    && base.size == lstat.size
                    && base.local_mtime_ms == lstat.mtime_ms
                {
                    return false;
                }
                if !self.is_debounced(rt, target.rel, ctx.now)
                    || !(self.unlock_checker)(target.abs_path)
                {
                    report.deferred += 1;
                    return false;
                }
                if let Err(msg) = self.check_size_limit(lstat.size) {
                    self.record_oversized_once(rt, target, lstat, msg, ctx.epoch_ms, report);
                    return false;
                }
                let Ok(local_sha) = hash_file(target.abs_path) else {
                    return false;
                };
                if local_sha == pending_sha {
                    rt.pending_local.remove(target.rel);
                    return false;
                }
                return self.push_local_file(
                    rt,
                    target,
                    lstat,
                    &local_sha,
                    false,
                    ctx.epoch_ms,
                    report,
                );
            }

            // Only propagate remote deletions when remote sync is allowed and online.
            if !ctx.remote_allowed || !self.backend.is_remote_ready() {
                return false;
            }
            if !(self.unlock_checker)(target.abs_path) {
                report.deferred += 1;
                return false;
            }
            let Ok(local_sha) = hash_file(target.abs_path) else {
                return false;
            };
            if base.sha256.as_deref() == Some(local_sha.as_str()) {
                // Local unmodified -> safe to propagate remote deletion.
                if let Err(err) = fs::remove_file(target.abs_path) {
                    self.record_error(
                        ErrorCategory::SyncFailed,
                        Some(target.drive_path.to_owned()),
                        format!(
                            "failed to remove locally unmodified file after remote delete: {err}"
                        ),
                        ctx.epoch_ms,
                    );
                    return false;
                }
                rt.baseline.remove(target.rel);
                rt.last_observed.remove(target.rel);
                rt.pending_local.remove(target.rel);
                report.deleted_local += 1;
                return true;
            }

            // Local WAS modified offline while remote deleted it!
            // Preserve local edits as a conflict copy instead of deleting them.
            if !self.is_debounced(rt, target.rel, ctx.now) {
                report.deferred += 1;
                return false;
            }
            return self.preserve_local_edit_on_remote_delete(
                rt,
                target,
                lstat,
                &local_sha,
                ctx.epoch_ms,
                report,
            );
        }

        // Brand-new local file!
        if !self.is_debounced(rt, target.rel, ctx.now) {
            report.deferred += 1;
            return false;
        }
        if !(self.unlock_checker)(target.abs_path) {
            report.deferred += 1;
            return false;
        }
        if let Err(msg) = self.check_size_limit(lstat.size) {
            self.record_oversized_once(rt, target, lstat, msg, ctx.epoch_ms, report);
            return false;
        }
        let Ok(local_sha) = hash_file(target.abs_path) else {
            return false;
        };
        if let Some(parent_rel) = parent_rel_path(target.rel) {
            let _ = self
                .backend
                .ensure_remote_folder(&join_remote(&rt.config.remote_path, parent_rel));
        }
        self.push_local_file(rt, target, lstat, &local_sha, false, ctx.epoch_ms, report)
    }

    fn reconcile_remote_only(
        &self,
        rt: &mut FolderRuntime,
        target: FileTarget<'_>,
        rem: &RemoteItem,
        ctx: SyncTickContext,
        report: &mut FolderSyncReport,
    ) -> bool {
        if let Some(base) = rt.baseline.get(target.rel).cloned() {
            // File previously existed locally -> user deleted it locally.
            if !self.is_debounced(rt, target.rel, ctx.now) {
                report.deferred += 1;
                return false;
            }
            // Conflict check: if remote was edited after our baseline (including an immediately
            // completed upload whose `pending_upload_sha` hasn't been promoted yet), preserve the
            // newer remote version locally rather than silently trashing another device's edit!
            let expected_base_sha = base
                .sha256
                .as_deref()
                .or(base.pending_upload_sha.as_deref());
            if expected_base_sha.is_some()
                && rem.sha256.is_some()
                && expected_base_sha != rem.sha256.as_deref()
            {
                if ctx.remote_allowed && self.backend.is_remote_ready() {
                    let pulled = self.pull_remote_file(rt, target, rem, ctx.epoch_ms, report);
                    if pulled {
                        self.record_error(
                            ErrorCategory::Conflict,
                            Some(target.drive_path.to_owned()),
                            format!(
                                "local deletion conflicted with newer remote edit on '{}'; restored newer remote version",
                                target.drive_path
                            ),
                            ctx.epoch_ms,
                        );
                        report.conflicts += 1;
                    }
                    return pulled;
                }
                return false;
            }

            if let Err(err) = self.backend.move_remote_to_trash(target.drive_path) {
                self.record_error(
                    ErrorCategory::SyncFailed,
                    Some(target.drive_path.to_owned()),
                    format!("failed to move deleted file to 30-day Trash: {err}"),
                    ctx.epoch_ms,
                );
                return false;
            }
            rt.baseline.remove(target.rel);
            rt.pending_local.remove(target.rel);
            report.trashed_remote += 1;
            return true;
        }

        // Brand-new remote file -> download locally.
        if !ctx.remote_allowed || !self.backend.is_remote_ready() {
            return false;
        }
        self.pull_remote_file(rt, target, rem, ctx.epoch_ms, report)
    }

    fn push_local_file(
        &self,
        rt: &mut FolderRuntime,
        target: FileTarget<'_>,
        lstat: LocalStat,
        local_sha: &str,
        is_live_edit: bool,
        epoch_ms: i64,
        report: &mut FolderSyncReport,
    ) -> bool {
        if let Err(msg) = self.check_size_limit(lstat.size) {
            self.record_oversized_once(rt, target, lstat, msg, epoch_ms, report);
            return false;
        }

        // Check SHA-256 deduplication first (zero network bytes uploaded on hit).
        if lstat.size > 0 {
            match self.backend.link_dedup_if_available(
                target.drive_path,
                target.abs_path,
                local_sha,
                lstat.size,
                lstat.mtime_ms,
            ) {
                Ok(Some(_msg_id)) => {
                    rt.pending_local.remove(target.rel);
                    rt.baseline.insert(
                        target.rel.to_owned(),
                        BaselineEntry {
                            is_folder: false,
                            sha256: Some(local_sha.to_owned()),
                            pending_upload_sha: None,
                            size: lstat.size,
                            local_mtime_ms: lstat.mtime_ms,
                            remote_mtime_ms: lstat.mtime_ms,
                        },
                    );
                    report.deduplicated += 1;
                    return true;
                }
                Ok(None) => {}
                Err(err) => {
                    self.record_error(
                        ErrorCategory::SyncFailed,
                        Some(target.drive_path.to_owned()),
                        format!("dedup lookup failed for '{}': {err}", target.drive_path),
                        epoch_ms,
                    );
                }
            }
        }

        if let Err(err) =
            self.backend
                .enqueue_upload(target.abs_path, target.drive_path, is_live_edit, false)
        {
            self.record_error(
                ErrorCategory::SyncFailed,
                Some(target.drive_path.to_owned()),
                format!(
                    "failed to enqueue upload for '{}': {err}",
                    target.drive_path
                ),
                epoch_ms,
            );
            return false;
        }

        rt.pending_local.remove(target.rel);
        let prev_synced_sha = rt.baseline.get(target.rel).and_then(|b| b.sha256.clone());
        let prev_remote_mtime = rt
            .baseline
            .get(target.rel)
            .map_or(lstat.mtime_ms, |b| b.remote_mtime_ms);
        rt.baseline.insert(
            target.rel.to_owned(),
            BaselineEntry {
                is_folder: false,
                sha256: prev_synced_sha,
                pending_upload_sha: Some(local_sha.to_owned()),
                size: lstat.size,
                local_mtime_ms: lstat.mtime_ms,
                remote_mtime_ms: prev_remote_mtime,
            },
        );
        report.uploaded += 1;
        true
    }

    fn pull_remote_file(
        &self,
        rt: &mut FolderRuntime,
        target: FileTarget<'_>,
        rem: &RemoteItem,
        epoch_ms: i64,
        report: &mut FolderSyncReport,
    ) -> bool {
        if let Err(err) = self
            .backend
            .download_remote_file(target.drive_path, target.abs_path)
        {
            self.record_error(
                ErrorCategory::SyncFailed,
                Some(target.drive_path.to_owned()),
                format!("failed to download '{}': {err}", target.drive_path),
                epoch_ms,
            );
            return false;
        }
        let meta = fs::metadata(target.abs_path).ok();
        let disk_size = meta.as_ref().map_or(rem.size, fs::Metadata::len);
        let disk_mtime = meta
            .as_ref()
            .and_then(metadata_mtime_ms)
            .unwrap_or(rem.modified_at_ms);
        let sha = rem
            .sha256
            .clone()
            .or_else(|| hash_file(target.abs_path).ok());

        rt.baseline.insert(
            target.rel.to_owned(),
            BaselineEntry {
                is_folder: false,
                sha256: sha,
                pending_upload_sha: None,
                size: disk_size,
                local_mtime_ms: disk_mtime,
                remote_mtime_ms: rem.modified_at_ms,
            },
        );
        rt.last_observed.insert(
            target.rel.to_owned(),
            LocalStat {
                is_folder: false,
                size: disk_size,
                mtime_ms: disk_mtime,
            },
        );
        rt.pending_local.remove(target.rel);
        report.downloaded += 1;
        true
    }

    fn resolve_dual_edit_conflict(
        &self,
        rt: &mut FolderRuntime,
        target: FileTarget<'_>,
        lstat: LocalStat,
        local_sha: &str,
        rem: &RemoteItem,
        epoch_ms: i64,
        report: &mut FolderSyncReport,
    ) -> bool {
        let Some((conflict_rel, conflict_drive, conflict_abs)) =
            self.allocate_conflict_paths(rt, target.drive_path, epoch_ms)
        else {
            return false;
        };

        // 1. Copy local version to a unique local conflict filename so the user keeps it immediately.
        if let Err(err) = atomic_copy_to_local(target.abs_path, &conflict_abs) {
            self.record_error(
                ErrorCategory::SyncFailed,
                Some(target.drive_path.to_owned()),
                format!("failed to save local conflict copy '{conflict_drive}': {err}"),
                epoch_ms,
            );
            return false;
        }

        // 2. Upload and track the conflict copy, then pull the newer remote version cleanly.
        if !self.enqueue_and_track_conflict_copy(
            rt,
            FileTarget {
                rel: &conflict_rel,
                abs_path: &conflict_abs,
                drive_path: &conflict_drive,
            },
            lstat,
            local_sha,
            epoch_ms,
            report,
        ) {
            return false;
        }

        if !self.pull_remote_file(rt, target, rem, epoch_ms, report) {
            // Remote download failed transiently; still keep the conflict copy & avoid immediate loop.
            rt.pending_local.remove(target.rel);
        }

        self.record_error(
            ErrorCategory::Conflict,
            Some(target.drive_path.to_owned()),
            format!(
                "offline conflict detected on '{}'; preserved remote version and saved local edit as '{conflict_drive}'",
                target.drive_path
            ),
            epoch_ms,
        );
        report.conflicts += 1;
        true
    }

    fn preserve_local_edit_on_remote_delete(
        &self,
        rt: &mut FolderRuntime,
        target: FileTarget<'_>,
        lstat: LocalStat,
        local_sha: &str,
        epoch_ms: i64,
        report: &mut FolderSyncReport,
    ) -> bool {
        let Some((conflict_rel, conflict_drive, conflict_abs)) =
            self.allocate_conflict_paths(rt, target.drive_path, epoch_ms)
        else {
            return false;
        };

        if let Some(parent) = conflict_abs.parent()
            && let Err(err) = fs::create_dir_all(parent)
        {
            self.record_error(
                ErrorCategory::SyncFailed,
                Some(target.drive_path.to_owned()),
                format!("failed to create parent directory for conflict copy: {err}"),
                epoch_ms,
            );
            return false;
        }
        if let Err(err) = fs::rename(target.abs_path, &conflict_abs) {
            self.record_error(
                ErrorCategory::SyncFailed,
                Some(target.drive_path.to_owned()),
                format!("failed to preserve local edit as conflict copy: {err}"),
                epoch_ms,
            );
            return false;
        }

        rt.baseline.remove(target.rel);
        rt.last_observed.remove(target.rel);
        rt.pending_local.remove(target.rel);

        let _ = self.enqueue_and_track_conflict_copy(
            rt,
            FileTarget {
                rel: &conflict_rel,
                abs_path: &conflict_abs,
                drive_path: &conflict_drive,
            },
            lstat,
            local_sha,
            epoch_ms,
            report,
        );

        self.record_error(
            ErrorCategory::Conflict,
            Some(target.drive_path.to_owned()),
            format!(
                "remote deleted '{}' while local edits existed; preserved local version as '{conflict_drive}'",
                target.drive_path
            ),
            epoch_ms,
        );
        report.conflicts += 1;
        true
    }

    fn allocate_conflict_paths(
        &self,
        rt: &FolderRuntime,
        drive_path: &str,
        epoch_ms: i64,
    ) -> Option<(String, String, PathBuf)> {
        let date = format_utc_date_yyyy_mm_dd(epoch_ms);
        let base_drive = conflict_copy_path(drive_path, &self.options.pc_name, &date);
        let prefix = format!("{}/", rt.config.remote_path.trim_end_matches('/'));
        let base_rel = base_drive.strip_prefix(&prefix)?;

        let mut candidate_drive = base_drive.clone();
        let mut candidate_rel = base_rel.to_owned();
        let mut candidate_abs = join_rel(&rt.local_root, &candidate_rel);
        let mut suffix = 2u32;
        while candidate_abs.exists() || rt.baseline.contains_key(&candidate_rel) {
            candidate_drive = with_numeric_suffix(&base_drive, suffix);
            candidate_drive
                .strip_prefix(&prefix)?
                .clone_into(&mut candidate_rel);
            candidate_abs = join_rel(&rt.local_root, &candidate_rel);
            suffix = suffix.saturating_add(1);
        }
        Some((candidate_rel, candidate_drive, candidate_abs))
    }

    fn enqueue_and_track_conflict_copy(
        &self,
        rt: &mut FolderRuntime,
        conflict: FileTarget<'_>,
        lstat: LocalStat,
        local_sha: &str,
        epoch_ms: i64,
        report: &mut FolderSyncReport,
    ) -> bool {
        if let Err(msg) = self.check_size_limit(lstat.size) {
            self.record_oversized_once(rt, conflict, lstat, msg, epoch_ms, report);
        } else if let Err(err) =
            self.backend
                .enqueue_upload(conflict.abs_path, conflict.drive_path, false, true)
        {
            self.record_error(
                ErrorCategory::SyncFailed,
                Some(conflict.drive_path.to_owned()),
                format!(
                    "failed to enqueue conflict copy '{}': {err}",
                    conflict.drive_path
                ),
                epoch_ms,
            );
            return false;
        }

        let conflict_mtime = file_mtime_ms(conflict.abs_path).unwrap_or(lstat.mtime_ms);
        rt.baseline.insert(
            conflict.rel.to_owned(),
            BaselineEntry {
                is_folder: false,
                sha256: None,
                pending_upload_sha: Some(local_sha.to_owned()),
                size: lstat.size,
                local_mtime_ms: conflict_mtime,
                remote_mtime_ms: conflict_mtime,
            },
        );
        rt.last_observed.insert(
            conflict.rel.to_owned(),
            LocalStat {
                is_folder: false,
                size: lstat.size,
                mtime_ms: conflict_mtime,
            },
        );
        true
    }

    fn is_debounced(&self, rt: &FolderRuntime, rel: &str, now: Instant) -> bool {
        rt.pending_local
            .get(rel)
            .is_none_or(|ts| now.saturating_duration_since(*ts) >= self.options.debounce)
    }

    fn check_size_limit(&self, size: u64) -> Result<(), String> {
        let is_premium = self.backend.is_premium();
        validate_writeback_size(size, is_premium)?;
        let backend_limit = self.backend.max_file_size();
        if size > backend_limit {
            let tier = if is_premium {
                "Telegram Premium (4 GB)"
            } else {
                "Standard Telegram (2 GB)"
            };
            return Err(format!(
                "file size ({size} bytes) exceeds ADR-0003 {tier} limit ({backend_limit} bytes)"
            ));
        }
        Ok(())
    }

    fn record_oversized_once(
        &self,
        rt: &mut FolderRuntime,
        target: FileTarget<'_>,
        lstat: LocalStat,
        message: String,
        epoch_ms: i64,
        report: &mut FolderSyncReport,
    ) {
        rt.pending_local.remove(target.rel);
        let sig = (lstat.size, lstat.mtime_ms);
        if rt.logged_oversized.get(target.rel).copied() != Some(sig) {
            rt.logged_oversized.insert(target.rel.to_owned(), sig);
            self.record_error(
                ErrorCategory::FileTooLarge,
                Some(target.drive_path.to_owned()),
                format!("skipped '{}': {message}", target.drive_path),
                epoch_ms,
            );
            report.skipped_too_large += 1;
        }
    }

    fn record_error(
        &self,
        category: ErrorCategory,
        path: Option<String>,
        message: String,
        timestamp_ms: i64,
    ) {
        (self.error_reporter)(ErrorLogEntry {
            id: 0,
            timestamp_ms,
            category,
            path,
            message,
        });
    }
}

fn collect_all_file_rels(
    local_items: &BTreeMap<String, LocalStat>,
    remote_items: &BTreeMap<String, RemoteItem>,
    baseline: &BTreeMap<String, BaselineEntry>,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for (rel, st) in local_items {
        if !st.is_folder {
            out.insert(rel.clone());
        }
    }
    for (rel, item) in remote_items {
        if !item.is_folder {
            out.insert(rel.clone());
        }
    }
    for (rel, base) in baseline {
        if !base.is_folder {
            out.insert(rel.clone());
        }
    }
    out
}

fn accumulate_report(total: &mut FolderSyncReport, part: FolderSyncReport) {
    total.deduplicated += part.deduplicated;
    total.uploaded += part.uploaded;
    total.downloaded += part.downloaded;
    total.renamed += part.renamed;
    total.trashed_remote += part.trashed_remote;
    total.deleted_local += part.deleted_local;
    total.conflicts += part.conflicts;
    total.skipped_too_large += part.skipped_too_large;
    total.deferred += part.deferred;
}

fn folder_scope(cfg: &SyncFolderConfig) -> GuardScope {
    GuardScope::LocalFolder {
        local_path: cfg.local_path.clone(),
        remote_path: cfg.remote_path.clone(),
    }
}

fn folder_baseline_key(cfg: &SyncFolderConfig) -> String {
    format!(
        "{}|{}",
        normalize_local_path_key(&cfg.local_path),
        cfg.remote_path
    )
}

fn with_numeric_suffix(drive_path: &str, n: u32) -> String {
    let trimmed = drive_path.trim_end_matches('/');
    let (parent, leaf) = match trimmed.rsplit_once('/') {
        Some((dir, name)) => (dir, name),
        None => ("", trimmed),
    };
    let (stem, dot_ext) = match leaf.rfind('.') {
        Some(dot) if dot > 0 && dot + 1 < leaf.len() => (&leaf[..dot], &leaf[dot..]),
        _ => (leaf, ""),
    };
    if parent.is_empty() {
        format!("/{stem} ({n}){dot_ext}")
    } else {
        format!("{parent}/{stem} ({n}){dot_ext}")
    }
}

fn disambiguate_remote_path(base_remote: &str, existing: &[SyncFolderConfig]) -> String {
    if !existing
        .iter()
        .any(|f| remote_paths_overlap(&f.remote_path, base_remote))
    {
        return base_remote.to_owned();
    }
    for suffix in 2u32..10_000 {
        let candidate = format!("{base_remote} ({suffix})");
        if !existing
            .iter()
            .any(|f| remote_paths_overlap(&f.remote_path, &candidate))
        {
            return candidate;
        }
    }
    base_remote.to_owned()
}

fn validate_and_normalize_folders(
    folders: &[SyncFolderConfig],
    pc_name: &str,
    mounted_virtual_drive: Option<&str>,
) -> Result<Vec<SyncFolderConfig>, FolderSyncError> {
    let mut normalized: Vec<SyncFolderConfig> = Vec::with_capacity(folders.len());
    let mut local_keys: Vec<String> = Vec::with_capacity(folders.len());
    let mut remote_keys: Vec<String> = Vec::with_capacity(folders.len());

    let vdrive_key = mounted_virtual_drive
        .map(normalize_local_path_key)
        .filter(|k| !k.is_empty());

    for folder in folders {
        let local_trimmed = folder.local_path.trim();
        let local_path = Path::new(local_trimmed);
        if local_trimmed.is_empty() || !local_path.is_absolute() {
            return Err(FolderSyncError::InvalidConfig(format!(
                "local sync folder '{}' must be an absolute path",
                folder.local_path
            )));
        }

        let local_key = normalize_local_path_key(local_trimmed);
        if let Some(ref vd) = vdrive_key
            && local_paths_overlap(&local_key, vd)
        {
            return Err(FolderSyncError::InvalidConfig(format!(
                "local sync folder '{local_trimmed}' cannot overlap mounted ARC Drive virtual volume"
            )));
        }

        for existing in &local_keys {
            if local_paths_overlap(&local_key, existing) {
                return Err(FolderSyncError::InvalidConfig(format!(
                    "local sync folder '{local_trimmed}' overlaps an already configured sync folder"
                )));
            }
        }

        let remote_opt =
            (!folder.remote_path.trim().is_empty()).then_some(folder.remote_path.as_str());
        let remote_canonical = resolve_remote_folder_path(local_path, remote_opt, pc_name)
            .map_err(|err| FolderSyncError::InvalidConfig(err.to_string()))?;
        let remote_key = remote_canonical.to_ascii_lowercase();
        for existing in &remote_keys {
            if remote_paths_overlap(&remote_key, existing) {
                return Err(FolderSyncError::InvalidConfig(format!(
                    "remote ARC Drive path '{remote_canonical}' overlaps another configured sync folder"
                )));
            }
        }

        local_keys.push(local_key);
        remote_keys.push(remote_key);
        normalized.push(SyncFolderConfig {
            local_path: local_trimmed.to_owned(),
            remote_path: remote_canonical,
            enabled: folder.enabled,
            smart_synced: folder.smart_synced
                || crate::smart_sync::is_path_directory_link(local_path),
        });
    }

    Ok(normalized)
}

fn start_folder_watcher(
    local_root: &Path,
    wake: Option<WakeCallback>,
) -> (
    Option<RecommendedWatcher>,
    Option<flume::Receiver<(String, Instant)>>,
) {
    let (tx, rx) = flume::unbounded::<(String, Instant)>();
    let root = local_root.to_path_buf();
    let res = notify::recommended_watcher(move |event: notify::Result<NotifyEvent>| {
        if let Ok(ev) = event {
            let observed_at = Instant::now();
            let mut sent_any = false;
            for path in ev.paths {
                if let Some(rel) = to_rel_posix(&root, &path) {
                    let _ = tx.send((rel, observed_at));
                    sent_any = true;
                }
            }
            if sent_any && let Some(ref wake_cb) = wake {
                wake_cb();
            }
        }
    });
    let Ok(mut watcher) = res else {
        return (None, None);
    };
    if let Err(err) = watcher.watch(local_root, RecursiveMode::Recursive) {
        log::warn!(
            "arke-syncd could not watch local folder '{}': {err}",
            local_root.display()
        );
        return (None, None);
    }
    (Some(watcher), Some(rx))
}

fn drain_watcher_events(rt: &mut FolderRuntime, matcher: &IgnoreMatcher) {
    let Some(ref rx) = rt.watch_rx else {
        return;
    };
    while let Ok((rel, observed_at)) = rx.try_recv() {
        let abs = join_rel(&rt.local_root, &rel);
        let is_dir = abs.is_dir();
        if matcher.is_ignored(&rel, is_dir) {
            continue;
        }
        rt.pending_local.insert(rel, observed_at);
    }
}

fn scan_local_tree(local_root: &Path, matcher: &IgnoreMatcher) -> BTreeMap<String, LocalStat> {
    let mut out = BTreeMap::new();
    let mut stack = vec![local_root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            // Skip reparse points / symlinks to avoid circular traversal outside the synced folder.
            if meta.file_type().is_symlink() {
                continue;
            }
            let is_dir = meta.is_dir();
            let Some(rel) = to_rel_posix(local_root, &path) else {
                continue;
            };
            if matcher.is_ignored(&rel, is_dir) {
                continue;
            }
            let mtime_ms = metadata_mtime_ms(&meta).unwrap_or(0);
            out.insert(
                rel,
                LocalStat {
                    is_folder: is_dir,
                    size: if is_dir { 0 } else { meta.len() },
                    mtime_ms,
                },
            );
            if is_dir {
                stack.push(path);
            }
        }
    }
    out
}

fn update_local_debounce(
    rt: &mut FolderRuntime,
    local_items: &BTreeMap<String, LocalStat>,
    now: Instant,
) {
    // 1. Detect new or modified local files/folders.
    for (rel, stat) in local_items {
        let differs_from_baseline = rt.baseline.get(rel).is_none_or(|b| {
            b.is_folder != stat.is_folder
                || (!stat.is_folder && (b.size != stat.size || b.local_mtime_ms != stat.mtime_ms))
        });
        let changed_since_last_scan = rt.last_observed.get(rel).copied() != Some(*stat);
        if differs_from_baseline && changed_since_last_scan {
            rt.pending_local.insert(rel.clone(), now);
        }
        rt.last_observed.insert(rel.clone(), *stat);
    }

    // 2. Detect newly deleted baseline items.
    let missing_baseline: Vec<String> = rt
        .baseline
        .keys()
        .filter(|rel| !local_items.contains_key(*rel))
        .cloned()
        .collect();
    for rel in missing_baseline {
        if rt.last_observed.remove(&rel).is_some() || !rt.pending_local.contains_key(&rel) {
            rt.pending_local.entry(rel).or_insert(now);
        }
    }

    // Prune stale `last_observed` entries for untracked files that disappeared.
    rt.last_observed
        .retain(|rel, _| local_items.contains_key(rel));
}

fn to_rel_posix(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        let s = comp.as_os_str().to_str()?;
        if !s.is_empty() {
            parts.push(s);
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

fn join_rel(root: &Path, rel: &str) -> PathBuf {
    let mut out = root.to_path_buf();
    for part in rel.split('/').filter(|p| !p.is_empty()) {
        out.push(part);
    }
    out
}

fn join_remote(remote_root: &str, rel: &str) -> String {
    format!(
        "{}/{}",
        remote_root.trim_end_matches('/'),
        rel.trim_start_matches('/')
    )
}

fn parent_rel_path(rel: &str) -> Option<&str> {
    rel.rsplit_once('/')
        .map(|(parent, _)| parent)
        .filter(|p| !p.is_empty())
}

fn metadata_mtime_ms(meta: &fs::Metadata) -> Option<i64> {
    meta.modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
}

fn file_mtime_ms(path: &Path) -> Option<i64> {
    let meta = fs::metadata(path).ok()?;
    metadata_mtime_ms(&meta)
}

fn rename_with_copy_fallback(tmp: &Path, dest: &Path) -> std::io::Result<()> {
    if let Err(rename_err) = fs::rename(tmp, dest) {
        let copy_res = fs::copy(tmp, dest).map(|_| ());
        let _ = fs::remove_file(tmp);
        return copy_res.map_err(|copy_err| {
            std::io::Error::other(format!(
                "rename failed ({rename_err}); fallback copy failed ({copy_err})"
            ))
        });
    }
    Ok(())
}

fn atomic_copy_to_local(src: &Path, dest: &Path) -> std::io::Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_name = format!(".arke-sync-{pid}-{seq}.tmp");
    let tmp_path = dest
        .parent()
        .map_or_else(|| PathBuf::from(&tmp_name), |p| p.join(&tmp_name));
    if let Err(err) = fs::copy(src, &tmp_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    rename_with_copy_fallback(&tmp_path, dest)
}

fn load_json_file<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn save_json_atomic<T: Serialize>(path: &Path, value: &T) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("json.{seq}.tmp"));
    fs::write(&tmp, bytes)?;
    rename_with_copy_fallback(&tmp, path)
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
    use std::fs;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use arke_remote::tg_store::hash_bytes;
    use parking_lot::Mutex;

    use super::*;
    use crate::ignore::ARKEIGNORE_FILENAME;
    use crate::proto::{ErrorCategory, ErrorLogEntry};

    #[derive(Clone, Debug)]
    struct StoredRemote {
        is_folder: bool,
        bytes: Vec<u8>,
        sha256: Option<String>,
        modified_at_ms: i64,
        message_id: i64,
    }

    struct InMemoryFolderBackend {
        max_file_size: u64,
        is_premium: bool,
        online: AtomicBool,
        next_msg_id: Mutex<i64>,
        nodes: Mutex<BTreeMap<String, StoredRemote>>,
        trashed_nodes: Mutex<BTreeMap<String, StoredRemote>>,
        trash: Mutex<Vec<String>>,
        uploads: Mutex<Vec<(String, Vec<u8>, bool)>>,
        renames: Mutex<Vec<(String, String)>>,
        dedup_hits: AtomicUsize,
        downloads: AtomicUsize,
    }

    impl InMemoryFolderBackend {
        fn new(max_file_size: u64, is_premium: bool) -> Arc<Self> {
            Arc::new(Self {
                max_file_size,
                is_premium,
                online: AtomicBool::new(true),
                next_msg_id: Mutex::new(100),
                nodes: Mutex::new(BTreeMap::new()),
                trashed_nodes: Mutex::new(BTreeMap::new()),
                trash: Mutex::new(Vec::new()),
                uploads: Mutex::new(Vec::new()),
                renames: Mutex::new(Vec::new()),
                dedup_hits: AtomicUsize::new(0),
                downloads: AtomicUsize::new(0),
            })
        }

        fn put_remote_file(&self, drive_path: &str, bytes: &[u8], mtime_ms: i64) -> i64 {
            let mut next = self.next_msg_id.lock();
            let id = *next;
            *next += 1;
            drop(next);
            let sha = hash_bytes(bytes);
            self.nodes.lock().insert(
                drive_path.to_owned(),
                StoredRemote {
                    is_folder: false,
                    bytes: bytes.to_vec(),
                    sha256: Some(sha),
                    modified_at_ms: mtime_ms,
                    message_id: id,
                },
            );
            id
        }

        fn remove_remote(&self, drive_path: &str) {
            self.nodes.lock().remove(drive_path);
        }

        fn remote_bytes(&self, drive_path: &str) -> Option<Vec<u8>> {
            self.nodes.lock().get(drive_path).map(|n| n.bytes.clone())
        }
    }

    impl FolderSyncBackend for InMemoryFolderBackend {
        fn max_file_size(&self) -> u64 {
            self.max_file_size
        }

        fn is_premium(&self) -> bool {
            self.is_premium
        }

        fn is_remote_ready(&self) -> bool {
            self.online.load(Ordering::SeqCst)
        }

        fn list_remote_subtree(&self, remote_root: &str) -> Result<Vec<RemoteItem>, String> {
            let prefix = format!("{}/", remote_root.trim_end_matches('/'));
            let guard = self.nodes.lock();
            let mut out = Vec::new();
            for (path, node) in guard.iter() {
                if path.starts_with(&prefix) {
                    out.push(RemoteItem {
                        drive_path: path.clone(),
                        is_folder: node.is_folder,
                        size: node.bytes.len() as u64,
                        modified_at_ms: node.modified_at_ms,
                        sha256: node.sha256.clone(),
                        telegram_message_id: (!node.is_folder).then_some(node.message_id),
                    });
                }
            }
            drop(guard);
            Ok(out)
        }

        fn ensure_remote_folder(&self, drive_path: &str) -> Result<(), String> {
            let mut guard = self.nodes.lock();
            guard
                .entry(drive_path.to_owned())
                .or_insert_with(|| StoredRemote {
                    is_folder: true,
                    bytes: Vec::new(),
                    sha256: None,
                    modified_at_ms: 1_000,
                    message_id: 0,
                });
            drop(guard);
            Ok(())
        }

        fn link_dedup_if_available(
            &self,
            drive_path: &str,
            local_path: &Path,
            sha256: &str,
            _size: u64,
            mtime_ms: i64,
        ) -> Result<Option<i64>, String> {
            let bytes = fs::read(local_path).map_err(|e| e.to_string())?;
            let mut guard = self.nodes.lock();
            let existing_match = guard
                .values()
                .find(|n| !n.is_folder && n.message_id > 0 && n.sha256.as_deref() == Some(sha256))
                .map(|n| n.message_id);
            let Some(msg_id) = existing_match else {
                return Ok(None);
            };
            guard.insert(
                drive_path.to_owned(),
                StoredRemote {
                    is_folder: false,
                    bytes,
                    sha256: Some(sha256.to_owned()),
                    modified_at_ms: mtime_ms,
                    message_id: msg_id,
                },
            );
            drop(guard);
            self.dedup_hits.fetch_add(1, Ordering::SeqCst);
            Ok(Some(msg_id))
        }

        fn enqueue_upload(
            &self,
            local_path: &Path,
            target_drive_path: &str,
            _is_live_edit: bool,
            keep_both: bool,
        ) -> Result<(), String> {
            let bytes = fs::read(local_path).map_err(|e| e.to_string())?;
            self.uploads
                .lock()
                .push((target_drive_path.to_owned(), bytes.clone(), keep_both));
            if self.online.load(Ordering::SeqCst) {
                let _ = self.put_remote_file(target_drive_path, &bytes, 2_000);
            }
            Ok(())
        }

        fn rename_remote(&self, from_drive_path: &str, to_drive_path: &str) -> Result<(), String> {
            let mut guard = self.nodes.lock();
            let node = guard
                .remove(from_drive_path)
                .ok_or_else(|| format!("missing remote path {from_drive_path}"))?;
            guard.insert(to_drive_path.to_owned(), node);
            drop(guard);
            self.renames
                .lock()
                .push((from_drive_path.to_owned(), to_drive_path.to_owned()));
            Ok(())
        }

        fn move_remote_to_trash(&self, drive_path: &str) -> Result<(), String> {
            let prefix = format!("{drive_path}/");
            let mut guard = self.nodes.lock();
            let removed: Vec<(String, StoredRemote)> = guard
                .iter()
                .filter(|(k, _)| *k == drive_path || k.starts_with(&prefix))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            guard.retain(|k, _| k != drive_path && !k.starts_with(&prefix));
            drop(guard);
            let mut trashed = self.trashed_nodes.lock();
            for (k, v) in removed {
                trashed.insert(k, v);
            }
            drop(trashed);
            self.trash.lock().push(drive_path.to_owned());
            Ok(())
        }

        fn restore_remote_from_trash(&self, drive_path: &str) -> Result<bool, String> {
            let maybe = self.trashed_nodes.lock().remove(drive_path);
            let Some(node) = maybe else {
                return Ok(false);
            };
            self.nodes.lock().insert(drive_path.to_owned(), node);
            Ok(true)
        }

        fn download_remote_file(
            &self,
            drive_path: &str,
            dest_local_path: &Path,
        ) -> Result<(), String> {
            let bytes = self
                .nodes
                .lock()
                .get(drive_path)
                .map(|n| n.bytes.clone())
                .ok_or_else(|| format!("missing remote file {drive_path}"))?;
            if let Some(parent) = dest_local_path.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            fs::write(dest_local_path, bytes).map_err(|e| e.to_string())?;
            self.downloads.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    fn make_manager(
        backend: Arc<InMemoryFolderBackend>,
        unlocked: Arc<AtomicBool>,
        errors: Arc<Mutex<Vec<ErrorLogEntry>>>,
        state_path: Option<PathBuf>,
    ) -> LocalFolderSyncManager {
        LocalFolderSyncManager::new(
            backend,
            FolderSyncOptions {
                debounce: Duration::from_secs(2),
                pc_name: "DEVBOX".to_owned(),
                state_path,
                config_path: None,
                watch_fs: false,
            },
            Arc::new(move |_| unlocked.load(Ordering::SeqCst)),
            Arc::new(move |entry| errors.lock().push(entry)),
        )
    }

    #[test]
    fn local_create_edit_debounces_checks_unlock_deduplicates_and_syncs_remote_back() {
        let dir = tempfile::tempdir().unwrap();
        let local_root = dir.path().join("Projects");
        fs::create_dir_all(&local_root).unwrap();

        let backend = InMemoryFolderBackend::new(2_000 * 1024 * 1024, false);
        let unlocked = Arc::new(AtomicBool::new(false));
        let errors = Arc::new(Mutex::new(Vec::new()));
        let mgr = make_manager(
            Arc::clone(&backend),
            Arc::clone(&unlocked),
            Arc::clone(&errors),
            Some(dir.path().join("state.json")),
        );
        mgr.set_config(
            vec![SyncFolderConfig {
                local_path: local_root.display().to_string(),
                remote_path: "/Computers/DEVBOX/Projects".to_owned(),
                enabled: true,
                smart_synced: false,
            }],
            vec![],
        )
        .unwrap();

        backend.put_remote_file("/Archive/shared.txt", b"shared-payload", 1_000);

        let file_a = local_root.join("alpha.txt");
        fs::write(&file_a, b"v1-body").unwrap();
        let t0 = Instant::now();

        let r0 = mgr.sync_once_at(t0, 1_700_000_000_000, true);
        assert_eq!(r0.uploaded, 0);
        assert!(mgr.has_pending_local());

        let r1 = mgr.sync_once_at(t0 + Duration::from_secs(1), 1_700_000_001_000, true);
        assert_eq!(r1.uploaded, 0);

        let r2 = mgr.sync_once_at(t0 + Duration::from_secs(3), 1_700_000_003_000, true);
        assert_eq!(r2.uploaded, 0);
        assert!(r2.deferred >= 1);

        unlocked.store(true, Ordering::SeqCst);
        let r3 = mgr.sync_once_at(t0 + Duration::from_secs(4), 1_700_000_004_000, true);
        assert_eq!(r3.uploaded, 1);
        assert_eq!(
            backend.remote_bytes("/Computers/DEVBOX/Projects/alpha.txt"),
            Some(b"v1-body".to_vec())
        );

        let dedup_file = local_root.join("dup.txt");
        fs::write(&dedup_file, b"shared-payload").unwrap();
        let uploads_before = backend.uploads.lock().len();
        let _ = mgr.sync_once_at(t0 + Duration::from_secs(5), 1_700_000_005_000, true);
        let r_dedup = mgr.sync_once_at(t0 + Duration::from_secs(8), 1_700_000_008_000, true);
        assert_eq!(r_dedup.deduplicated, 1);
        assert_eq!(backend.uploads.lock().len(), uploads_before);
        assert_eq!(backend.dedup_hits.load(Ordering::SeqCst), 1);

        backend.put_remote_file(
            "/Computers/DEVBOX/Projects/sub/from_cloud.txt",
            b"cloud-v1",
            9_000,
        );
        let uploads_before_dl = backend.uploads.lock().len();
        let r_dl = mgr.sync_once_at(t0 + Duration::from_secs(9), 1_700_000_009_000, true);
        assert_eq!(r_dl.downloaded, 1);
        assert_eq!(
            fs::read(local_root.join("sub").join("from_cloud.txt")).unwrap(),
            b"cloud-v1"
        );
        let r_echo = mgr.sync_once_at(t0 + Duration::from_secs(15), 1_700_000_015_000, true);
        assert_eq!(r_echo.uploaded, 0);
        assert_eq!(backend.uploads.lock().len(), uploads_before_dl);
    }

    #[test]
    fn local_rename_moves_remote_and_local_delete_moves_to_trash_while_remote_delete_checks_conflicts()
     {
        let dir = tempfile::tempdir().unwrap();
        let local_root = dir.path().join("Docs");
        fs::create_dir_all(&local_root).unwrap();

        let backend = InMemoryFolderBackend::new(2_000 * 1024 * 1024, false);
        let unlocked = Arc::new(AtomicBool::new(true));
        let errors = Arc::new(Mutex::new(Vec::new()));
        let mgr = make_manager(
            Arc::clone(&backend),
            Arc::clone(&unlocked),
            Arc::clone(&errors),
            None,
        );
        mgr.set_config(
            vec![SyncFolderConfig {
                local_path: local_root.display().to_string(),
                remote_path: "/Computers/DEVBOX/Docs".to_owned(),
                enabled: true,
                smart_synced: false,
            }],
            vec![],
        )
        .unwrap();

        let t0 = Instant::now();
        fs::write(local_root.join("one.txt"), b"payload-one").unwrap();
        fs::write(local_root.join("two.txt"), b"payload-two").unwrap();
        fs::write(local_root.join("clean.txt"), b"payload-clean").unwrap();
        fs::write(local_root.join("dirty.txt"), b"payload-dirty-v1").unwrap();
        let _ = mgr.sync_once_at(t0, 1_700_000_000_000, true);
        let r_init = mgr.sync_once_at(t0 + Duration::from_secs(3), 1_700_000_003_000, true);
        assert_eq!(r_init.uploaded, 4);

        // 1. Local rename `one.txt` -> `renamed.txt` calls rename_remote without re-uploading.
        let uploads_before = backend.uploads.lock().len();
        fs::rename(local_root.join("one.txt"), local_root.join("renamed.txt")).unwrap();
        let _ = mgr.sync_once_at(t0 + Duration::from_secs(4), 1_700_000_004_000, true);
        let r_ren = mgr.sync_once_at(t0 + Duration::from_secs(7), 1_700_000_007_000, true);
        assert_eq!(r_ren.renamed, 1);
        assert_eq!(backend.uploads.lock().len(), uploads_before);
        assert_eq!(
            backend.remote_bytes("/Computers/DEVBOX/Docs/renamed.txt"),
            Some(b"payload-one".to_vec())
        );

        // 2. Local delete `two.txt` moves remote item to 30-day virtual Trash.
        fs::remove_file(local_root.join("two.txt")).unwrap();
        let _ = mgr.sync_once_at(t0 + Duration::from_secs(8), 1_700_000_008_000, true);
        let r_del = mgr.sync_once_at(t0 + Duration::from_secs(11), 1_700_000_011_000, true);
        assert_eq!(r_del.trashed_remote, 1);
        assert!(
            backend
                .trash
                .lock()
                .contains(&"/Computers/DEVBOX/Docs/two.txt".to_owned())
        );

        // 3. Remote delete of unmodified `clean.txt` deletes local safely; remote delete of
        //    locally edited `dirty.txt` preserves local edit as a conflict copy instead of deleting!
        backend.remove_remote("/Computers/DEVBOX/Docs/clean.txt");
        backend.remove_remote("/Computers/DEVBOX/Docs/dirty.txt");
        fs::write(local_root.join("dirty.txt"), b"payload-dirty-LOCAL-EDIT").unwrap();

        let date_ms = 1_797_465_600_000i64; // 2026-12-17
        let r_rem_first = mgr.sync_once_at(t0 + Duration::from_secs(12), date_ms, true);
        let r_rem_second = mgr.sync_once_at(t0 + Duration::from_secs(15), date_ms, true);
        assert_eq!(r_rem_first.deleted_local + r_rem_second.deleted_local, 1);
        assert!(!local_root.join("clean.txt").exists());
        assert_eq!(r_rem_first.conflicts + r_rem_second.conflicts, 1);
        let conflict_local = local_root.join("dirty (conflict DEVBOX 2026-12-17).txt");
        assert!(
            conflict_local.exists(),
            "local edit must be preserved as conflict copy when remote deletes"
        );
        assert_eq!(
            fs::read(&conflict_local).unwrap(),
            b"payload-dirty-LOCAL-EDIT"
        );
        assert_eq!(
            backend.remote_bytes("/Computers/DEVBOX/Docs/dirty (conflict DEVBOX 2026-12-17).txt"),
            Some(b"payload-dirty-LOCAL-EDIT".to_vec())
        );
        assert!(
            errors
                .lock()
                .iter()
                .any(|e| e.category == ErrorCategory::Conflict)
        );
    }

    #[test]
    fn offline_dual_edit_preserves_both_versions_and_oversized_and_ignored_files_are_handled() {
        let dir = tempfile::tempdir().unwrap();
        let local_root = dir.path().join("Work");
        fs::create_dir_all(&local_root).unwrap();

        let backend = InMemoryFolderBackend::new(2_000 * 1024 * 1024, false);
        let unlocked = Arc::new(AtomicBool::new(true));
        let errors = Arc::new(Mutex::new(Vec::new()));
        let mgr = make_manager(
            Arc::clone(&backend),
            Arc::clone(&unlocked),
            Arc::clone(&errors),
            None,
        );
        fs::write(local_root.join(ARKEIGNORE_FILENAME), "*.log\nbuild/\n").unwrap();
        mgr.set_config(
            vec![SyncFolderConfig {
                local_path: local_root.display().to_string(),
                remote_path: "/Work".to_owned(),
                enabled: true,
                smart_synced: false,
            }],
            vec!["*.bak".to_owned()],
        )
        .unwrap();

        let t0 = Instant::now();
        fs::write(local_root.join("~$budget.docx"), b"lock").unwrap();
        fs::write(local_root.join("temp.tmp"), b"tmp").unwrap();
        fs::write(local_root.join("dl.part"), b"part").unwrap();
        fs::write(local_root.join("chrome.crdownload"), b"cr").unwrap();
        fs::write(local_root.join("Thumbs.db"), b"thumbs").unwrap();
        fs::write(local_root.join("desktop.ini"), b"ini").unwrap();
        fs::write(local_root.join("debug.log"), b"log").unwrap();
        fs::write(local_root.join("old.bak"), b"bak").unwrap();
        fs::create_dir_all(local_root.join("build")).unwrap();
        fs::write(local_root.join("build").join("out.bin"), b"bin").unwrap();
        fs::write(local_root.join("spec.md"), b"base-v1").unwrap();

        let _ = mgr.sync_once_at(t0, 1_797_465_600_000, true);
        let r_sync = mgr.sync_once_at(t0 + Duration::from_secs(3), 1_797_465_603_000, true);
        assert_eq!(r_sync.uploaded, 2);
        assert!(backend.remote_bytes("/Work/~$budget.docx").is_none());
        assert!(backend.remote_bytes("/Work/debug.log").is_none());
        assert!(backend.remote_bytes("/Work/old.bak").is_none());
        assert!(backend.remote_bytes("/Work/build/out.bin").is_none());

        backend.put_remote_file("/Work/spec.md", b"remote-v2", 1_797_465_610_000);
        fs::write(local_root.join("spec.md"), b"local-v2").unwrap();

        let date_ms = 1_797_465_600_000i64; // 2026-12-17
        let _ = mgr.sync_once_at(t0 + Duration::from_secs(5), date_ms, true);
        let r_conf = mgr.sync_once_at(t0 + Duration::from_secs(8), date_ms, true);
        assert_eq!(r_conf.conflicts, 1);

        assert_eq!(fs::read(local_root.join("spec.md")).unwrap(), b"remote-v2");
        assert_eq!(
            backend.remote_bytes("/Work/spec.md"),
            Some(b"remote-v2".to_vec())
        );
        let conflict_local = local_root.join("spec (conflict DEVBOX 2026-12-17).md");
        assert_eq!(fs::read(&conflict_local).unwrap(), b"local-v2");
        assert_eq!(
            backend.remote_bytes("/Work/spec (conflict DEVBOX 2026-12-17).md"),
            Some(b"local-v2".to_vec())
        );
        assert!(
            errors
                .lock()
                .iter()
                .any(|e| e.category == ErrorCategory::Conflict
                    && e.path.as_deref() == Some("/Work/spec.md"))
        );
    }

    #[test]
    fn rejects_overlapping_and_virtual_drive_folders_and_skips_oversized_files() {
        let dir = tempfile::tempdir().unwrap();
        let folder_a = dir.path().join("Projects");
        let folder_sub = folder_a.join("Sub");
        fs::create_dir_all(&folder_sub).unwrap();

        let backend = InMemoryFolderBackend::new(100, false);
        let unlocked = Arc::new(AtomicBool::new(true));
        let errors = Arc::new(Mutex::new(Vec::new()));
        let mgr = make_manager(
            Arc::clone(&backend),
            Arc::clone(&unlocked),
            Arc::clone(&errors),
            None,
        );
        mgr.set_mounted_virtual_drive(Some(r"A:\".to_owned()));

        assert!(
            mgr.set_config(
                vec![SyncFolderConfig {
                    local_path: r"A:\Docs".to_owned(),
                    remote_path: "/Computers/DEVBOX/Docs".to_owned(),
                    enabled: true,
                    smart_synced: false,
                }],
                vec![],
            )
            .is_err()
        );

        assert!(
            mgr.set_config(
                vec![
                    SyncFolderConfig {
                        local_path: folder_a.display().to_string(),
                        remote_path: "/Computers/DEVBOX/Projects".to_owned(),
                        enabled: true,
                        smart_synced: false,
                    },
                    SyncFolderConfig {
                        local_path: folder_sub.display().to_string(),
                        remote_path: "/Computers/DEVBOX/Sub".to_owned(),
                        enabled: true,
                        smart_synced: false,
                    },
                ],
                vec![],
            )
            .is_err()
        );

        mgr.set_config(
            vec![SyncFolderConfig {
                local_path: folder_a.display().to_string(),
                remote_path: "/Computers/DEVBOX/Projects".to_owned(),
                enabled: true,
                smart_synced: false,
            }],
            vec![],
        )
        .unwrap();

        fs::write(folder_a.join("huge.bin"), vec![b'X'; 150]).unwrap();
        let t0 = Instant::now();
        let _ = mgr.sync_once_at(t0, 1_797_465_600_000, true);
        let r_big = mgr.sync_once_at(t0 + Duration::from_secs(3), 1_797_465_603_000, true);
        assert_eq!(r_big.skipped_too_large, 1);
        assert_eq!(r_big.uploaded, 0);
        assert!(
            backend
                .remote_bytes("/Computers/DEVBOX/Projects/huge.bin")
                .is_none()
        );
        assert_eq!(
            errors
                .lock()
                .iter()
                .filter(|e| e.category == ErrorCategory::FileTooLarge)
                .count(),
            1
        );

        let _ = mgr.sync_once_at(t0 + Duration::from_secs(10), 1_797_465_610_000, true);
        assert_eq!(
            errors
                .lock()
                .iter()
                .filter(|e| e.category == ErrorCategory::FileTooLarge)
                .count(),
            1
        );
    }

    #[test]
    fn persists_baselines_across_restart_and_in_flight_offline_upload_is_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let local_root = dir.path().join("Notes");
        fs::create_dir_all(&local_root).unwrap();
        let state_path = dir.path().join("folder_sync_state.json");
        let config_path = dir.path().join("sync_folders.json");

        let backend = InMemoryFolderBackend::new(2_000 * 1024 * 1024, false);
        let unlocked = Arc::new(AtomicBool::new(true));
        let errors = Arc::new(Mutex::new(Vec::new()));

        let mgr1 = LocalFolderSyncManager::new(
            Arc::clone(&backend) as Arc<dyn FolderSyncBackend>,
            FolderSyncOptions {
                debounce: Duration::from_secs(2),
                pc_name: "DEVBOX".to_owned(),
                state_path: Some(state_path.clone()),
                config_path: Some(config_path.clone()),
                watch_fs: false,
            },
            Arc::new({
                let u = Arc::clone(&unlocked);
                move |_| u.load(Ordering::SeqCst)
            }),
            Arc::new({
                let e = Arc::clone(&errors);
                move |entry| e.lock().push(entry)
            }),
        );
        mgr1.set_config(
            vec![SyncFolderConfig {
                local_path: local_root.display().to_string(),
                remote_path: String::new(), // default -> /Computers/DEVBOX/Notes
                enabled: true,
                smart_synced: false,
            }],
            vec!["*.tmp".to_owned()],
        )
        .unwrap();

        let t0 = Instant::now();
        fs::write(local_root.join("todo.txt"), b"v1").unwrap();
        let _ = mgr1.sync_once_at(t0, 1_797_465_600_000, true);
        let r1 = mgr1.sync_once_at(t0 + Duration::from_secs(3), 1_797_465_603_000, true);
        assert_eq!(r1.uploaded, 1);
        assert_eq!(
            backend.remote_bytes("/Computers/DEVBOX/Notes/todo.txt"),
            Some(b"v1".to_vec())
        );

        // Go offline, edit locally, settle into Upload Queue (backend keeps remote at v1 while offline).
        backend.online.store(false, Ordering::SeqCst);
        fs::write(local_root.join("todo.txt"), b"v2-offline").unwrap();
        let _ = mgr1.sync_once_at(t0 + Duration::from_secs(5), 1_797_465_605_000, false);
        let r_off = mgr1.sync_once_at(t0 + Duration::from_secs(8), 1_797_465_608_000, false);
        assert_eq!(r_off.uploaded, 1);

        // Restart daemon with a fresh manager reading persisted config + baseline!
        drop(mgr1);
        let mgr2 = LocalFolderSyncManager::new(
            Arc::clone(&backend) as Arc<dyn FolderSyncBackend>,
            FolderSyncOptions {
                debounce: Duration::from_secs(2),
                pc_name: "DEVBOX".to_owned(),
                state_path: Some(state_path),
                config_path: Some(config_path),
                watch_fs: false,
            },
            Arc::new(move |_| unlocked.load(Ordering::SeqCst)),
            Arc::new(move |entry| errors.lock().push(entry)),
        );
        let (restored_folders, _) = mgr2.config();
        assert_eq!(restored_folders.len(), 1);
        assert_eq!(restored_folders[0].remote_path, "/Computers/DEVBOX/Notes");

        // Reconnect before Upload Queue finishes: local `v2-offline` MUST NOT be overwritten by stale remote `v1`!
        backend.online.store(true, Ordering::SeqCst);
        let r_reconn = mgr2.sync_once_at(t0 + Duration::from_secs(10), 1_797_465_610_000, true);
        assert_eq!(r_reconn.downloaded, 0);
        assert_eq!(
            fs::read(local_root.join("todo.txt")).unwrap(),
            b"v2-offline"
        );
    }

    #[test]
    fn readonly_file_passes_os_unlock_check_and_syncs_without_spinning() {
        let dir = tempfile::tempdir().unwrap();
        let local_root = dir.path().join("Repo");
        fs::create_dir_all(&local_root).unwrap();
        let ro_file = local_root.join("object.dat");
        fs::write(&ro_file, b"immutable-object").unwrap();
        let mut perms = fs::metadata(&ro_file).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&ro_file, perms).unwrap();

        assert!(
            is_file_unlocked(&ro_file),
            "read-only local files must be detected as unlocked"
        );

        let backend = InMemoryFolderBackend::new(2_000 * 1024 * 1024, false);
        let mgr = LocalFolderSyncManager::new(
            Arc::clone(&backend) as Arc<dyn FolderSyncBackend>,
            FolderSyncOptions {
                debounce: Duration::from_secs(2),
                pc_name: "DEVBOX".to_owned(),
                state_path: None,
                config_path: None,
                watch_fs: false,
            },
            Arc::new(is_file_unlocked),
            Arc::new(|_| {}),
        );
        mgr.set_config(
            vec![SyncFolderConfig {
                local_path: local_root.display().to_string(),
                remote_path: "/Computers/DEVBOX/Repo".to_owned(),
                enabled: true,
                smart_synced: false,
            }],
            vec![],
        )
        .unwrap();

        let t0 = Instant::now();
        let _ = mgr.sync_once_at(t0, 1_797_465_600_000, true);
        let r = mgr.sync_once_at(t0 + Duration::from_secs(3), 1_797_465_603_000, true);
        assert_eq!(r.uploaded, 1);
        assert!(!mgr.has_pending_local());

        // Restore writable bit so tempfile cleanup succeeds cleanly on Windows.
        #[cfg(windows)]
        {
            #[expect(
                clippy::permissions_set_readonly_false,
                reason = "Windows test teardown restores writable attribute for tempfile cleanup"
            )]
            {
                let mut writable = fs::metadata(&ro_file).unwrap().permissions();
                writable.set_readonly(false);
                fs::set_permissions(&ro_file, writable).unwrap();
            }
        }
    }

    #[test]
    fn deleted_local_folder_does_not_trash_conflicted_remote_children_and_second_conflict_is_unique()
     {
        let dir = tempfile::tempdir().unwrap();
        let local_root = dir.path().join("Workspace");
        let sub = local_root.join("Team");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("plan.md"), b"v1").unwrap();

        let backend = InMemoryFolderBackend::new(2_000 * 1024 * 1024, false);
        let unlocked = Arc::new(AtomicBool::new(true));
        let errors = Arc::new(Mutex::new(Vec::new()));
        let mgr = make_manager(
            Arc::clone(&backend),
            Arc::clone(&unlocked),
            Arc::clone(&errors),
            None,
        );
        mgr.set_config(
            vec![SyncFolderConfig {
                local_path: local_root.display().to_string(),
                remote_path: "/Workspace".to_owned(),
                enabled: true,
                smart_synced: false,
            }],
            vec![],
        )
        .unwrap();

        let t0 = Instant::now();
        let date_ms = 1_797_465_600_000i64; // 2026-12-17
        let _ = mgr.sync_once_at(t0, date_ms, true);
        let _ = mgr.sync_once_at(t0 + Duration::from_secs(3), date_ms, true);

        // User deletes entire local `Team/` folder while remote edited `Team/plan.md` to `v2-remote`.
        fs::remove_dir_all(&sub).unwrap();
        backend.put_remote_file("/Workspace/Team/plan.md", b"v2-remote", date_ms + 5_000);

        let _ = mgr.sync_once_at(t0 + Duration::from_secs(5), date_ms, true);
        let r = mgr.sync_once_at(t0 + Duration::from_secs(8), date_ms, true);
        assert_eq!(r.conflicts, 1);
        assert_eq!(r.trashed_remote, 0);
        // Remote folder + conflicted remote file MUST survive and be restored locally!
        assert_eq!(
            backend.remote_bytes("/Workspace/Team/plan.md"),
            Some(b"v2-remote".to_vec())
        );
        assert_eq!(fs::read(sub.join("plan.md")).unwrap(), b"v2-remote");

        // Trigger TWO same-day dual-edit conflicts on `Team/plan.md`: second must NOT overwrite first!
        backend.put_remote_file("/Workspace/Team/plan.md", b"v3-remote", date_ms + 10_000);
        fs::write(sub.join("plan.md"), b"v3-local").unwrap();
        let _ = mgr.sync_once_at(t0 + Duration::from_secs(10), date_ms, true);
        let r_c1 = mgr.sync_once_at(t0 + Duration::from_secs(13), date_ms, true);
        assert_eq!(r_c1.conflicts, 1);

        backend.put_remote_file("/Workspace/Team/plan.md", b"v4-remote", date_ms + 20_000);
        fs::write(sub.join("plan.md"), b"v4-local").unwrap();
        let _ = mgr.sync_once_at(t0 + Duration::from_secs(15), date_ms, true);
        let r_c2 = mgr.sync_once_at(t0 + Duration::from_secs(18), date_ms, true);
        assert_eq!(r_c2.conflicts, 1);

        assert_eq!(
            fs::read(sub.join("plan (conflict DEVBOX 2026-12-17).md")).unwrap(),
            b"v3-local"
        );
        assert_eq!(
            fs::read(sub.join("plan (conflict DEVBOX 2026-12-17) (2).md")).unwrap(),
            b"v4-local"
        );
        assert_eq!(fs::read(sub.join("plan.md")).unwrap(), b"v4-remote");
    }

    #[test]
    fn external_drive_disconnect_pauses_without_deleting_and_reconnect_resumes_cleanly() {
        struct ToggleVolumeProbe(Arc<AtomicBool>);
        impl VolumePresenceProbe for ToggleVolumeProbe {
            fn is_root_available(&self, local_root: &Path) -> bool {
                self.0.load(Ordering::SeqCst) && local_root.is_dir()
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let usb_folder = dir.path().join("ExternalPhotos");
        fs::create_dir_all(&usb_folder).unwrap();

        let backend = InMemoryFolderBackend::new(2_000 * 1024 * 1024, false);
        let unlocked = Arc::new(AtomicBool::new(true));
        let errors = Arc::new(Mutex::new(Vec::new()));
        let mgr = make_manager(
            Arc::clone(&backend),
            Arc::clone(&unlocked),
            Arc::clone(&errors),
            None,
        );
        let mounted = Arc::new(AtomicBool::new(true));
        mgr.set_volume_probe(Arc::new(ToggleVolumeProbe(Arc::clone(&mounted))));
        mgr.set_config(
            vec![SyncFolderConfig {
                local_path: usb_folder.display().to_string(),
                remote_path: "/Computers/DEVBOX/ExternalPhotos".to_owned(),
                enabled: true,
                smart_synced: false,
            }],
            vec![],
        )
        .unwrap();

        let t0 = Instant::now();
        for i in 1..=4 {
            fs::write(usb_folder.join(format!("img{i}.jpg")), format!("img-{i}")).unwrap();
        }
        let _ = mgr.sync_once_at(t0, 1_797_465_600_000, true);
        let r_init = mgr.sync_once_at(t0 + Duration::from_secs(3), 1_797_465_603_000, true);
        assert_eq!(r_init.uploaded, 4);

        // Unplug external drive: sync pauses immediately and ZERO files are deleted/trashed!
        mounted.store(false, Ordering::SeqCst);
        let r_disc = mgr.sync_once_at(t0 + Duration::from_secs(5), 1_797_465_605_000, true);
        assert_eq!(r_disc.trashed_remote, 0);
        assert!(backend.trash.lock().is_empty());
        let paused = mgr.safety_guard().paused_roots();
        assert_eq!(paused.len(), 1);
        assert_eq!(paused[0].reason, RootPauseReason::VolumeDisconnected);
        assert!(
            errors
                .lock()
                .iter()
                .any(|e| e.category == ErrorCategory::SafetyGuard)
        );

        // Reconnect external drive with files intact: resumes normal sync cleanly!
        mounted.store(true, Ordering::SeqCst);
        fs::write(usb_folder.join("img5.jpg"), b"img-5").unwrap();
        let _ = mgr.sync_once_at(t0 + Duration::from_secs(10), 1_797_465_610_000, true);
        assert!(mgr.safety_guard().paused_roots().is_empty());
        let r_resumed = mgr.sync_once_at(t0 + Duration::from_secs(13), 1_797_465_613_000, true);
        assert_eq!(r_resumed.uploaded, 1);
        assert_eq!(
            backend.remote_bytes("/Computers/DEVBOX/ExternalPhotos/img5.jpg"),
            Some(b"img-5".to_vec())
        );
    }

    #[test]
    fn local_and_remote_mass_delete_bursts_pause_and_support_approve_or_reject_restore() {
        let dir = tempfile::tempdir().unwrap();
        let local_root = dir.path().join("Projects");
        fs::create_dir_all(&local_root).unwrap();

        let backend = InMemoryFolderBackend::new(2_000 * 1024 * 1024, false);
        let unlocked = Arc::new(AtomicBool::new(true));
        let errors = Arc::new(Mutex::new(Vec::new()));
        let mgr = make_manager(
            Arc::clone(&backend),
            Arc::clone(&unlocked),
            Arc::clone(&errors),
            None,
        );
        mgr.set_config(
            vec![SyncFolderConfig {
                local_path: local_root.display().to_string(),
                remote_path: "/Computers/DEVBOX/Projects".to_owned(),
                enabled: true,
                smart_synced: false,
            }],
            vec![],
        )
        .unwrap();

        let t0 = Instant::now();
        for i in 1..=6 {
            fs::write(local_root.join(format!("f{i}.txt")), format!("body-{i}")).unwrap();
        }
        let _ = mgr.sync_once_at(t0, 1_797_465_600_000, true);
        let _ = mgr.sync_once_at(t0 + Duration::from_secs(3), 1_797_465_603_000, true);
        // Promote baselines.
        let _ = mgr.sync_once_at(t0 + Duration::from_secs(4), 1_797_465_604_000, true);

        // 1. Delete 4 of 6 local files (66% > 50% in one burst) -> pauses and holds deletions!
        for i in 1..=4 {
            fs::remove_file(local_root.join(format!("f{i}.txt"))).unwrap();
        }
        let _ = mgr.sync_once_at(t0 + Duration::from_secs(6), 1_797_465_606_000, true);
        let r_held = mgr.sync_once_at(t0 + Duration::from_secs(9), 1_797_465_609_000, true);
        assert_eq!(r_held.trashed_remote, 0);
        assert!(backend.trash.lock().is_empty());

        let alerts = mgr.safety_guard().pending_alerts();
        assert_eq!(alerts.len(), 1);
        assert_eq!(
            alerts[0].direction,
            PendingDeleteDirection::LocalToRemoteTrash
        );
        assert_eq!(alerts[0].affected_count, 4);

        // Reject & Restore downloads all 4 files back locally and resumes sync!
        mgr.resolve_mass_delete(alerts[0].id, MassDeleteDecision::RejectAndRestore)
            .unwrap();
        assert!(mgr.safety_guard().pending_alerts().is_empty());
        for i in 1..=4 {
            assert_eq!(
                fs::read(local_root.join(format!("f{i}.txt"))).unwrap(),
                format!("body-{i}").into_bytes()
            );
        }

        // 2. Delete 4 of 6 files remotely -> pauses before deleting local files!
        for i in 1..=4 {
            backend.remove_remote(&format!("/Computers/DEVBOX/Projects/f{i}.txt"));
        }
        let r_rem_held = mgr.sync_once_at(t0 + Duration::from_secs(12), 1_797_465_612_000, true);
        assert_eq!(r_rem_held.deleted_local, 0);
        for i in 1..=4 {
            assert!(local_root.join(format!("f{i}.txt")).exists());
        }
        let rem_alert_id = mgr.safety_guard().pending_alerts()[0].id;
        assert_eq!(
            mgr.safety_guard().pending_alerts()[0].direction,
            PendingDeleteDirection::RemoteToLocalDisk
        );

        // Approve remote deletion -> propagates local removals and resumes!
        mgr.resolve_mass_delete(rem_alert_id, MassDeleteDecision::Approve)
            .unwrap();
        assert!(mgr.safety_guard().pending_alerts().is_empty());
        for i in 1..=4 {
            assert!(!local_root.join(format!("f{i}.txt")).exists());
        }
        assert!(local_root.join("f5.txt").exists());
        assert!(local_root.join("f6.txt").exists());
    }
}
