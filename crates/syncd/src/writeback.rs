//! Debounced writable VFS writeback coordinator: 2–3s debounce, file-unlock check, SHA-256
//! deduplication, ADR-0003 upload size guard, and offline dual-edit conflict preservation.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arke_remote::tg::TelegramDrive;
use arke_remote::tg_ffi::{TdError, validate_file_size};
use arke_remote::tg_store::{CollisionPolicy, EnqueueUpload, hash_file};
use parking_lot::Mutex;

use crate::proto::{ErrorCategory, ErrorLogEntry};
use crate::vfs::VfsWriteObserver;

/// Default debounce duration after the last VFS write before settling into the `Upload Queue`
/// (2–3s per ADR-0005 and Ticket 04).
pub const DEFAULT_WRITEBACK_DEBOUNCE: Duration = Duration::from_millis(2_500);

/// Predicate checking whether a local staging file is unlocked and safe to read/enqueue.
pub type UnlockChecker = Arc<dyn Fn(&Path) -> bool + Send + Sync>;

/// Callback receiving structured [`ErrorLogEntry`] records (oversized files, conflicts, errors).
pub type ErrorLogReporter = Arc<dyn Fn(ErrorLogEntry) + Send + Sync>;

/// Configuration for [`WritebackCoordinator`].
#[derive(Clone, Debug)]
pub struct WritebackConfig {
    /// Quiet period after the last write before settling into `Upload Queue` (default 2.5s).
    pub debounce: Duration,
    /// Local computer name embedded in offline conflict filenames (`conflict <PC-Name> <date>`).
    pub pc_name: String,
}

impl Default for WritebackConfig {
    fn default() -> Self {
        Self {
            debounce: DEFAULT_WRITEBACK_DEBOUNCE,
            pc_name: default_pc_name(),
        }
    }
}

/// Resolves the current machine's computer name for conflict copy naming.
pub fn default_pc_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "PC".to_owned())
}

/// Formats `epoch_ms` as a UTC `YYYY-MM-DD` date string (Howard Hinnant's civil-from-days formula).
pub fn format_utc_date_yyyy_mm_dd(epoch_ms: i64) -> String {
    let days_since_epoch = epoch_ms.div_euclid(86_400_000);
    let z = days_since_epoch + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}")
}

/// Builds the conflict copy path `<name> (conflict <PC-Name> <date>).<ext>` for `drive_path`.
pub fn conflict_copy_path(drive_path: &str, pc_name: &str, date_yyyy_mm_dd: &str) -> String {
    let safe_pc: String = pc_name
        .trim()
        .chars()
        .map(|ch| {
            if matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') || ch.is_control()
            {
                '_'
            } else {
                ch
            }
        })
        .collect();
    let safe_pc = if safe_pc.is_empty() {
        "PC"
    } else {
        safe_pc.as_str()
    };

    let trimmed = drive_path.trim_end_matches('/');
    let (parent, leaf) = match trimmed.rsplit_once('/') {
        Some(("", name)) => ("", name),
        Some((dir, name)) => (dir, name),
        None => ("", trimmed),
    };

    let (stem, dot_ext) = match leaf.rfind('.') {
        Some(dot) if dot > 0 && dot + 1 < leaf.len() => (&leaf[..dot], &leaf[dot..]),
        _ => (leaf, ""),
    };

    let conflict_name = format!("{stem} (conflict {safe_pc} {date_yyyy_mm_dd}){dot_ext}");
    if parent.is_empty() {
        format!("/{conflict_name}")
    } else {
        format!("{parent}/{conflict_name}")
    }
}

/// Validates `size` against the ADR-0003 Telegram upload limit (2000 MiB standard / 4000 MiB
/// Premium), returning a clear diagnostic message on overflow.
pub fn validate_writeback_size(size: u64, is_premium: bool) -> Result<(), String> {
    validate_file_size(size, is_premium).map_err(|err| match err {
        TdError::FileTooLarge {
            size,
            limit,
            is_premium,
        } => {
            let tier = if is_premium {
                "Telegram Premium (4 GB)"
            } else {
                "Standard Telegram (2 GB)"
            };
            format!("file size ({size} bytes) exceeds ADR-0003 {tier} limit ({limit} bytes)")
        }
        other => other.to_string(),
    })
}

/// Checks whether `path` is unlocked and safe to read for upload enqueueing.
///
/// Read-only files (such as `.git/objects/*`) are probed with read-only exclusive sharing on
/// Windows so they are not falsely treated as permanently locked by another process.
pub fn is_file_unlocked(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    let readonly = meta.permissions().readonly();
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        let mut opts = OpenOptions::new();
        opts.read(true).share_mode(0);
        if !readonly {
            opts.write(true);
        }
        opts.open(path).is_ok()
    }
    #[cfg(not(windows))]
    {
        let mut opts = OpenOptions::new();
        opts.read(true);
        if !readonly {
            opts.write(true);
        }
        opts.open(path).is_ok()
    }
}

/// Outcome emitted when settling one pending debounced VFS file write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WritebackOutcome {
    /// File is still held open/locked by an external editor; deferred to a later tick.
    DeferredLocked {
        /// Canonical ARC Drive path.
        drive_path: String,
    },
    /// Content hash matched `base_sha256` with no changes; upload skipped.
    Unchanged {
        /// Canonical ARC Drive path.
        drive_path: String,
    },
    /// Content SHA-256 already existed in active files or `Trash`; linked a new `File Reference`
    /// without re-uploading bytes to Telegram.
    Deduplicated {
        /// Canonical ARC Drive path.
        drive_path: String,
        /// Lowercase hex SHA-256 digest.
        sha256: String,
        /// Existing `Drive Channel` message ID reused.
        telegram_message_id: i64,
    },
    /// Enqueued into the durable SQLite `Upload Queue` for background sync to `Drive Channel`.
    Enqueued {
        /// Canonical ARC Drive path.
        drive_path: String,
        /// Lowercase hex SHA-256 digest.
        sha256: String,
    },
    /// Simultaneous offline local and remote edits detected: remote file preserved untouched and
    /// local edit enqueued as `<name> (conflict <PC-Name> <date>).<ext>`.
    ConflictPreserved {
        /// Original canonical ARC Drive path whose remote version was kept untouched.
        original_path: String,
        /// Conflict copy path enqueued for the local version.
        conflict_path: String,
        /// Lowercase hex SHA-256 digest of the local conflict copy.
        sha256: String,
    },
    /// File exceeded the ADR-0003 limit and was skipped and logged into the daemon Error Log.
    RejectedTooLarge {
        /// Canonical ARC Drive path.
        drive_path: String,
        /// Actual size in bytes.
        size: u64,
        /// Applicable account limit in bytes.
        limit: u64,
    },
    /// Writeback failed with a local I/O or backend error (logged into the daemon Error Log).
    Failed {
        /// Canonical ARC Drive path.
        drive_path: String,
        /// Diagnostic error message.
        error: String,
    },
}

/// Backend sink used by [`WritebackCoordinator`] to check limits, query remote hashes, link
/// deduplicated `File Reference`s, and enqueue durable `Upload Queue` jobs.
pub trait WritebackSink: Send + Sync + 'static {
    /// Maximum allowed single-file upload size in bytes (ADR-0003).
    fn max_file_size(&self) -> u64;

    /// Whether the signed-in account has Telegram Premium upload limits.
    fn is_premium(&self) -> bool;

    /// Returns the current synced remote SHA-256 hash stored in `Metadata Cache` for `drive_path`.
    fn current_remote_sha256(&self, drive_path: &str) -> Result<Option<String>, String>;

    /// Attempts to create a deduplicated `File Reference` for `drive_path` pointing to an existing
    /// `Drive Channel` message with matching `sha256`, skipping network upload.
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
}

/// Production [`WritebackSink`] backed by a live [`TelegramDrive`].
pub struct TelegramWritebackSink {
    drive: Arc<TelegramDrive>,
}

impl TelegramWritebackSink {
    /// Wraps `drive` as a writeback sink.
    pub fn new(drive: Arc<TelegramDrive>) -> Self {
        Self { drive }
    }
}

impl WritebackSink for TelegramWritebackSink {
    fn max_file_size(&self) -> u64 {
        self.drive.max_file_size()
    }

    fn is_premium(&self) -> bool {
        self.drive.is_premium()
    }

    fn current_remote_sha256(&self, drive_path: &str) -> Result<Option<String>, String> {
        self.drive
            .stat_node(drive_path)
            .map(|opt| opt.and_then(|n| n.sha256))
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
}

#[derive(Clone, Debug)]
struct PendingWrite {
    drive_path: String,
    staging_path: PathBuf,
    base_sha256: Option<String>,
    last_modified: Instant,
}

/// Callback invoked when local staging for a `drive_path` can be released (e.g. after conflict
/// preservation, deduplication, or rejection).
pub type StagingReleaseHook = Arc<dyn Fn(&str) + Send + Sync>;

/// Coalesces rapid VFS writes across a 2–3s debounce window, verifies file unlock, enforces
/// ADR-0003 size limits, deduplicates identical SHA-256 content, and enqueues uploads.
pub struct WritebackCoordinator {
    sink: Arc<dyn WritebackSink>,
    config: WritebackConfig,
    unlock_checker: UnlockChecker,
    error_reporter: ErrorLogReporter,
    on_staging_released: Mutex<Option<StagingReleaseHook>>,
    pending: Mutex<BTreeMap<String, PendingWrite>>,
}

impl WritebackCoordinator {
    /// Creates a new [`WritebackCoordinator`].
    pub fn new(
        sink: Arc<dyn WritebackSink>,
        config: WritebackConfig,
        unlock_checker: UnlockChecker,
        error_reporter: ErrorLogReporter,
    ) -> Self {
        Self {
            sink,
            config,
            unlock_checker,
            error_reporter,
            on_staging_released: Mutex::new(None),
            pending: Mutex::new(BTreeMap::new()),
        }
    }

    /// Registers a hook invoked when active local staging for a path should be cleared (e.g.
    /// after conflict preservation or deduplication).
    pub fn set_on_staging_released(&self, hook: StagingReleaseHook) {
        *self.on_staging_released.lock() = Some(hook);
    }

    /// Creates a production [`WritebackCoordinator`] using OS file-unlock detection.
    pub fn with_defaults(sink: Arc<dyn WritebackSink>, error_reporter: ErrorLogReporter) -> Self {
        Self::new(
            sink,
            WritebackConfig::default(),
            Arc::new(is_file_unlocked),
            error_reporter,
        )
    }

    /// Returns the number of currently pending debounced writeback entries.
    pub fn pending_count(&self) -> usize {
        self.pending.lock().len()
    }

    /// Returns `true` when any pending debounced VFS writeback entry matches `drive_path` or a
    /// descendant beneath it (including `"/"`).
    pub fn has_pending_under(&self, drive_path: &str) -> bool {
        let trimmed = drive_path.trim_end_matches('/');
        let pending = self.pending.lock();
        if trimmed.is_empty() || trimmed == "/" {
            return !pending.is_empty();
        }
        let prefix = format!("{trimmed}/");
        pending
            .keys()
            .any(|key| key == trimmed || key.starts_with(&prefix))
    }

    /// Records a local write at an explicit [`Instant`] (deterministic helper for tests).
    pub fn record_modified_at(
        &self,
        drive_path: &str,
        staging_path: &Path,
        base_sha256: Option<&str>,
        at: Instant,
    ) {
        let mut pending = self.pending.lock();
        if let Some(existing) = pending.get_mut(drive_path) {
            existing.staging_path = staging_path.to_path_buf();
            existing.last_modified = at;
            if existing.base_sha256.is_none() {
                existing.base_sha256 = base_sha256.map(str::to_owned);
            }
        } else {
            pending.insert(
                drive_path.to_owned(),
                PendingWrite {
                    drive_path: drive_path.to_owned(),
                    staging_path: staging_path.to_path_buf(),
                    base_sha256: base_sha256.map(str::to_owned),
                    last_modified: at,
                },
            );
        }
    }

    /// Settles all pending entries whose debounce window has elapsed using the current wall clock.
    pub fn flush_due(&self) -> Vec<WritebackOutcome> {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_millis()).ok())
            .unwrap_or(0);
        self.flush_due_at(Instant::now(), now_ms)
    }

    /// Deterministic clock variant of [`Self::flush_due`].
    pub fn flush_due_at(&self, now: Instant, now_epoch_ms: i64) -> Vec<WritebackOutcome> {
        let ready: Vec<PendingWrite> = {
            let pending = self.pending.lock();
            pending
                .values()
                .filter(|entry| {
                    now.saturating_duration_since(entry.last_modified) >= self.config.debounce
                })
                .cloned()
                .collect()
        };

        let mut outcomes = Vec::with_capacity(ready.len());
        for entry in ready {
            if !(self.unlock_checker)(&entry.staging_path) {
                outcomes.push(WritebackOutcome::DeferredLocked {
                    drive_path: entry.drive_path,
                });
                continue;
            }

            // Re-verify the entry wasn't modified/renamed/deleted while we checked unlock.
            let claimed = {
                let mut pending = self.pending.lock();
                match pending.get(&entry.drive_path) {
                    Some(cur) if cur.last_modified == entry.last_modified => {
                        pending.remove(&entry.drive_path)
                    }
                    _ => None,
                }
            };
            let Some(claimed) = claimed else {
                continue;
            };

            outcomes.push(self.settle_entry(&claimed, now_epoch_ms));
        }
        outcomes
    }

    fn settle_entry(&self, entry: &PendingWrite, now_epoch_ms: i64) -> WritebackOutcome {
        let meta = match fs::metadata(&entry.staging_path) {
            Ok(m) => m,
            Err(err) => {
                let msg = format!(
                    "failed to read staged file '{}': {err}",
                    entry.staging_path.display()
                );
                self.emit_error(
                    now_epoch_ms,
                    ErrorCategory::SyncFailed,
                    Some(entry.drive_path.clone()),
                    msg.clone(),
                );
                return WritebackOutcome::Failed {
                    drive_path: entry.drive_path.clone(),
                    error: msg,
                };
            }
        };

        let size = meta.len();
        let limit = self.sink.max_file_size();
        if size > limit {
            let tier = if self.sink.is_premium() {
                "Telegram Premium (4 GB)"
            } else {
                "Standard Telegram (2 GB)"
            };
            let msg = format!(
                "Skipped '{}': file size ({size} bytes) exceeds {tier} limit ({limit} bytes)",
                entry.drive_path
            );
            self.emit_error(
                now_epoch_ms,
                ErrorCategory::FileTooLarge,
                Some(entry.drive_path.clone()),
                msg,
            );
            self.release_staging(&entry.drive_path);
            return WritebackOutcome::RejectedTooLarge {
                drive_path: entry.drive_path.clone(),
                size,
                limit,
            };
        }

        let local_sha256 = match hash_file(&entry.staging_path) {
            Ok(hash) => hash,
            Err(err) => {
                let msg = format!("failed to hash '{}': {err}", entry.drive_path);
                self.emit_error(
                    now_epoch_ms,
                    ErrorCategory::SyncFailed,
                    Some(entry.drive_path.clone()),
                    msg.clone(),
                );
                return WritebackOutcome::Failed {
                    drive_path: entry.drive_path.clone(),
                    error: msg,
                };
            }
        };

        let remote_sha256 = match self.sink.current_remote_sha256(&entry.drive_path) {
            Ok(h) => h,
            Err(err) => {
                self.emit_error(
                    now_epoch_ms,
                    ErrorCategory::SyncFailed,
                    Some(entry.drive_path.clone()),
                    err.clone(),
                );
                return WritebackOutcome::Failed {
                    drive_path: entry.drive_path.clone(),
                    error: err,
                };
            }
        };

        if entry.base_sha256.as_deref() == Some(local_sha256.as_str())
            && remote_sha256.as_deref() == Some(local_sha256.as_str())
        {
            self.release_staging(&entry.drive_path);
            return WritebackOutcome::Unchanged {
                drive_path: entry.drive_path.clone(),
            };
        }

        // Offline dual-edit conflict detection: preserve remote file untouched and save local
        // changes as `<name> (conflict <PC-Name> <date>).<ext>`.
        let is_conflict = match (entry.base_sha256.as_deref(), remote_sha256.as_deref()) {
            (Some(base), Some(remote)) => remote != base && remote != local_sha256.as_str(),
            (None, Some(remote)) => remote != local_sha256.as_str(),
            _ => false,
        };
        if is_conflict {
            return self.settle_conflict(entry, local_sha256, now_epoch_ms);
        }

        self.settle_dedup_or_enqueue(entry, local_sha256, size, now_epoch_ms)
    }

    fn settle_conflict(
        &self,
        entry: &PendingWrite,
        local_sha256: String,
        now_epoch_ms: i64,
    ) -> WritebackOutcome {
        let date = format_utc_date_yyyy_mm_dd(now_epoch_ms);
        let conflict_path = conflict_copy_path(&entry.drive_path, &self.config.pc_name, &date);
        match self
            .sink
            .enqueue_upload(&entry.staging_path, &conflict_path, false, true)
        {
            Ok(()) => {
                let msg = format!(
                    "Edit conflict on '{}': kept remote version and saved local copy as '{}'",
                    entry.drive_path, conflict_path
                );
                self.emit_error(
                    now_epoch_ms,
                    ErrorCategory::Conflict,
                    Some(entry.drive_path.clone()),
                    msg,
                );
                self.release_staging(&entry.drive_path);
                WritebackOutcome::ConflictPreserved {
                    original_path: entry.drive_path.clone(),
                    conflict_path,
                    sha256: local_sha256,
                }
            }
            Err(err) => {
                self.emit_error(
                    now_epoch_ms,
                    ErrorCategory::SyncFailed,
                    Some(entry.drive_path.clone()),
                    err.clone(),
                );
                WritebackOutcome::Failed {
                    drive_path: entry.drive_path.clone(),
                    error: err,
                }
            }
        }
    }

    fn settle_dedup_or_enqueue(
        &self,
        entry: &PendingWrite,
        local_sha256: String,
        size: u64,
        now_epoch_ms: i64,
    ) -> WritebackOutcome {
        // SHA-256 deduplication: link existing File Reference without re-uploading bytes.
        match self.sink.link_dedup_if_available(
            &entry.drive_path,
            &entry.staging_path,
            &local_sha256,
            size,
            now_epoch_ms,
        ) {
            Ok(Some(msg_id)) => {
                self.release_staging(&entry.drive_path);
                return WritebackOutcome::Deduplicated {
                    drive_path: entry.drive_path.clone(),
                    sha256: local_sha256,
                    telegram_message_id: msg_id,
                };
            }
            Ok(None) => {}
            Err(err) => {
                self.emit_error(
                    now_epoch_ms,
                    ErrorCategory::SyncFailed,
                    Some(entry.drive_path.clone()),
                    err.clone(),
                );
                return WritebackOutcome::Failed {
                    drive_path: entry.drive_path.clone(),
                    error: err,
                };
            }
        }

        let is_live_edit = entry.base_sha256.is_some();
        match self
            .sink
            .enqueue_upload(&entry.staging_path, &entry.drive_path, is_live_edit, false)
        {
            Ok(()) => WritebackOutcome::Enqueued {
                drive_path: entry.drive_path.clone(),
                sha256: local_sha256,
            },
            Err(err) => {
                self.emit_error(
                    now_epoch_ms,
                    ErrorCategory::SyncFailed,
                    Some(entry.drive_path.clone()),
                    err.clone(),
                );
                WritebackOutcome::Failed {
                    drive_path: entry.drive_path.clone(),
                    error: err,
                }
            }
        }
    }

    fn emit_error(
        &self,
        timestamp_ms: i64,
        category: ErrorCategory,
        path: Option<String>,
        message: String,
    ) {
        (self.error_reporter)(ErrorLogEntry {
            id: 0,
            timestamp_ms,
            category,
            path,
            message,
        });
    }

    fn release_staging(&self, drive_path: &str) {
        let hook = self.on_staging_released.lock().clone();
        if let Some(hook) = hook {
            hook(drive_path);
        }
    }
}

impl VfsWriteObserver for WritebackCoordinator {
    fn on_file_modified(&self, drive_path: &str, staging_path: &Path, base_sha256: Option<&str>) {
        self.record_modified_at(drive_path, staging_path, base_sha256, Instant::now());
    }

    fn on_path_renamed(&self, from_path: &str, to_path: &str) {
        let mut pending = self.pending.lock();
        let prefix = format!("{from_path}/");
        let keys: Vec<String> = pending
            .keys()
            .filter(|k| *k == from_path || k.starts_with(&prefix))
            .cloned()
            .collect();
        for old_key in keys {
            if let Some(mut item) = pending.remove(&old_key) {
                let new_key = if old_key == from_path {
                    to_path.to_owned()
                } else {
                    format!("{to_path}{}", &old_key[from_path.len()..])
                };
                item.drive_path.clone_from(&new_key);
                pending.insert(new_key, item);
            }
        }
    }

    fn on_path_deleted(&self, drive_path: &str) {
        let mut pending = self.pending.lock();
        let prefix = format!("{drive_path}/");
        pending.retain(|k, _| k != drive_path && !k.starts_with(&prefix));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use arke_remote::tg::{TelegramDrive, TelegramDriveConfig};
    use arke_remote::tg_ffi::{
        MockTdJson, PREMIUM_MAX_FILE_SIZE, STANDARD_MAX_FILE_SIZE, TdClientConfig,
    };
    use arke_remote::tg_store::{FileReference, hash_bytes};
    use parking_lot::Mutex;

    use super::*;
    use crate::proto::ErrorCategory;
    use crate::vfs::{ArcDriveVfs, TelegramVfsBackend, VfsWriteObserver};

    fn test_drive(dir: &std::path::Path) -> (Arc<TelegramDrive>, Arc<MockTdJson>) {
        let mock = Arc::new(MockTdJson::new());
        let mut cfg = TelegramDriveConfig::new(dir);
        cfg.sleep_on_flood_wait = false;
        let drive = Arc::new(
            TelegramDrive::with_transport(
                Arc::clone(&mock) as Arc<dyn arke_remote::tg_ffi::TdJsonTransport>,
                TdClientConfig {
                    request_timeout: Duration::from_millis(200),
                    receive_poll_secs: 0.01,
                },
                cfg,
            )
            .expect("drive"),
        );
        (drive, mock)
    }

    #[test]
    fn coalesces_rapid_writes_and_waits_for_debounce_and_file_unlock() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (drive, _mock) = test_drive(&tmp.path().join("acct"));
        let sink = Arc::new(TelegramWritebackSink::new(Arc::clone(&drive)));
        let unlocked = Arc::new(AtomicBool::new(false));
        let unlocked_flag = Arc::clone(&unlocked);
        let errors = Arc::new(Mutex::new(Vec::new()));
        let errors_sink = Arc::clone(&errors);

        let coord = WritebackCoordinator::new(
            sink,
            WritebackConfig {
                debounce: DEFAULT_WRITEBACK_DEBOUNCE,
                pc_name: "WORKSTATION".to_owned(),
            },
            Arc::new(move |_| unlocked_flag.load(Ordering::SeqCst)),
            Arc::new(move |entry| errors_sink.lock().push(entry)),
        );

        let staged = tmp.path().join("edit.stage");
        std::fs::write(&staged, b"draft 1").expect("write draft 1");

        let t0 = Instant::now();
        coord.record_modified_at("/Docs/notes.txt", &staged, None, t0);

        // Rapid second write at t0 + 1000ms resets debounce deadline.
        std::fs::write(&staged, b"final content").expect("write final");
        let t1 = t0 + Duration::from_millis(1000);
        coord.record_modified_at("/Docs/notes.txt", &staged, None, t1);

        // Before 2.5s from t1: nothing settles.
        assert!(
            coord
                .flush_due_at(t1 + Duration::from_millis(2400), 1_700_000_000_000)
                .is_empty()
        );
        assert_eq!(drive.pending_uploads_count().expect("count"), 0);

        // At t1 + 2500ms while locked: deferred, still 0 enqueued.
        let locked_res = coord.flush_due_at(t1 + DEFAULT_WRITEBACK_DEBOUNCE, 1_700_000_003_500);
        assert_eq!(locked_res.len(), 1);
        assert!(matches!(
            locked_res[0],
            WritebackOutcome::DeferredLocked { .. }
        ));
        assert_eq!(drive.pending_uploads_count().expect("count"), 0);

        // Once unlocked: settles into exactly one Upload Queue job.
        unlocked.store(true, Ordering::SeqCst);
        let settled = coord.flush_due_at(
            t1 + DEFAULT_WRITEBACK_DEBOUNCE + Duration::from_millis(250),
            1_700_000_003_750,
        );
        assert_eq!(settled.len(), 1);
        assert!(matches!(settled[0], WritebackOutcome::Enqueued { .. }));
        let jobs = drive.list_upload_queue(false).expect("queue");
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].target_drive_path, "/Docs/notes.txt");
        assert!(errors.lock().is_empty());
    }

    #[test]
    fn rename_and_delete_during_debounce_updates_target_or_cancels_upload() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (drive, _mock) = test_drive(&tmp.path().join("acct"));
        let sink = Arc::new(TelegramWritebackSink::new(Arc::clone(&drive)));
        let coord = WritebackCoordinator::new(
            sink,
            WritebackConfig::default(),
            Arc::new(|_| true),
            Arc::new(|_| {}),
        );

        let staged_a = tmp.path().join("a.stage");
        std::fs::write(&staged_a, b"renamed body").expect("write a");
        let staged_b = tmp.path().join("b.stage");
        std::fs::write(&staged_b, b"trashed body").expect("write b");

        let t0 = Instant::now();
        coord.record_modified_at("/Docs/draft.txt", &staged_a, None, t0);
        coord.record_modified_at("/Docs/discard.txt", &staged_b, None, t0);

        coord.on_path_renamed("/Docs/draft.txt", "/Docs/final.txt");
        coord.on_path_deleted("/Docs/discard.txt");

        let settled = coord.flush_due_at(t0 + DEFAULT_WRITEBACK_DEBOUNCE, 1_700_000_010_000);
        assert_eq!(settled.len(), 1);
        let jobs = drive.list_upload_queue(false).expect("queue");
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].target_drive_path, "/Docs/final.txt");
    }

    #[test]
    fn deduplicates_matching_sha256_without_uploading_bytes_to_telegram() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (drive, mock) = test_drive(&tmp.path().join("acct"));
        let payload = b"identical dedup payload across ARC Drive";
        let sha = hash_bytes(payload);

        // Seed an existing synced File Reference in Metadata Cache (message_id = 777).
        drive
            .upsert_file_reference(
                FileReference::new(
                    "/Docs/original.bin",
                    payload.len() as u64,
                    1_700_000_000_000,
                    Some(sha.clone()),
                    777,
                    "remote_file_777".to_owned(),
                    None,
                )
                .expect("file ref"),
            )
            .expect("seed");

        let sink = Arc::new(TelegramWritebackSink::new(Arc::clone(&drive)));
        let coord = Arc::new(WritebackCoordinator::new(
            sink,
            WritebackConfig::default(),
            Arc::new(|_| true),
            Arc::new(|_| {}),
        ));
        let backend = Arc::new(TelegramVfsBackend::new(Arc::clone(&drive)));
        let vfs = ArcDriveVfs::new_writable(backend, drive.vfs_staging_dir());
        vfs.set_write_observer(Arc::clone(&coord) as Arc<dyn VfsWriteObserver>);

        let h = vfs.create_file(r"\Docs\copy.bin", true).expect("create");
        vfs.write_at(&h, 0, payload).expect("write duplicate bytes");

        let settled = coord.flush_due_at(
            Instant::now() + DEFAULT_WRITEBACK_DEBOUNCE + Duration::from_secs(1),
            1_700_000_020_000,
        );
        assert_eq!(settled.len(), 1);
        assert!(matches!(
            settled[0],
            WritebackOutcome::Deduplicated {
                telegram_message_id: 777,
                ..
            }
        ));

        let copy_node = drive
            .stat_node("/Docs/copy.bin")
            .expect("stat copy")
            .expect("copy exists");
        assert_eq!(copy_node.telegram_message_id, Some(777));
        assert_eq!(copy_node.sha256.as_deref(), Some(sha.as_str()));
        assert_eq!(
            drive.pending_uploads_count().expect("queue empty"),
            0,
            "deduplicated file should not need byte upload"
        );
        assert!(
            mock.sent_requests().is_empty(),
            "dedup must NOT send any bytes to Telegram"
        );
    }

    #[test]
    fn rejects_files_exceeding_adr0003_size_limit_into_error_log() {
        struct TinyLimitSink {
            max_bytes: u64,
            enqueued: Mutex<Vec<String>>,
        }
        impl WritebackSink for TinyLimitSink {
            fn max_file_size(&self) -> u64 {
                self.max_bytes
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
                target_drive_path: &str,
                _is_live_edit: bool,
                _keep_both: bool,
            ) -> Result<(), String> {
                self.enqueued.lock().push(target_drive_path.to_owned());
                Ok(())
            }
        }

        // Direct ADR-0003 boundary checks (2000 MiB standard, 4000 MiB Premium).
        assert!(validate_writeback_size(STANDARD_MAX_FILE_SIZE, false).is_ok());
        assert!(validate_writeback_size(STANDARD_MAX_FILE_SIZE + 1, false).is_err());
        assert!(validate_writeback_size(STANDARD_MAX_FILE_SIZE + 1, true).is_ok());
        assert!(validate_writeback_size(PREMIUM_MAX_FILE_SIZE, true).is_ok());
        assert!(validate_writeback_size(PREMIUM_MAX_FILE_SIZE + 1, true).is_err());

        // End-to-end WritebackCoordinator skips oversized upload and logs FileTooLarge.
        let tmp = tempfile::tempdir().expect("tempdir");
        let staged = tmp.path().join("huge.bin");
        std::fs::write(&staged, vec![0xABu8; 256]).expect("write file");

        let sink = Arc::new(TinyLimitSink {
            max_bytes: 100,
            enqueued: Mutex::new(Vec::new()),
        });
        let errors = Arc::new(Mutex::new(Vec::new()));
        let errors_cb = Arc::clone(&errors);
        let coord = WritebackCoordinator::new(
            Arc::clone(&sink) as Arc<dyn WritebackSink>,
            WritebackConfig::default(),
            Arc::new(|_| true),
            Arc::new(move |entry| errors_cb.lock().push(entry)),
        );

        let t0 = Instant::now();
        coord.record_modified_at("/Videos/huge.bin", &staged, None, t0);
        let outcomes = coord.flush_due_at(t0 + DEFAULT_WRITEBACK_DEBOUNCE, 1_700_000_030_000);
        assert_eq!(outcomes.len(), 1);
        assert!(matches!(
            outcomes[0],
            WritebackOutcome::RejectedTooLarge { .. }
        ));
        assert!(sink.enqueued.lock().is_empty());

        let logged = errors.lock().clone();
        assert_eq!(logged.len(), 1);
        assert_eq!(logged[0].category, ErrorCategory::FileTooLarge);
        assert_eq!(logged[0].path.as_deref(), Some("/Videos/huge.bin"));
        assert!(
            logged[0].message.contains("256") && logged[0].message.contains("100"),
            "error log message should clearly state actual size and limit: {}",
            logged[0].message
        );
    }

    #[test]
    fn conflict_copy_path_formats_extensions_extensionless_and_sanitizes_pc_name() {
        assert_eq!(
            conflict_copy_path("/Docs/budget.xlsx", "WORKSTATION-1", "2026-12-17"),
            "/Docs/budget (conflict WORKSTATION-1 2026-12-17).xlsx"
        );
        assert_eq!(
            conflict_copy_path("/Makefile", "MYPC", "2026-12-17"),
            "/Makefile (conflict MYPC 2026-12-17)"
        );
        assert_eq!(
            conflict_copy_path("/.env", "MYPC", "2026-12-17"),
            "/.env (conflict MYPC 2026-12-17)"
        );
        assert_eq!(
            conflict_copy_path("/Docs/a.tar.gz", "BAD/PC:NAME", "2026-12-17"),
            "/Docs/a.tar (conflict BAD_PC_NAME 2026-12-17).gz"
        );
        assert_eq!(format_utc_date_yyyy_mm_dd(1_797_465_600_000), "2026-12-17");
    }

    #[test]
    fn offline_dual_edit_preserves_remote_version_and_saves_local_conflict_copy() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (drive, _mock) = test_drive(&tmp.path().join("acct"));

        let v1_bytes = b"version 1 shared base";
        let v1_sha = hash_bytes(v1_bytes);
        let remote_v2_bytes = b"version 2 edited on another device";
        let remote_v2_sha = hash_bytes(remote_v2_bytes);
        let local_v3_bytes = b"version 3 edited locally while offline";

        // Seed v1 in Metadata Cache.
        drive
            .upsert_file_reference(
                FileReference::new(
                    "/Docs/spec.md",
                    v1_bytes.len() as u64,
                    1_700_000_000_000,
                    Some(v1_sha.clone()),
                    100,
                    "file_v1".to_owned(),
                    None,
                )
                .expect("v1 ref"),
            )
            .expect("seed v1");

        let staged = tmp.path().join("spec_local.stage");
        std::fs::write(&staged, local_v3_bytes).expect("write local edit");

        let errors = Arc::new(Mutex::new(Vec::new()));
        let errors_cb = Arc::clone(&errors);
        let sink = Arc::new(TelegramWritebackSink::new(Arc::clone(&drive)));
        let coord = WritebackCoordinator::new(
            sink,
            WritebackConfig {
                debounce: DEFAULT_WRITEBACK_DEBOUNCE,
                pc_name: "DESKTOP-42".to_owned(),
            },
            Arc::new(|_| true),
            Arc::new(move |entry| errors_cb.lock().push(entry)),
        );

        let t0 = Instant::now();
        // Local edit captured base_sha256 = v1_sha when opened.
        coord.record_modified_at("/Docs/spec.md", &staged, Some(&v1_sha), t0);

        // Before writeback settles, remote Manifest sync delivers v2 from another device.
        drive
            .upsert_file_reference(
                FileReference::new(
                    "/Docs/spec.md",
                    remote_v2_bytes.len() as u64,
                    1_700_000_005_000,
                    Some(remote_v2_sha.clone()),
                    200,
                    "file_v2".to_owned(),
                    None,
                )
                .expect("v2 ref"),
            )
            .expect("apply remote v2");

        // 2026-12-17T00:00:00Z
        let conflict_ts = 1_797_465_600_000i64;
        let outcomes = coord.flush_due_at(t0 + DEFAULT_WRITEBACK_DEBOUNCE, conflict_ts);
        assert_eq!(outcomes.len(), 1);
        assert!(matches!(
            &outcomes[0],
            WritebackOutcome::ConflictPreserved {
                original_path,
                conflict_path,
                ..
            } if original_path == "/Docs/spec.md"
                && conflict_path == "/Docs/spec (conflict DESKTOP-42 2026-12-17).md"
        ));

        // Remote version at original path is completely preserved.
        let remote_node = drive
            .stat_node("/Docs/spec.md")
            .expect("stat")
            .expect("node");
        assert_eq!(remote_node.telegram_message_id, Some(200));
        assert_eq!(remote_node.sha256.as_deref(), Some(remote_v2_sha.as_str()));

        // Local edit was enqueued under the conflict filename without overwriting original.
        let jobs = drive.list_upload_queue(false).expect("queue");
        assert_eq!(jobs.len(), 1);
        assert_eq!(
            jobs[0].target_drive_path,
            "/Docs/spec (conflict DESKTOP-42 2026-12-17).md"
        );
        assert_eq!(jobs[0].collision_policy, CollisionPolicy::KeepBoth);
        assert!(!jobs[0].is_live_edit);
        assert_eq!(
            std::fs::read(&jobs[0].local_source_path).expect("staged conflict bytes"),
            local_v3_bytes
        );

        // Conflict recorded in Error Log.
        let logged = errors.lock();
        assert_eq!(logged.len(), 1);
        assert_eq!(logged[0].category, ErrorCategory::Conflict);
        assert_eq!(logged[0].path.as_deref(), Some("/Docs/spec.md"));
    }
}
