//! Smart Sync (`Free up space` and `Pin to device`) for arbitrary local folders.
//!
//! Transitions a fully synced local folder into an on-demand directory link (NTFS directory
//! junction on Windows, symlink on Unix) targeting the folder's virtual path inside the mounted
//! ARC Drive volume. Every local file is verified against the `Metadata Cache` and `Drive Channel`
//! inside an isolated backup snapshot before any local bytes are freed, and unsynced, modified,
//! ignored, or locked files roll back cleanly while recording a user-facing notification in the
//! daemon Error Log.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use arke_remote::tg::TelegramDrive;
use arke_remote::tg_store::hash_file;
use parking_lot::Mutex;
use thiserror::Error;

use crate::folder_sync::RemoteItem;
use crate::guard::SafetyGuard;
use crate::ignore::{IgnoreMatcher, normalize_local_path_key};
use crate::proto::{ErrorCategory, ErrorLogEntry, GuardScope, SyncFolderConfig};
use crate::writeback::{ErrorLogReporter, UnlockChecker, is_file_unlocked};

/// Monotonic counter used to name unique sibling rollback backups during folder-to-link swaps.
static BACKUP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

/// Maximum number of sample unsynced paths included in [`SmartSyncError::UnsyncedFilesPending`]
/// and Error Log notifications.
const MAX_SAMPLE_PATHS: usize = 5;

/// Typed domain error returned by Smart Sync operations.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum SmartSyncError {
    /// Virtual drive must be mounted before a local folder can be linked to it.
    #[error("cannot free up space: ARC Drive virtual drive is not mounted; mount the drive first")]
    VirtualDriveNotMounted,
    /// Target path does not match a configured local folder or canonical ARC Drive path.
    #[error("path '{0}' is not a valid ARC Drive path or connected local sync folder")]
    FolderNotConfigured(String),
    /// Connected sync folder is currently disabled/paused in Settings.
    #[error("cannot free up space for '{path}': sync is disabled for this folder in Settings")]
    FolderDisabled {
        /// Local path of the disabled folder.
        path: String,
    },
    /// Folder or virtual drive is currently paused by the unmount or mass-delete safety guard.
    #[error(
        "cannot free up space for '{path}': sync is paused by safety guard; resolve pending alerts first"
    )]
    FolderPausedByGuard {
        /// Local path or scope that is paused.
        path: String,
    },
    /// Durable `Upload Queue` or VFS writeback still has pending jobs beneath this folder.
    #[error(
        "cannot free up space for '{local_path}': uploads to Drive Channel are still in progress; wait for uploads to finish first"
    )]
    UploadsPending {
        /// Local folder path whose remote subtree has pending uploads.
        local_path: String,
    },
    /// One or more local files are unsynced, modified, or not yet persisted in `Drive Channel`.
    #[error(
        "cannot free up space: {count} unsynced or modified file(s) must finish uploading first ({sample})"
    )]
    UnsyncedFilesPending {
        /// Total count of unsynced or modified files found.
        count: usize,
        /// Sample relative paths for user diagnostics.
        sample_paths: Vec<String>,
        /// Formatted sample summary embedded in the display message.
        sample: String,
    },
    /// One or more local-only files excluded by `.arkeignore` or Settings ignore rules exist.
    #[error(
        "cannot free up space: {count} ignored local-only file(s) are not backed up to Drive Channel ({sample}); move or remove them first to avoid data loss"
    )]
    IgnoredLocalFilesPresent {
        /// Total count of local-only ignored files found.
        count: usize,
        /// Sample relative paths for user diagnostics.
        sample_paths: Vec<String>,
        /// Formatted sample summary embedded in the display message.
        sample: String,
    },
    /// A file or folder inside the target is currently locked or has an active temp/lock artifact.
    #[error("cannot free up space: '{path}' is open or locked by another application")]
    FileLocked {
        /// Path that could not be safely released.
        path: String,
    },
    /// Creating or verifying the directory link failed (original folder preserved via rollback).
    #[error("failed to link '{local_path}' to virtual drive target '{virtual_target}': {reason}")]
    LinkFailed {
        /// Original local folder path.
        local_path: String,
        /// Intended virtual drive target path.
        virtual_target: String,
        /// Underlying OS or driver failure message.
        reason: String,
    },
    /// Underlying `Metadata Cache`, `Content Cache`, or `Drive Channel` error.
    #[error("{0}")]
    Backend(String),
}

/// Summary report returned after transitioning a local folder to Smart Sync (`Free up space`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreeUpFolderReport {
    /// Original local folder path (now a directory link to `virtual_target`).
    pub local_path: PathBuf,
    /// Canonical ARC Drive remote folder path (e.g. `"/Computers/MY-PC/Projects"`).
    pub remote_path: String,
    /// Resolved path inside the mounted virtual drive (e.g. `"A:\\Computers\\MY-PC\\Projects"`).
    pub virtual_target: PathBuf,
    /// Number of local files verified against `Drive Channel` before freeing local bytes.
    pub verified_files: usize,
    /// Local disk bytes reclaimed from the converted folder.
    pub freed_bytes: u64,
    /// `true` when the folder was already linked to the virtual drive and only cache eviction ran.
    pub already_smart_synced: bool,
}

/// Outcome returned by [`SmartSyncManager::free_up_path`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FreeUpOutcome {
    /// A connected local folder was transitioned into (or refreshed as) a Smart-Synced link.
    FolderConverted(FreeUpFolderReport),
    /// One or more files inside `Content Cache` were evicted (`Free up space`).
    CacheEvicted {
        /// Canonical ARC Drive path that was evicted.
        drive_path: String,
        /// Number of `Content Cache` file entries evicted.
        evicted_files: usize,
    },
}

/// Strategy for creating, inspecting, and removing OS directory links (NTFS directory junctions
/// on Windows, symlinks on Unix, or fakes in unit tests).
pub trait DirectoryLinkDriver: Send + Sync + 'static {
    /// Creates a directory link at `link_path` targeting `target_path`.
    fn create_directory_link(&self, link_path: &Path, target_path: &Path) -> Result<(), String>;

    /// Returns `true` when `path` is an existing directory junction or symlink.
    fn is_directory_link(&self, path: &Path) -> bool;

    /// Reads the target path of an existing directory link at `path`, if any.
    fn read_link_target(&self, path: &Path) -> Result<Option<PathBuf>, String>;

    /// Removes only the directory link at `link_path` without touching files inside its target.
    fn remove_directory_link(&self, link_path: &Path) -> Result<(), String>;
}

/// Production [`DirectoryLinkDriver`] using native NTFS directory junctions on Windows (which
/// require neither Administrator elevation nor Developer Mode) and symlinks on Unix.
pub struct SystemDirectoryLinkDriver;

impl DirectoryLinkDriver for SystemDirectoryLinkDriver {
    fn create_directory_link(&self, link_path: &Path, target_path: &Path) -> Result<(), String> {
        #[cfg(windows)]
        {
            win_junction::create(link_path, target_path)
        }
        #[cfg(not(windows))]
        {
            std::os::unix::fs::symlink(target_path, link_path)
                .map_err(|err| format!("failed to create directory symlink: {err}"))
        }
    }

    fn is_directory_link(&self, path: &Path) -> bool {
        is_path_directory_link(path)
    }

    fn read_link_target(&self, path: &Path) -> Result<Option<PathBuf>, String> {
        #[cfg(windows)]
        {
            win_junction::read_target(path)
        }
        #[cfg(not(windows))]
        {
            match fs::read_link(path) {
                Ok(target) => Ok(Some(target)),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(_) if !is_path_directory_link(path) => Ok(None),
                Err(err) => Err(format!("failed to read directory symlink: {err}")),
            }
        }
    }

    fn remove_directory_link(&self, link_path: &Path) -> Result<(), String> {
        if !self.is_directory_link(link_path) {
            return Err(format!(
                "refusing to remove '{}': path is not a directory link",
                link_path.display()
            ));
        }
        #[cfg(windows)]
        {
            win_junction::remove(link_path)
        }
        #[cfg(not(windows))]
        {
            fs::remove_file(link_path)
                .map_err(|err| format!("failed to remove directory symlink: {err}"))
        }
    }
}

/// Returns `true` when `path` is specifically an NTFS directory junction or directory symlink on
/// Windows (ignoring CompactOS/WOF compressed files, Cloud Files placeholders, and non-link
/// reparse points) or a symlink on Unix.
pub fn is_path_directory_link(path: &Path) -> bool {
    #[cfg(windows)]
    {
        win_junction::is_directory_link(path)
    }
    #[cfg(not(windows))]
    {
        fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink())
    }
}

/// Backend seam used by [`SmartSyncManager`] to verify `Drive Channel` persistence and invoke
/// recursive `Pin to device` / `Free up space` operations against `Content Cache`.
pub trait SmartSyncBackend: Send + Sync + 'static {
    /// Returns `true` when the durable `Upload Queue` has any unfinished jobs for `drive_path` or
    /// any descendant beneath it.
    fn has_pending_uploads_under(&self, drive_path: &str) -> Result<bool, String>;

    /// Lists all active remote items beneath `remote_root` from `Metadata Cache`.
    fn list_remote_subtree(&self, remote_root: &str) -> Result<Vec<RemoteItem>, String>;

    /// Ensures `drive_path` exists as a folder in `Metadata Cache`.
    fn ensure_remote_folder(&self, drive_path: &str) -> Result<(), String>;

    /// Hydrates and pins `drive_path` (single file or folder subtree) in `Content Cache`.
    fn pin_to_device_recursive(&self, drive_path: &str) -> Result<usize, String>;

    /// Evicts `drive_path` (single file or folder subtree) from `Content Cache` after verifying no
    /// pending uploads remain.
    fn free_up_space_recursive(&self, drive_path: &str) -> Result<usize, String>;
}

/// Production [`SmartSyncBackend`] backed by a live [`TelegramDrive`].
pub struct TelegramSmartSyncBackend {
    drive: Arc<TelegramDrive>,
}

impl TelegramSmartSyncBackend {
    /// Wraps `drive` as a Smart Sync backend.
    pub fn new(drive: Arc<TelegramDrive>) -> Self {
        Self { drive }
    }
}

impl SmartSyncBackend for TelegramSmartSyncBackend {
    fn has_pending_uploads_under(&self, drive_path: &str) -> Result<bool, String> {
        self.drive
            .has_pending_uploads_under(drive_path)
            .map_err(|err| err.to_string())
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

    fn pin_to_device_recursive(&self, drive_path: &str) -> Result<usize, String> {
        self.drive
            .pin_to_device_recursive(drive_path)
            .map_err(|err| err.to_string())
    }

    fn free_up_space_recursive(&self, drive_path: &str) -> Result<usize, String> {
        self.drive
            .free_up_space_recursive(drive_path)
            .map_err(|err| err.to_string())
    }
}

/// Coordinates Smart Sync transitions (`Free up space`) and offline pinning (`Pin to device`)
/// across connected local folders and the mounted ARC Drive virtual volume.
pub struct SmartSyncManager {
    backend: Arc<dyn SmartSyncBackend>,
    link_driver: Arc<dyn DirectoryLinkDriver>,
    unlock_checker: UnlockChecker,
    error_reporter: ErrorLogReporter,
    transition_lock: Mutex<()>,
}

impl SmartSyncManager {
    /// Creates a [`SmartSyncManager`] with the default OS link driver and file-unlock probe.
    pub fn with_defaults(
        backend: Arc<dyn SmartSyncBackend>,
        error_reporter: ErrorLogReporter,
    ) -> Self {
        Self::new(
            backend,
            Arc::new(SystemDirectoryLinkDriver),
            Arc::new(is_file_unlocked),
            error_reporter,
        )
    }

    /// Creates a [`SmartSyncManager`] with injectable link driver, unlock probe, and error sink.
    pub fn new(
        backend: Arc<dyn SmartSyncBackend>,
        link_driver: Arc<dyn DirectoryLinkDriver>,
        unlock_checker: UnlockChecker,
        error_reporter: ErrorLogReporter,
    ) -> Self {
        Self {
            backend,
            link_driver,
            unlock_checker,
            error_reporter,
            transition_lock: Mutex::new(()),
        }
    }

    /// Resolves a canonical ARC Drive `remote_path` into its target path inside
    /// `mounted_drive_root` (e.g. `A:\Computers\MY-PC\Projects`).
    pub fn resolve_virtual_target(mounted_drive_root: &str, remote_path: &str) -> PathBuf {
        let mut target = PathBuf::from(mounted_drive_root);
        for segment in remote_path
            .replace('\\', "/")
            .split('/')
            .filter(|s| !s.is_empty())
        {
            target.push(segment);
        }
        target
    }

    /// Resolves `raw_path` (which may be a path equal to / inside a connected local or Smart-Synced
    /// folder, a path on the mounted virtual drive `A:\...`, or a canonical ARC Drive path `/...`)
    /// into a canonical ARC Drive path (`"/..."`).
    pub fn resolve_to_drive_path(
        raw_path: &str,
        folders: &[SyncFolderConfig],
        mounted_drive_root: Option<&str>,
    ) -> Option<String> {
        let trimmed = raw_path.trim();
        if trimmed.is_empty() {
            return None;
        }
        let norm_input = normalize_local_path_key(trimmed);

        // 1. Check connected local / Smart-Synced folders first (must precede leading-'/' check so
        //    Unix absolute local paths like `/tmp/Projects/sub` map to their remote folder!).
        let mut best_match: Option<(&SyncFolderConfig, usize, String)> = None;
        for folder in folders {
            let folder_key = normalize_local_path_key(&folder.local_path);
            if folder_key.is_empty() {
                continue;
            }
            if norm_input == folder_key {
                best_match = Some((folder, folder_key.len(), String::new()));
                break;
            }
            let prefix = if folder_key.ends_with('/') {
                folder_key.clone()
            } else {
                format!("{folder_key}/")
            };
            if norm_input.starts_with(&prefix) {
                let is_longer = best_match
                    .as_ref()
                    .is_none_or(|(_, prev_len, _)| folder_key.len() > *prev_len);
                if is_longer {
                    let rel = strip_local_prefix_preserving_case(trimmed, &folder.local_path);
                    best_match = Some((folder, folder_key.len(), rel));
                }
            }
        }
        if let Some((folder, _, rel)) = best_match {
            return Some(join_remote_path(&folder.remote_path, &rel));
        }

        // 2. Check mounted virtual drive root (e.g. `A:\Computers\MY-PC\Projects\file.txt`).
        if let Some(drive_root) = mounted_drive_root {
            let root_key = normalize_local_path_key(drive_root);
            if !root_key.is_empty() {
                if norm_input == root_key {
                    return Some("/".to_owned());
                }
                let prefix = if root_key.ends_with('/') {
                    root_key
                } else {
                    format!("{root_key}/")
                };
                if norm_input.starts_with(&prefix) {
                    let rel = strip_local_prefix_preserving_case(trimmed, drive_root);
                    return Some(join_remote_path("/", &rel));
                }
            }
        }

        // 3. Canonical ARC Drive path already starts with '/' (excluding UNC `//server/share`).
        if trimmed.starts_with('/') && !trimmed.starts_with("//") {
            return Some(normalize_drive_slash_path(trimmed));
        }

        None
    }

    /// Invokes `Pin to device` on a single file, subfolder, or entire Smart-Synced / virtual folder.
    ///
    /// Hydrates every target file into the `Content Cache` and marks it pinned (exempt from LRU
    /// eviction).
    pub fn pin_path(
        &self,
        raw_path: &str,
        folders: &[SyncFolderConfig],
        mounted_drive_root: Option<&str>,
    ) -> Result<usize, SmartSyncError> {
        let Some(drive_path) = Self::resolve_to_drive_path(raw_path, folders, mounted_drive_root)
        else {
            let err = SmartSyncError::FolderNotConfigured(raw_path.to_owned());
            self.record_sync_error(Some(raw_path.to_owned()), err.to_string());
            return Err(err);
        };
        self.backend
            .pin_to_device_recursive(&drive_path)
            .map_err(|msg| {
                self.record_sync_error(Some(raw_path.to_owned()), msg.clone());
                SmartSyncError::Backend(msg)
            })
    }

    /// Invokes `Free up space` on either a connected local folder root (transitioning it to an
    /// on-demand virtual-drive link) or a file/subfolder inside ARC Drive (evicting its `Content
    /// Cache` bytes after verifying zero pending uploads or unsynced edits).
    pub fn free_up_path(
        &self,
        raw_path: &str,
        folders: &[SyncFolderConfig],
        exclude_patterns: &[String],
        mounted_drive_root: Option<&str>,
        guard: Option<&SafetyGuard>,
    ) -> Result<FreeUpOutcome, SmartSyncError> {
        let input_key = normalize_local_path_key(raw_path);
        if let Some(folder) = folders
            .iter()
            .find(|f| normalize_local_path_key(&f.local_path) == input_key)
        {
            let report =
                self.free_up_local_folder(folder, exclude_patterns, mounted_drive_root, guard)?;
            return Ok(FreeUpOutcome::FolderConverted(report));
        }

        let Some(drive_path) = Self::resolve_to_drive_path(raw_path, folders, mounted_drive_root)
        else {
            let err = SmartSyncError::FolderNotConfigured(raw_path.to_owned());
            self.record_sync_error(Some(raw_path.to_owned()), err.to_string());
            return Err(err);
        };
        let evicted_files = self
            .backend
            .free_up_space_recursive(&drive_path)
            .map_err(|err| {
                self.record_sync_error(Some(raw_path.to_owned()), err.clone());
                let lower = err.to_ascii_lowercase();
                if lower.contains("pending") || lower.contains("unsynced") {
                    SmartSyncError::UploadsPending {
                        local_path: raw_path.to_owned(),
                    }
                } else {
                    SmartSyncError::Backend(err)
                }
            })?;
        Ok(FreeUpOutcome::CacheEvicted {
            drive_path,
            evicted_files,
        })
    }

    /// Retargets every Smart-Synced folder whose on-disk directory link points to an outdated
    /// virtual drive letter or remote path (e.g. after remounting the virtual drive to a new
    /// letter or changing `remote_path` in Settings). Returns the number of links updated.
    pub fn retarget_smart_synced_folders(
        &self,
        folders: &[SyncFolderConfig],
        mounted_drive_root: &str,
    ) -> usize {
        let _lock = self.transition_lock.lock();
        let mut retargeted = 0usize;
        for folder in folders {
            if !folder.smart_synced {
                continue;
            }
            let local_root = PathBuf::from(&folder.local_path);
            if !self.link_driver.is_directory_link(&local_root) {
                continue;
            }
            let expected = Self::resolve_virtual_target(mounted_drive_root, &folder.remote_path);
            let current_matches = self
                .link_driver
                .read_link_target(&local_root)
                .ok()
                .flatten()
                .is_some_and(|cur| {
                    normalize_local_path_key(&cur.display().to_string())
                        == normalize_local_path_key(&expected.display().to_string())
                });
            if current_matches {
                continue;
            }
            if let Err(err) = self.repoint_directory_link(&local_root, &expected) {
                log::warn!(
                    "smart_sync failed to retarget '{}' to '{}': {err}",
                    local_root.display(),
                    expected.display()
                );
                self.record_sync_error(Some(folder.local_path.clone()), err.to_string());
            } else {
                retargeted += 1;
            }
        }
        retargeted
    }

    /// Safely transitions a fully synced local folder into a Smart-Synced directory link pointing
    /// into the mounted virtual drive, reclaiming local disk space without discarding any unsynced,
    /// modified, or ignored local-only files.
    pub fn free_up_local_folder(
        &self,
        folder: &SyncFolderConfig,
        exclude_patterns: &[String],
        mounted_drive_root: Option<&str>,
        guard: Option<&SafetyGuard>,
    ) -> Result<FreeUpFolderReport, SmartSyncError> {
        let _lock = self.transition_lock.lock();

        let Some(drive_root) = mounted_drive_root else {
            let err = SmartSyncError::VirtualDriveNotMounted;
            self.record_sync_error(Some(folder.local_path.clone()), err.to_string());
            return Err(err);
        };
        if !folder.enabled {
            let err = SmartSyncError::FolderDisabled {
                path: folder.local_path.clone(),
            };
            self.record_sync_error(Some(folder.local_path.clone()), err.to_string());
            return Err(err);
        }

        let local_root = PathBuf::from(&folder.local_path);
        let virtual_target = Self::resolve_virtual_target(drive_root, &folder.remote_path);

        self.check_guard_allows(folder, guard)?;

        if self.link_driver.is_directory_link(&local_root) {
            return self.refresh_existing_link(folder, local_root, virtual_target);
        }

        if !local_root.is_dir() {
            let err = SmartSyncError::FolderNotConfigured(folder.local_path.clone());
            self.record_sync_error(Some(folder.local_path.clone()), err.to_string());
            return Err(err);
        }

        self.verify_no_pending_uploads(folder)?;

        // Atomically isolate the local folder before hashing so no concurrent editor write can
        // introduce a TOCTOU gap between verification and backup deletion.
        let backup_path = self.isolate_local_folder(&local_root, &virtual_target)?;
        let verified =
            match self.verify_local_folder_persisted(folder, &backup_path, exclude_patterns) {
                Ok(v) => v,
                Err(err) => {
                    self.restore_isolated_backup(&backup_path, &local_root);
                    return Err(err);
                }
            };

        if let Err(err) = self.ensure_remote_directories(folder, &verified.subdirectories) {
            self.restore_isolated_backup(&backup_path, &local_root);
            self.record_sync_error(Some(folder.local_path.clone()), err.to_string());
            return Err(err);
        }

        self.link_and_commit_backup(&local_root, &virtual_target, &backup_path)?;

        // Also evict any cached copies for this folder from Content Cache.
        if let Err(err) = self.backend.free_up_space_recursive(&folder.remote_path) {
            log::warn!(
                "smart_sync folder '{}' linked, but Content Cache eviction reported: {err}",
                folder.remote_path
            );
        }

        Ok(FreeUpFolderReport {
            local_path: local_root,
            remote_path: folder.remote_path.clone(),
            virtual_target,
            verified_files: verified.file_count,
            freed_bytes: verified.total_bytes,
            already_smart_synced: false,
        })
    }

    fn ensure_remote_directories(
        &self,
        folder: &SyncFolderConfig,
        subdirectories: &[String],
    ) -> Result<(), SmartSyncError> {
        self.backend
            .ensure_remote_folder(&folder.remote_path)
            .map_err(SmartSyncError::Backend)?;
        for rel_dir in subdirectories {
            let remote_dir = join_remote_path(&folder.remote_path, rel_dir);
            self.backend
                .ensure_remote_folder(&remote_dir)
                .map_err(SmartSyncError::Backend)?;
        }
        Ok(())
    }

    fn check_guard_allows(
        &self,
        folder: &SyncFolderConfig,
        guard: Option<&SafetyGuard>,
    ) -> Result<(), SmartSyncError> {
        let Some(g) = guard else {
            return Ok(());
        };
        let local_scope = GuardScope::LocalFolder {
            local_path: folder.local_path.clone(),
            remote_path: folder.remote_path.clone(),
        };
        if g.pause_reason(&local_scope).is_some()
            || g.pause_reason(&GuardScope::VirtualDrive).is_some()
        {
            let err = SmartSyncError::FolderPausedByGuard {
                path: folder.local_path.clone(),
            };
            self.record_sync_error(Some(folder.local_path.clone()), err.to_string());
            return Err(err);
        }
        Ok(())
    }

    fn refresh_existing_link(
        &self,
        folder: &SyncFolderConfig,
        local_root: PathBuf,
        virtual_target: PathBuf,
    ) -> Result<FreeUpFolderReport, SmartSyncError> {
        self.verify_no_pending_uploads(folder)?;

        let current_target = self
            .link_driver
            .read_link_target(&local_root)
            .map_err(|reason| {
                let err = SmartSyncError::LinkFailed {
                    local_path: local_root.display().to_string(),
                    virtual_target: virtual_target.display().to_string(),
                    reason,
                };
                self.record_sync_error(Some(folder.local_path.clone()), err.to_string());
                err
            })?;
        let target_matches = current_target.as_ref().is_some_and(|cur| {
            normalize_local_path_key(&cur.display().to_string())
                == normalize_local_path_key(&virtual_target.display().to_string())
        });

        if !target_matches {
            if !folder.smart_synced {
                let err = SmartSyncError::LinkFailed {
                    local_path: local_root.display().to_string(),
                    virtual_target: virtual_target.display().to_string(),
                    reason: format!(
                        "path is already a directory link targeting '{}' rather than ARC Drive",
                        current_target
                            .map_or_else(|| "<unknown>".to_owned(), |p| p.display().to_string())
                    ),
                };
                self.record_sync_error(Some(folder.local_path.clone()), err.to_string());
                return Err(err);
            }
            self.repoint_directory_link(&local_root, &virtual_target)?;
        }

        let _ = self
            .backend
            .free_up_space_recursive(&folder.remote_path)
            .map_err(|err| {
                self.record_sync_error(Some(folder.local_path.clone()), err.clone());
                SmartSyncError::Backend(err)
            })?;
        Ok(FreeUpFolderReport {
            local_path: local_root,
            remote_path: folder.remote_path.clone(),
            virtual_target,
            verified_files: 0,
            freed_bytes: 0,
            already_smart_synced: true,
        })
    }

    fn repoint_directory_link(
        &self,
        local_root: &Path,
        new_target: &Path,
    ) -> Result<(), SmartSyncError> {
        let old_target = self.link_driver.read_link_target(local_root).ok().flatten();
        self.link_driver
            .remove_directory_link(local_root)
            .map_err(|reason| SmartSyncError::LinkFailed {
                local_path: local_root.display().to_string(),
                virtual_target: new_target.display().to_string(),
                reason,
            })?;
        if let Err(reason) = self
            .link_driver
            .create_directory_link(local_root, new_target)
        {
            if let Some(prev) = old_target {
                let _ = self.link_driver.create_directory_link(local_root, &prev);
            }
            return Err(SmartSyncError::LinkFailed {
                local_path: local_root.display().to_string(),
                virtual_target: new_target.display().to_string(),
                reason,
            });
        }
        Ok(())
    }

    fn verify_no_pending_uploads(&self, folder: &SyncFolderConfig) -> Result<(), SmartSyncError> {
        let pending = self
            .backend
            .has_pending_uploads_under(&folder.remote_path)
            .map_err(|msg| {
                self.record_sync_error(Some(folder.local_path.clone()), msg.clone());
                SmartSyncError::Backend(msg)
            })?;
        if pending {
            let err = SmartSyncError::UploadsPending {
                local_path: folder.local_path.clone(),
            };
            self.record_sync_error(Some(folder.local_path.clone()), err.to_string());
            return Err(err);
        }
        Ok(())
    }

    fn verify_local_folder_persisted(
        &self,
        folder: &SyncFolderConfig,
        scan_root: &Path,
        exclude_patterns: &[String],
    ) -> Result<VerifiedLocalTree, SmartSyncError> {
        let remote_items = self
            .backend
            .list_remote_subtree(&folder.remote_path)
            .map_err(|msg| {
                self.record_sync_error(Some(folder.local_path.clone()), msg.clone());
                SmartSyncError::Backend(msg)
            })?;

        let remote_prefix = folder.remote_path.trim_end_matches('/');
        let mut remote_files: HashMap<String, RemoteItem> = HashMap::new();
        for item in remote_items {
            if item.is_folder {
                continue;
            }
            if let Some(rel) = relative_from_remote_root(&item.drive_path, remote_prefix) {
                let key = if cfg!(windows) {
                    rel.to_lowercase()
                } else {
                    rel
                };
                remote_files.insert(key, item);
            }
        }

        let matcher = IgnoreMatcher::for_folder(scan_root, exclude_patterns);
        let mut verified = VerifiedLocalTree::default();
        let mut unsynced: Vec<String> = Vec::new();
        let mut ignored_local: Vec<String> = Vec::new();
        self.walk_and_verify_dir(
            scan_root,
            scan_root,
            &remote_files,
            &matcher,
            &mut verified,
            &mut unsynced,
            &mut ignored_local,
        )?;

        if !unsynced.is_empty() {
            unsynced.sort();
            let count = unsynced.len();
            let sample_paths: Vec<String> = unsynced.into_iter().take(MAX_SAMPLE_PATHS).collect();
            let sample = sample_paths.join(", ");
            let err = SmartSyncError::UnsyncedFilesPending {
                count,
                sample_paths,
                sample,
            };
            self.record_sync_error(Some(folder.local_path.clone()), err.to_string());
            return Err(err);
        }

        if !ignored_local.is_empty() {
            ignored_local.sort();
            let count = ignored_local.len();
            let sample_paths: Vec<String> =
                ignored_local.into_iter().take(MAX_SAMPLE_PATHS).collect();
            let sample = sample_paths.join(", ");
            let err = SmartSyncError::IgnoredLocalFilesPresent {
                count,
                sample_paths,
                sample,
            };
            self.record_sync_error(Some(folder.local_path.clone()), err.to_string());
            return Err(err);
        }

        Ok(verified)
    }

    fn walk_and_verify_dir(
        &self,
        scan_root: &Path,
        dir: &Path,
        remote_files: &HashMap<String, RemoteItem>,
        matcher: &IgnoreMatcher,
        verified: &mut VerifiedLocalTree,
        unsynced: &mut Vec<String>,
        ignored_local: &mut Vec<String>,
    ) -> Result<(), SmartSyncError> {
        let entries = fs::read_dir(dir).map_err(|err| {
            SmartSyncError::Backend(format!("failed to scan '{}': {err}", dir.display()))
        })?;

        for entry_res in entries {
            let entry = entry_res.map_err(|err| {
                SmartSyncError::Backend(format!(
                    "failed to read entry in '{}': {err}",
                    dir.display()
                ))
            })?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).map_err(|err| {
                SmartSyncError::Backend(format!("failed to stat '{}': {err}", path.display()))
            })?;
            let rel = path
                .strip_prefix(scan_root)
                .map_err(|err| SmartSyncError::Backend(err.to_string()))?
                .to_string_lossy()
                .replace('\\', "/");

            if meta.file_type().is_symlink() || is_path_directory_link(&path) {
                unsynced.push(rel);
                continue;
            }

            if meta.is_dir() {
                if !matcher.is_ignored(&rel, true) {
                    verified.subdirectories.push(rel);
                }
                self.walk_and_verify_dir(
                    scan_root,
                    &path,
                    remote_files,
                    matcher,
                    verified,
                    unsynced,
                    ignored_local,
                )?;
                continue;
            }

            if !meta.is_file() {
                continue;
            }

            let file_name = entry.file_name().to_string_lossy().to_lowercase();
            if is_disposable_os_metadata(&file_name) {
                continue;
            }
            if is_active_lock_or_temp(&file_name) || !(self.unlock_checker)(&path) {
                let err = SmartSyncError::FileLocked {
                    path: path.display().to_string(),
                };
                self.record_sync_error(Some(path.display().to_string()), err.to_string());
                return Err(err);
            }

            let lookup_key = if cfg!(windows) {
                rel.to_lowercase()
            } else {
                rel.clone()
            };
            let Some(remote) = remote_files.get(&lookup_key) else {
                if matcher.is_ignored(&rel, false) {
                    ignored_local.push(rel);
                } else {
                    unsynced.push(rel);
                }
                continue;
            };

            if !is_remote_persisted_and_matching(&path, meta.len(), remote)? {
                unsynced.push(rel);
                continue;
            }

            verified.file_count = verified.file_count.saturating_add(1);
            verified.total_bytes = verified.total_bytes.saturating_add(meta.len());
        }

        Ok(())
    }

    fn isolate_local_folder(
        &self,
        local_root: &Path,
        virtual_target: &Path,
    ) -> Result<PathBuf, SmartSyncError> {
        let parent = local_root.parent().ok_or_else(|| {
            let err = SmartSyncError::LinkFailed {
                local_path: local_root.display().to_string(),
                virtual_target: virtual_target.display().to_string(),
                reason: "cannot convert a filesystem root directory into a Smart Sync link"
                    .to_owned(),
            };
            self.record_sync_error(Some(local_root.display().to_string()), err.to_string());
            err
        })?;
        let seq = BACKUP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let backup_path = parent.join(format!(
            ".arke-smart-sync-backup-{}-{seq}",
            std::process::id()
        ));

        fs::rename(local_root, &backup_path).map_err(|err| {
            let smart_err = SmartSyncError::FileLocked {
                path: format!("{} ({err})", local_root.display()),
            };
            self.record_sync_error(
                Some(local_root.display().to_string()),
                smart_err.to_string(),
            );
            smart_err
        })?;
        Ok(backup_path)
    }

    fn restore_isolated_backup(&self, backup_path: &Path, local_root: &Path) -> Option<String> {
        if let Err(rollback_err) = fs::rename(backup_path, local_root) {
            let msg = format!(
                "rollback failed restoring '{}' (original files remain safely at '{}'): {rollback_err}",
                local_root.display(),
                backup_path.display()
            );
            log::error!("smart_sync {msg}");
            self.record_sync_error(Some(backup_path.display().to_string()), msg.clone());
            Some(msg)
        } else {
            None
        }
    }

    fn link_and_commit_backup(
        &self,
        local_root: &Path,
        virtual_target: &Path,
        backup_path: &Path,
    ) -> Result<(), SmartSyncError> {
        if let Err(reason) = self
            .link_driver
            .create_directory_link(local_root, virtual_target)
        {
            let rollback_note = self.restore_isolated_backup(backup_path, local_root);
            let full_reason =
                rollback_note.map_or_else(|| reason.clone(), |note| format!("{reason}; {note}"));
            let err = SmartSyncError::LinkFailed {
                local_path: local_root.display().to_string(),
                virtual_target: virtual_target.display().to_string(),
                reason: full_reason,
            };
            self.record_sync_error(Some(local_root.display().to_string()), err.to_string());
            return Err(err);
        }

        // Verify the newly created link resolves to a readable virtual directory BEFORE deleting
        // local backup bytes.
        if let Err(read_err) = fs::read_dir(local_root) {
            let _ = self.link_driver.remove_directory_link(local_root);
            let rollback_note = self.restore_isolated_backup(backup_path, local_root);
            let reason =
                format!("virtual drive target is not reachable through the new link ({read_err})");
            let full_reason =
                rollback_note.map_or_else(|| reason.clone(), |note| format!("{reason}; {note}"));
            let err = SmartSyncError::LinkFailed {
                local_path: local_root.display().to_string(),
                virtual_target: virtual_target.display().to_string(),
                reason: full_reason,
            };
            self.record_sync_error(Some(local_root.display().to_string()), err.to_string());
            return Err(err);
        }

        if let Err(err) = remove_dir_all_clearing_readonly(backup_path) {
            log::warn!(
                "smart_sync link created at '{}', but cleanup of temporary backup '{}' failed: {err}",
                local_root.display(),
                backup_path.display()
            );
        }
        Ok(())
    }

    fn record_sync_error(&self, path: Option<String>, message: String) {
        (self.error_reporter)(ErrorLogEntry {
            id: 0,
            timestamp_ms: now_epoch_ms(),
            category: ErrorCategory::SyncFailed,
            path,
            message,
        });
    }
}

#[derive(Default)]
struct VerifiedLocalTree {
    file_count: usize,
    total_bytes: u64,
    subdirectories: Vec<String>,
}

/// Removes `dir` recursively, clearing Windows read-only attributes on files/directories first so
/// repositories (e.g. `.git/objects/*`) and read-only documents reclaim space cleanly.
fn remove_dir_all_clearing_readonly(dir: &Path) -> std::io::Result<()> {
    clear_readonly_recursive(dir);
    fs::remove_dir_all(dir)
}

fn clear_readonly_recursive(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.permissions().readonly() {
        #[expect(
            clippy::permissions_set_readonly_false,
            reason = "Windows requires clearing the read-only attribute before deleting backed-up files during Smart Sync cleanup"
        )]
        {
            let mut perms = meta.permissions();
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
    }
    if meta.is_dir()
        && !meta.file_type().is_symlink()
        && let Ok(entries) = fs::read_dir(path)
    {
        for entry in entries.flatten() {
            clear_readonly_recursive(&entry.path());
        }
    }
}

fn is_disposable_os_metadata(lower_name: &str) -> bool {
    matches!(lower_name, "thumbs.db" | "desktop.ini" | ".ds_store")
}

fn is_active_lock_or_temp(lower_name: &str) -> bool {
    let ext = Path::new(lower_name)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");
    lower_name.starts_with("~$")
        || lower_name.starts_with(".arke-sync-")
        || ext.eq_ignore_ascii_case("tmp")
        || ext.eq_ignore_ascii_case("part")
        || ext.eq_ignore_ascii_case("crdownload")
}

fn is_remote_persisted_and_matching(
    local_path: &Path,
    local_size: u64,
    remote: &RemoteItem,
) -> Result<bool, SmartSyncError> {
    if local_size != remote.size {
        return Ok(false);
    }
    if remote.size > 0 && remote.telegram_message_id.unwrap_or(0) <= 0 {
        return Ok(false);
    }
    let Some(expected_sha) = remote.sha256.as_deref().filter(|s| !s.is_empty()) else {
        return Ok(remote.size == 0);
    };
    let actual_sha = hash_file(local_path).map_err(|err| {
        SmartSyncError::Backend(format!(
            "failed to hash '{}' during Smart Sync verification: {err}",
            local_path.display()
        ))
    })?;
    Ok(actual_sha.eq_ignore_ascii_case(expected_sha))
}

fn relative_from_remote_root(drive_path: &str, remote_prefix: &str) -> Option<String> {
    let prefix = if remote_prefix == "/" {
        "/".to_owned()
    } else {
        format!("{}/", remote_prefix.trim_end_matches('/'))
    };
    drive_path
        .strip_prefix(&prefix)
        .filter(|rel| !rel.is_empty())
        .map(str::to_owned)
}

fn normalize_drive_slash_path(raw: &str) -> String {
    let slash = raw.replace('\\', "/");
    let collapsed: Vec<&str> = slash.split('/').filter(|s| !s.is_empty()).collect();
    if collapsed.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", collapsed.join("/"))
    }
}

fn strip_extended_prefix(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(unc) = trimmed
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| trimmed.strip_prefix(r"\\?\unc\"))
    {
        format!(r"\\{unc}")
    } else if let Some(rest) = trimmed.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn strip_local_prefix_preserving_case(orig_raw: &str, prefix_raw: &str) -> String {
    let orig_slash = strip_extended_prefix(orig_raw).replace('\\', "/");
    let orig_trimmed = orig_slash.trim_end_matches('/');
    let prefix_slash = strip_extended_prefix(prefix_raw).replace('\\', "/");
    let prefix_clean = prefix_slash.trim_end_matches('/');
    let orig_segments: Vec<&str> = orig_trimmed.split('/').collect();
    let prefix_segments: Vec<&str> = prefix_clean.split('/').collect();
    if orig_segments.len() <= prefix_segments.len() {
        return String::new();
    }
    orig_segments[prefix_segments.len()..].join("/")
}

fn join_remote_path(remote_root: &str, rel: &str) -> String {
    let rel_clean = rel.trim_matches('/');
    if rel_clean.is_empty() {
        return normalize_drive_slash_path(remote_root);
    }
    let root_clean = remote_root.trim_end_matches('/');
    if root_clean.is_empty() || root_clean == "/" {
        format!("/{rel_clean}")
    } else {
        format!("{root_clean}/{rel_clean}")
    }
}

fn now_epoch_ms() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(i64::MAX)
}

#[cfg(windows)]
mod win_junction {
    //! Native Windows NTFS Directory Junction (`IO_REPARSE_TAG_MOUNT_POINT`) helpers.
    //!
    //! Unlike symlinks, NTFS directory junctions can be created by standard (non-admin) Windows
    //! users without Developer Mode enabled.

    use std::ffi::c_void;
    use std::os::windows::ffi::{OsStrExt as _, OsStringExt as _};
    use std::path::{Path, PathBuf};

    use arke_core::wide;
    use windows::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows::Win32::Storage::FileSystem::{
        CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_WRITE,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        GetFileAttributesW, INVALID_FILE_ATTRIBUTES, OPEN_EXISTING, RemoveDirectoryW,
    };
    use windows::Win32::System::IO::DeviceIoControl;
    use windows::Win32::System::Ioctl::{FSCTL_GET_REPARSE_POINT, FSCTL_SET_REPARSE_POINT};
    use windows::core::PCWSTR;

    use crate::sec::OwnedHandle;

    const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
    const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
    const MAX_REPARSE_BUFFER_BYTES: usize = 16 * 1024;
    const MAX_REPARSE_WORDS: usize = MAX_REPARSE_BUFFER_BYTES / 4;
    const MOUNT_POINT_HEADER_BYTES: usize = 16;
    const SYMLINK_HEADER_BYTES: usize = 20;

    /// Returns `true` strictly when `path` is a directory carrying an NTFS mount-point (junction)
    /// or directory symlink reparse tag — excluding CompactOS/WOF compressed files, Cloud Files
    /// placeholders, AppExecLink, and non-link reparse points.
    pub(super) fn is_directory_link(path: &Path) -> bool {
        let wide_path = wide(path);
        // SAFETY: `wide_path` is a NUL-terminated UTF-16 path slice valid for the duration of the call.
        let attrs = unsafe { GetFileAttributesW(PCWSTR(wide_path.as_ptr())) };
        let wanted = FILE_ATTRIBUTE_DIRECTORY.0 | FILE_ATTRIBUTE_REPARSE_POINT.0;
        if attrs == INVALID_FILE_ATTRIBUTES || (attrs & wanted) != wanted {
            return false;
        }
        read_reparse_buffer(&wide_path)
            .ok()
            .and_then(|buf| reparse_tag(&buf))
            .is_some_and(|tag| tag == IO_REPARSE_TAG_MOUNT_POINT || tag == IO_REPARSE_TAG_SYMLINK)
    }

    pub(super) fn create(link_path: &Path, target_path: &Path) -> Result<(), String> {
        let wide_link = wide(link_path);
        // SAFETY: `wide_link` is NUL-terminated UTF-16; default security descriptor is `None`.
        unsafe { CreateDirectoryW(PCWSTR(wide_link.as_ptr()), None) }.map_err(|err| {
            format!(
                "CreateDirectoryW failed for '{}': {err}",
                link_path.display()
            )
        })?;

        let result = set_reparse_point(&wide_link, target_path);
        if result.is_err() {
            // SAFETY: `wide_link` is a valid NUL-terminated UTF-16 path slice.
            let _ = unsafe { RemoveDirectoryW(PCWSTR(wide_link.as_ptr())) };
        }
        result
    }

    fn set_reparse_point(wide_link: &[u16], target_path: &Path) -> Result<(), String> {
        let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        let flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
        // SAFETY: `wide_link` is NUL-terminated UTF-16 and all flags are valid Win32 constants.
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide_link.as_ptr()),
                FILE_GENERIC_WRITE.0,
                share,
                None,
                OPEN_EXISTING,
                flags,
                None,
            )
        }
        .map_err(|err| format!("CreateFileW failed opening junction directory: {err}"))?;
        if handle == INVALID_HANDLE_VALUE {
            return Err("CreateFileW returned INVALID_HANDLE_VALUE".to_owned());
        }
        let owned = OwnedHandle(handle);

        let (words, byte_len) = build_mount_point_buffer(target_path)?;
        let buffer_len = u32::try_from(byte_len)
            .map_err(|err| format!("junction reparse buffer exceeds u32::MAX: {err}"))?;
        let mut bytes_returned: u32 = 0;
        // SAFETY: `owned.0` is an open directory handle with `FILE_GENERIC_WRITE`, `words` is a
        // 4-byte-aligned `REPARSE_DATA_BUFFER` whose initialized prefix is `buffer_len` bytes, and
        // `bytes_returned` is a valid stack pointer.
        unsafe {
            DeviceIoControl(
                owned.0,
                FSCTL_SET_REPARSE_POINT,
                Some(words.as_ptr().cast::<c_void>()),
                buffer_len,
                None,
                0,
                Some(&raw mut bytes_returned),
                None,
            )
        }
        .map_err(|err| format!("DeviceIoControl(FSCTL_SET_REPARSE_POINT) failed: {err}"))
    }

    /// Builds a 4-byte-aligned `REPARSE_DATA_BUFFER` for `IO_REPARSE_TAG_MOUNT_POINT` without
    /// lossy UTF-8 round-trips, normalizing `\\?\`, `\\?\UNC\`, `\??\`, UNC, and bare drive roots.
    fn build_mount_point_buffer(target_path: &Path) -> Result<(Vec<u32>, usize), String> {
        let raw_units: Vec<u16> = target_path
            .as_os_str()
            .encode_wide()
            .map(|u| {
                if u == u16::from(b'/') {
                    u16::from(b'\\')
                } else {
                    u
                }
            })
            .collect();
        if raw_units.is_empty() {
            return Err("junction target path is empty".to_owned());
        }

        let (sub_wide, print_wide) = normalize_junction_target_wide(&raw_units);
        let sub_bytes = sub_wide
            .len()
            .checked_mul(2)
            .and_then(|n| u16::try_from(n).ok())
            .ok_or_else(|| "junction substitute name exceeds u16 length".to_owned())?;
        let print_bytes = print_wide
            .len()
            .checked_mul(2)
            .and_then(|n| u16::try_from(n).ok())
            .ok_or_else(|| "junction print name exceeds u16 length".to_owned())?;
        let print_offset = sub_bytes
            .checked_add(2)
            .ok_or_else(|| "junction print offset overflow".to_owned())?;
        let path_buf_bytes = usize::from(sub_bytes) + 2 + usize::from(print_bytes) + 2;
        let reparse_data_len = u16::try_from(8 + path_buf_bytes)
            .map_err(|err| format!("junction reparse data length exceeds u16::MAX: {err}"))?;
        let total_len = 8 + usize::from(reparse_data_len);
        if total_len > MAX_REPARSE_BUFFER_BYTES {
            return Err("junction reparse buffer exceeds 16 KiB Windows limit".to_owned());
        }

        let mut bytes = Vec::with_capacity(total_len);
        bytes.extend_from_slice(&IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
        bytes.extend_from_slice(&reparse_data_len.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&sub_bytes.to_le_bytes());
        bytes.extend_from_slice(&print_offset.to_le_bytes());
        bytes.extend_from_slice(&print_bytes.to_le_bytes());
        for unit in sub_wide {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes.extend_from_slice(&0u16.to_le_bytes());
        for unit in print_wide {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes.extend_from_slice(&0u16.to_le_bytes());

        // Pack into 4-byte-aligned `Vec<u32>` so `REPARSE_DATA_BUFFER`'s `ULONG` alignment holds.
        let mut padded = bytes;
        while !padded.len().is_multiple_of(4) {
            padded.push(0);
        }
        let words: Vec<u32> = padded
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&chunk| u32::from_le_bytes(chunk))
            .collect();
        Ok((words, total_len))
    }

    fn normalize_junction_target_wide(raw: &[u16]) -> (Vec<u16>, Vec<u16>) {
        let ext_unc: [u16; 8] = (*b"\\\\?\\UNC\\").map(u16::from);
        let ext_unc_lo: [u16; 8] = (*b"\\\\?\\unc\\").map(u16::from);
        let ext_pfx: [u16; 4] = (*b"\\\\?\\").map(u16::from);
        let nt_pfx: [u16; 4] = (*b"\\??\\").map(u16::from);
        let unc_pfx: [u16; 2] = (*b"\\\\").map(u16::from);
        let nt_unc_pfx: [u16; 8] = (*b"\\??\\UNC\\").map(u16::from);

        if let Some(rest) = raw
            .strip_prefix(&ext_unc)
            .or_else(|| raw.strip_prefix(&ext_unc_lo))
        {
            let mut sub = nt_unc_pfx.to_vec();
            sub.extend_from_slice(rest);
            let mut print = unc_pfx.to_vec();
            print.extend_from_slice(rest);
            return (sub, print);
        }
        if let Some(rest) = raw.strip_prefix(&nt_pfx) {
            return (raw.to_vec(), rest.to_vec());
        }
        let stripped = raw.strip_prefix(&ext_pfx).unwrap_or(raw);
        if let Some(rest) = stripped.strip_prefix(&unc_pfx) {
            let mut sub = nt_unc_pfx.to_vec();
            sub.extend_from_slice(rest);
            return (sub, stripped.to_vec());
        }

        // Bare drive root `A:` must become `A:\` for a valid NTFS mount point.
        let mut print = stripped.to_vec();
        if print.len() == 2 && print[1] == u16::from(b':') {
            print.push(u16::from(b'\\'));
        }
        let mut sub = nt_pfx.to_vec();
        sub.extend_from_slice(&print);
        (sub, print)
    }

    pub(super) fn read_target(path: &Path) -> Result<Option<PathBuf>, String> {
        let wide_path = wide(path);
        // SAFETY: `wide_path` is a NUL-terminated UTF-16 path slice valid for the duration of the call.
        let attrs = unsafe { GetFileAttributesW(PCWSTR(wide_path.as_ptr())) };
        let wanted = FILE_ATTRIBUTE_DIRECTORY.0 | FILE_ATTRIBUTE_REPARSE_POINT.0;
        if attrs == INVALID_FILE_ATTRIBUTES || (attrs & wanted) != wanted {
            return Ok(None);
        }
        let buf = read_reparse_buffer(&wide_path)?;
        Ok(parse_link_target(&buf))
    }

    fn read_reparse_buffer(wide_path: &[u16]) -> Result<Vec<u8>, String> {
        let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        let flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
        // SAFETY: `wide_path` is NUL-terminated UTF-16 and `FILE_READ_ATTRIBUTES` allows querying reparse data.
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide_path.as_ptr()),
                FILE_READ_ATTRIBUTES.0,
                share,
                None,
                OPEN_EXISTING,
                flags,
                None,
            )
        }
        .map_err(|err| format!("CreateFileW failed reading junction: {err}"))?;
        let owned = OwnedHandle(handle);

        let mut words = vec![0u32; MAX_REPARSE_WORDS];
        let buf_len = u32::try_from(MAX_REPARSE_BUFFER_BYTES).unwrap_or(u32::MAX);
        let mut returned: u32 = 0;
        // SAFETY: `owned.0` is an open reparse point handle and `words` is a 4-byte-aligned 16 KiB buffer.
        unsafe {
            DeviceIoControl(
                owned.0,
                FSCTL_GET_REPARSE_POINT,
                None,
                0,
                Some(words.as_mut_ptr().cast::<c_void>()),
                buf_len,
                Some(&raw mut returned),
                None,
            )
        }
        .map_err(|err| format!("DeviceIoControl(FSCTL_GET_REPARSE_POINT) failed: {err}"))?;

        let valid_len = (returned as usize).min(MAX_REPARSE_BUFFER_BYTES);
        let mut out = Vec::with_capacity(valid_len);
        for word in &words {
            if out.len() >= valid_len {
                break;
            }
            let remaining = valid_len - out.len();
            let bytes = word.to_le_bytes();
            out.extend_from_slice(&bytes[..remaining.min(4)]);
        }
        Ok(out)
    }

    fn reparse_tag(buf: &[u8]) -> Option<u32> {
        let tag_bytes: [u8; 4] = buf.get(0..4)?.try_into().ok()?;
        Some(u32::from_le_bytes(tag_bytes))
    }

    fn parse_link_target(buf: &[u8]) -> Option<PathBuf> {
        let tag = reparse_tag(buf)?;
        let header_len = match tag {
            IO_REPARSE_TAG_MOUNT_POINT => MOUNT_POINT_HEADER_BYTES,
            IO_REPARSE_TAG_SYMLINK => SYMLINK_HEADER_BYTES,
            _ => return None,
        };
        if buf.len() < header_len {
            return None;
        }
        let sub_off = usize::from(u16::from_le_bytes(buf.get(8..10)?.try_into().ok()?));
        let sub_len = usize::from(u16::from_le_bytes(buf.get(10..12)?.try_into().ok()?));
        let print_off = usize::from(u16::from_le_bytes(buf.get(12..14)?.try_into().ok()?));
        let print_len = usize::from(u16::from_le_bytes(buf.get(14..16)?.try_into().ok()?));

        let path_buf = buf.get(header_len..)?;
        if print_len > 0
            && let Some(os) = decode_utf16_os(path_buf, print_off, print_len)
        {
            return Some(PathBuf::from(os));
        }
        let sub = decode_utf16_os(path_buf, sub_off, sub_len)?;
        let sub_str = sub.to_string_lossy();
        let stripped = sub_str.strip_prefix(r"\??\").unwrap_or(&sub_str);
        Some(PathBuf::from(stripped))
    }

    fn decode_utf16_os(
        data: &[u8],
        byte_offset: usize,
        byte_len: usize,
    ) -> Option<std::ffi::OsString> {
        let end = byte_offset.checked_add(byte_len)?;
        let slice = data.get(byte_offset..end)?;
        if !byte_len.is_multiple_of(2) {
            return None;
        }
        let units: Vec<u16> = slice
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&chunk| u16::from_le_bytes(chunk))
            .collect();
        Some(std::ffi::OsString::from_wide(&units))
    }

    pub(super) fn remove(link_path: &Path) -> Result<(), String> {
        let wide_link = wide(link_path);
        // SAFETY: `wide_link` is NUL-terminated UTF-16; `RemoveDirectoryW` deletes only the reparse
        // point itself and never descends into the target directory.
        unsafe { RemoveDirectoryW(PCWSTR(wide_link.as_ptr())) }.map_err(|err| {
            format!(
                "RemoveDirectoryW failed removing junction '{}': {err}",
                link_path.display()
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arke_remote::tg_store::hash_bytes;

    struct FakeSmartSyncBackend {
        pending_prefixes: Mutex<Vec<String>>,
        remote_items: Mutex<Vec<RemoteItem>>,
        ensured_folders: Mutex<Vec<String>>,
        pinned_paths: Mutex<Vec<String>>,
        freed_paths: Mutex<Vec<String>>,
    }

    impl FakeSmartSyncBackend {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                pending_prefixes: Mutex::new(Vec::new()),
                remote_items: Mutex::new(Vec::new()),
                ensured_folders: Mutex::new(Vec::new()),
                pinned_paths: Mutex::new(Vec::new()),
                freed_paths: Mutex::new(Vec::new()),
            })
        }

        fn add_remote_file(&self, drive_path: &str, bytes: &[u8], msg_id: Option<i64>) {
            self.remote_items.lock().push(RemoteItem {
                drive_path: drive_path.to_owned(),
                is_folder: false,
                size: bytes.len() as u64,
                modified_at_ms: 1_700_000_000_000,
                sha256: Some(hash_bytes(bytes)),
                telegram_message_id: msg_id,
            });
        }
    }

    impl SmartSyncBackend for FakeSmartSyncBackend {
        fn has_pending_uploads_under(&self, drive_path: &str) -> Result<bool, String> {
            let norm = drive_path.trim_end_matches('/');
            Ok(self
                .pending_prefixes
                .lock()
                .iter()
                .any(|p| p == norm || p.starts_with(&format!("{norm}/"))))
        }

        fn list_remote_subtree(&self, remote_root: &str) -> Result<Vec<RemoteItem>, String> {
            let prefix = format!("{}/", remote_root.trim_end_matches('/'));
            Ok(self
                .remote_items
                .lock()
                .iter()
                .filter(|item| item.drive_path.starts_with(&prefix))
                .cloned()
                .collect())
        }

        fn ensure_remote_folder(&self, drive_path: &str) -> Result<(), String> {
            self.ensured_folders.lock().push(drive_path.to_owned());
            Ok(())
        }

        fn pin_to_device_recursive(&self, drive_path: &str) -> Result<usize, String> {
            self.pinned_paths.lock().push(drive_path.to_owned());
            Ok(2)
        }

        fn free_up_space_recursive(&self, drive_path: &str) -> Result<usize, String> {
            if self.has_pending_uploads_under(drive_path)? {
                return Err("cannot free up space while uploads are pending".to_owned());
            }
            self.freed_paths.lock().push(drive_path.to_owned());
            Ok(1)
        }
    }

    fn make_folder_config(local: &Path, remote: &str) -> SyncFolderConfig {
        SyncFolderConfig {
            local_path: local.display().to_string(),
            remote_path: remote.to_owned(),
            enabled: true,
            smart_synced: false,
        }
    }

    #[test]
    fn system_directory_link_round_trip_and_safe_removal() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("virtual_target");
        let link = dir.path().join("local_link");
        fs::create_dir_all(&target).expect("create target");
        fs::write(target.join("hydrated.txt"), b"hello from virtual drive").expect("write target");

        let driver = SystemDirectoryLinkDriver;
        assert!(!driver.is_directory_link(&link));
        driver
            .create_directory_link(&link, &target)
            .expect("create directory link");
        assert!(driver.is_directory_link(&link));

        let read_target = driver
            .read_link_target(&link)
            .expect("read target")
            .expect("target present");
        assert_eq!(
            normalize_local_path_key(&read_target.display().to_string()),
            normalize_local_path_key(&target.display().to_string())
        );

        let content = fs::read_to_string(link.join("hydrated.txt")).expect("read through link");
        assert_eq!(content, "hello from virtual drive");

        driver
            .remove_directory_link(&link)
            .expect("remove directory link");
        assert!(!link.exists());
        assert_eq!(
            fs::read_to_string(target.join("hydrated.txt")).expect("target intact"),
            "hello from virtual drive"
        );
    }

    #[test]
    fn free_up_space_verifies_drive_channel_handles_readonly_and_retargets_on_remount() {
        let dir = tempfile::tempdir().expect("tempdir");
        let local_folder = dir.path().join("Projects");
        fs::create_dir_all(local_folder.join("sub")).expect("create local tree");
        let a_bytes = b"synced specification";
        let b_bytes = b"readonly architecture notes";
        fs::write(local_folder.join("spec.md"), a_bytes).expect("write spec");
        let ro_path = local_folder.join("sub").join("arch.md");
        fs::write(&ro_path, b_bytes).expect("write arch");
        let mut perms = fs::metadata(&ro_path).expect("meta").permissions();
        perms.set_readonly(true);
        fs::set_permissions(&ro_path, perms).expect("set readonly");
        fs::write(local_folder.join("Thumbs.db"), b"thumb").expect("write thumbs");

        let virtual_root_a = dir.path().join("vdrive_a");
        let virtual_folder_a = virtual_root_a
            .join("Computers")
            .join("WORKSTATION")
            .join("Projects");
        fs::create_dir_all(virtual_folder_a.join("sub")).expect("create vdrive_a");
        fs::write(virtual_folder_a.join("spec.md"), a_bytes).expect("write virtual spec");
        fs::write(virtual_folder_a.join("sub").join("arch.md"), b_bytes)
            .expect("write virtual arch");

        let backend = FakeSmartSyncBackend::new();
        backend.add_remote_file(
            "/Computers/WORKSTATION/Projects/spec.md",
            a_bytes,
            Some(101),
        );
        backend.add_remote_file(
            "/Computers/WORKSTATION/Projects/sub/arch.md",
            b_bytes,
            Some(102),
        );

        let errors: Arc<Mutex<Vec<ErrorLogEntry>>> = Arc::new(Mutex::new(Vec::new()));
        let err_sink = Arc::clone(&errors);
        let mgr = SmartSyncManager::with_defaults(
            Arc::clone(&backend) as Arc<dyn SmartSyncBackend>,
            Arc::new(move |entry| err_sink.lock().push(entry)),
        );

        let mut folder = make_folder_config(&local_folder, "/Computers/WORKSTATION/Projects");
        let report = mgr
            .free_up_local_folder(
                &folder,
                &[],
                Some(&virtual_root_a.display().to_string()),
                None,
            )
            .expect("free up space succeeds");

        assert_eq!(report.verified_files, 2);
        assert_eq!(report.freed_bytes, (a_bytes.len() + b_bytes.len()) as u64);
        assert!(!report.already_smart_synced);
        assert!(is_path_directory_link(&local_folder));
        assert!(errors.lock().is_empty());
        // No stale backup directory remains even though `arch.md` was read-only.
        let leftover_backups: Vec<_> = fs::read_dir(dir.path())
            .expect("read parent")
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".arke-smart-sync-backup-")
            })
            .collect();
        assert!(leftover_backups.is_empty());

        // Remount to a new virtual drive root -> retarget updates the junction seamlessly!
        folder.smart_synced = true;
        let virtual_root_b = dir.path().join("vdrive_b");
        let virtual_folder_b = virtual_root_b
            .join("Computers")
            .join("WORKSTATION")
            .join("Projects");
        fs::create_dir_all(&virtual_folder_b).expect("create vdrive_b");
        fs::write(virtual_folder_b.join("spec.md"), b"hydrated-from-drive-b").expect("write b");

        let retargeted =
            mgr.retarget_smart_synced_folders(&[folder], &virtual_root_b.display().to_string());
        assert_eq!(retargeted, 1);
        assert_eq!(
            fs::read(local_folder.join("spec.md")).expect("read after retarget"),
            b"hydrated-from-drive-b"
        );

        SystemDirectoryLinkDriver
            .remove_directory_link(&local_folder)
            .expect("remove link");
    }

    #[test]
    fn free_up_space_rejects_unsynced_modified_ignored_and_pending_files_without_losing_bytes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let local_folder = dir.path().join("Docs");
        fs::create_dir_all(&local_folder).expect("create local");
        fs::write(local_folder.join("modified.txt"), b"local edited version").expect("write");
        fs::write(local_folder.join("unsynced.txt"), b"never uploaded").expect("write");
        fs::write(local_folder.join("no_msg.txt"), b"placeholder only").expect("write");
        fs::write(local_folder.join("local.log"), b"ignored log").expect("write");

        let virtual_root = dir.path().join("virtual_drive");
        fs::create_dir_all(&virtual_root).expect("create virtual root");

        let backend = FakeSmartSyncBackend::new();
        backend.add_remote_file("/Computers/PC/Docs/modified.txt", b"older remote", Some(50));
        backend.add_remote_file(
            "/Computers/PC/Docs/no_msg.txt",
            b"placeholder only",
            Some(0),
        );

        let errors: Arc<Mutex<Vec<ErrorLogEntry>>> = Arc::new(Mutex::new(Vec::new()));
        let err_sink = Arc::clone(&errors);
        let mgr = SmartSyncManager::with_defaults(
            Arc::clone(&backend) as Arc<dyn SmartSyncBackend>,
            Arc::new(move |entry| err_sink.lock().push(entry)),
        );
        let folder = make_folder_config(&local_folder, "/Computers/PC/Docs");

        // Case 1: Pending upload queue job blocks immediately.
        backend
            .pending_prefixes
            .lock()
            .push("/Computers/PC/Docs/unsynced.txt".to_owned());
        let pending_err = mgr
            .free_up_local_folder(
                &folder,
                &["*.log".to_owned()],
                Some(&virtual_root.display().to_string()),
                None,
            )
            .expect_err("must block on pending uploads");
        assert!(matches!(pending_err, SmartSyncError::UploadsPending { .. }));
        assert!(!is_path_directory_link(&local_folder));
        backend.pending_prefixes.lock().clear();

        // Case 2: Unsynced / modified / unpersisted files block and restore folder cleanly.
        let unsynced_err = mgr
            .free_up_local_folder(
                &folder,
                &["*.log".to_owned()],
                Some(&virtual_root.display().to_string()),
                None,
            )
            .expect_err("must block on unsynced/modified files");
        assert!(matches!(
            unsynced_err,
            SmartSyncError::UnsyncedFilesPending { count: 3, .. }
        ));
        assert_eq!(
            fs::read(local_folder.join("unsynced.txt")).expect("preserved"),
            b"never uploaded"
        );

        // Case 3: Once regular files are synced, ignored local-only `local.log` triggers explicit
        // `IgnoredLocalFilesPresent` instead of misleading "uploads must finish first"!
        backend.add_remote_file(
            "/Computers/PC/Docs/modified.txt",
            b"local edited version",
            Some(51),
        );
        backend.add_remote_file(
            "/Computers/PC/Docs/unsynced.txt",
            b"never uploaded",
            Some(52),
        );
        backend.add_remote_file(
            "/Computers/PC/Docs/no_msg.txt",
            b"placeholder only",
            Some(53),
        );
        let ignored_err = mgr
            .free_up_local_folder(
                &folder,
                &["*.log".to_owned()],
                Some(&virtual_root.display().to_string()),
                None,
            )
            .expect_err("must warn about local-only ignored files");
        assert!(matches!(
            ignored_err,
            SmartSyncError::IgnoredLocalFilesPresent { count: 1, .. }
        ));
        assert!(!is_path_directory_link(&local_folder));
        assert_eq!(
            fs::read(local_folder.join("local.log")).expect("ignored file preserved"),
            b"ignored log"
        );
        assert!(errors.lock().len() >= 3);
    }

    #[test]
    fn free_up_space_rolls_back_when_virtual_target_is_unreachable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let local_folder = dir.path().join("RollbackMe");
        fs::create_dir_all(&local_folder).expect("create local");
        fs::write(local_folder.join("keep.txt"), b"precious").expect("write");

        let backend = FakeSmartSyncBackend::new();
        backend.add_remote_file("/Computers/PC/RollbackMe/keep.txt", b"precious", Some(99));

        let mgr = SmartSyncManager::with_defaults(
            Arc::clone(&backend) as Arc<dyn SmartSyncBackend>,
            Arc::new(|_| {}),
        );
        // Missing virtual directory target -> post-link reachability check must roll back!
        let missing_vdrive = dir.path().join("unmounted_drive");
        let folder = make_folder_config(&local_folder, "/Computers/PC/RollbackMe");
        let err = mgr
            .free_up_local_folder(
                &folder,
                &[],
                Some(&missing_vdrive.display().to_string()),
                None,
            )
            .expect_err("unreachable target should roll back");
        assert!(matches!(err, SmartSyncError::LinkFailed { .. }));
        assert!(!is_path_directory_link(&local_folder));
        assert!(local_folder.is_dir());
        assert_eq!(
            fs::read(local_folder.join("keep.txt")).expect("restored"),
            b"precious"
        );
    }

    #[test]
    fn pin_to_device_resolves_windows_unix_and_extended_paths_inside_smart_synced_folder() {
        let backend = FakeSmartSyncBackend::new();
        let mgr = SmartSyncManager::with_defaults(
            Arc::clone(&backend) as Arc<dyn SmartSyncBackend>,
            Arc::new(|_| {}),
        );
        let folders = vec![
            SyncFolderConfig {
                local_path: r"D:\Work\Projects".to_owned(),
                remote_path: "/Computers/MY-PC/Projects".to_owned(),
                enabled: true,
                smart_synced: true,
            },
            SyncFolderConfig {
                local_path: "/home/alice/Notes".to_owned(),
                remote_path: "/Computers/LINUX/Notes".to_owned(),
                enabled: true,
                smart_synced: true,
            },
        ];

        mgr.pin_path(r"\\?\D:\Work\Projects\sub\deck.pdf", &folders, Some("A:\\"))
            .expect("pin extended windows path");
        mgr.pin_path(r"D:\Work\Projects\sub", &folders, Some("A:\\"))
            .expect("pin folder");
        mgr.pin_path("/home/alice/Notes/todo.md", &folders, Some("A:\\"))
            .expect("pin unix local folder path");
        mgr.pin_path(
            r"A:\Computers\MY-PC\Projects\readme.md",
            &folders,
            Some("A:\\"),
        )
        .expect("pin via virtual drive");

        let pinned = backend.pinned_paths.lock().clone();
        assert_eq!(
            pinned,
            vec![
                "/Computers/MY-PC/Projects/sub/deck.pdf",
                "/Computers/MY-PC/Projects/sub",
                "/Computers/LINUX/Notes/todo.md",
                "/Computers/MY-PC/Projects/readme.md",
            ]
        );
    }
}
