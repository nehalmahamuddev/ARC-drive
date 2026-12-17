//! Virtual File System (VFS) core, on-demand `Content Cache` hydration, writable local staging,
//! and current-user Windows ACL policy for mounting ARC Drive via WinFsp.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use arke_core::EntryKind;
use arke_remote::RemoteError;
use arke_remote::tg::{TRASH_PATH, TelegramDrive};
use arke_remote::tg_store::{DriveNode, normalize_path};
use parking_lot::{Mutex, RwLock};
use thiserror::Error;

use crate::guard::{GuardCheck, SafetyGuard};
use crate::proto::{GuardScope, MassDeleteDecision, PendingDeleteDirection};

/// Feature-gated thin WinFsp `FileSystemContext` / `FileSystemHost` adapter.
#[cfg(all(windows, feature = "winfsp"))]
pub mod winfsp_host;

/// Windows `FILE_ATTRIBUTE_READONLY`.
pub const ATTR_READONLY: u32 = 0x0000_0001;
/// Windows `FILE_ATTRIBUTE_HIDDEN`.
pub const ATTR_HIDDEN: u32 = 0x0000_0002;
/// Windows `FILE_ATTRIBUTE_SYSTEM`.
pub const ATTR_SYSTEM: u32 = 0x0000_0004;
/// Windows `FILE_ATTRIBUTE_DIRECTORY`.
pub const ATTR_DIRECTORY: u32 = 0x0000_0010;
/// Windows `FILE_ATTRIBUTE_NORMAL`.
pub const ATTR_NORMAL: u32 = 0x0000_0080;

/// Default reported virtual volume size (1 TiB) so Windows apps see ample cloud capacity.
const DEFAULT_VIRTUAL_CAPACITY_BYTES: u64 = 1024 * 1024 * 1024 * 1024;

/// Top-level system and virtual `Trash` paths protected against unauthorized writes.
const PROTECTED_TOP_SEGMENTS: [&str; 5] = [
    ".trash",
    "system volume information",
    "$recycle.bin",
    "$extend",
    "desktop.ini",
];

/// Typed domain error returned by [`ReadOnlyVfs`] and [`VfsBackend`] operations.
#[derive(Debug, Error)]
pub enum VfsError {
    /// Target file or directory does not exist in the `Metadata Cache`.
    #[error("path not found: {0}")]
    NotFound(String),
    /// Directory listing requested on a regular file.
    #[error("not a directory: {0}")]
    NotADirectory(String),
    /// Byte read requested on a directory handle.
    #[error("is a directory: {0}")]
    IsADirectory(String),
    /// Path syntax is invalid or attempts directory traversal.
    #[error("invalid VFS path: {0}")]
    InvalidPath(String),
    /// Caller attempted to create or rename onto an existing path when disallowed.
    #[error("path already exists: {0}")]
    AlreadyExists(String),
    /// Caller attempted an operation denied by the current-user or system/Trash ACL policy.
    #[error("access denied: {0}")]
    AccessDenied(String),
    /// Caller attempted a write operation on a read-only virtual mount.
    #[error("virtual drive is read-only: {0}")]
    ReadOnly(String),
    /// Underlying `TelegramDrive` or `Metadata Cache` error.
    #[error("VFS backend error: {0}")]
    Backend(String),
    /// Local `Content Cache` I/O error while reading a hydrated file.
    #[error("VFS I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Kind of node projected onto the virtual drive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VfsNodeKind {
    /// Regular cloud file (hydrated on demand when read).
    File,
    /// Virtual folder served directly from the `Metadata Cache`.
    Directory,
}

/// Metadata projected for one virtual drive entry without downloading file bodies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VfsNodeInfo {
    /// Canonical ARC Drive path (`"/"`, `"/Docs/readme.txt"`).
    pub path: String,
    /// Leaf entry name (`"readme.txt"` or `"/"` for root).
    pub name: String,
    /// File or directory.
    pub kind: VfsNodeKind,
    /// Logical byte size (`0` for directories).
    pub size: u64,
    /// Creation time in Unix epoch milliseconds.
    pub created_at_ms: i64,
    /// Last modification time in Unix epoch milliseconds.
    pub modified_at_ms: i64,
    /// Windows `FILE_ATTRIBUTE_*` bitmask.
    pub attributes: u32,
}

impl VfsNodeInfo {
    /// Constructs directory metadata with appropriate Windows attributes.
    pub fn directory(
        path: impl Into<String>,
        name: impl Into<String>,
        created_at_ms: i64,
        modified_at_ms: i64,
    ) -> Self {
        let path = path.into();
        let mut attributes = ATTR_DIRECTORY | ATTR_READONLY;
        if is_protected_path(&path) {
            attributes |= ATTR_HIDDEN | ATTR_SYSTEM;
        }
        Self {
            path,
            name: name.into(),
            kind: VfsNodeKind::Directory,
            size: 0,
            created_at_ms,
            modified_at_ms,
            attributes,
        }
    }

    /// Constructs file metadata with appropriate Windows attributes.
    pub fn file(
        path: impl Into<String>,
        name: impl Into<String>,
        size: u64,
        created_at_ms: i64,
        modified_at_ms: i64,
    ) -> Self {
        let path = path.into();
        let mut attributes = ATTR_READONLY;
        if is_protected_path(&path) {
            attributes |= ATTR_HIDDEN | ATTR_SYSTEM;
        }
        Self {
            path,
            name: name.into(),
            kind: VfsNodeKind::File,
            size,
            created_at_ms,
            modified_at_ms,
            attributes,
        }
    }

    /// Adjusts `FILE_ATTRIBUTE_READONLY` according to whether the mount is writable while always
    /// keeping protected system and virtual `Trash` paths read-only.
    #[must_use]
    pub fn with_writable(mut self, writable: bool) -> Self {
        if writable && !is_protected_path(&self.path) {
            self.attributes &= !ATTR_READONLY;
            if self.kind == VfsNodeKind::File && self.attributes == 0 {
                self.attributes = ATTR_NORMAL;
            }
        }
        self
    }
}

/// Virtual volume capacity and label reported to Windows File Explorer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VfsVolumeInfo {
    /// Total virtual capacity in bytes.
    pub total_bytes: u64,
    /// Remaining virtual free space in bytes.
    pub free_bytes: u64,
    /// Volume label displayed in This PC (e.g. `"ARC Drive"`).
    pub label: String,
}

/// Access intent requested when opening a virtual drive path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessIntent {
    /// Attributes, security descriptor, or directory probe only (never hydrates file bodies).
    MetadataOnly,
    /// Opening a file or directory for reading bytes or enumerating entries.
    ReadData,
    /// Any write, delete, rename, or attribute-mutating access request.
    Write,
}

/// Open handle returned by [`ArcDriveVfs::open`] / [`ArcDriveVfs::create_file`] and passed to
/// [`ArcDriveVfs::read_at`], [`ArcDriveVfs::write_at`], and [`ArcDriveVfs::truncate`].
#[derive(Debug)]
pub struct OpenHandle {
    info: Mutex<VfsNodeInfo>,
    writable: bool,
    base_sha256: Option<String>,
    dirty: AtomicBool,
    hydrated_path: Mutex<Option<PathBuf>>,
    staging_path: Mutex<Option<PathBuf>>,
}

impl OpenHandle {
    /// Returns a snapshot of the node metadata currently associated with this handle.
    pub fn info(&self) -> VfsNodeInfo {
        self.info.lock().clone()
    }

    /// Returns `true` when this handle was opened or created with write permission.
    pub const fn is_writable(&self) -> bool {
        self.writable
    }

    /// Returns `true` when bytes were written or truncated through this handle.
    pub fn is_dirty(&self) -> bool {
        self.dirty.load(Ordering::Acquire)
    }

    /// Returns the synced remote SHA-256 captured when the handle was opened, if known.
    pub fn base_sha256(&self) -> Option<&str> {
        self.base_sha256.as_deref()
    }

    /// Updates the handle's cached path and leaf name after an open-handle rename.
    pub fn update_renamed_path(&self, new_canonical: &str) {
        let mut info = self.info.lock();
        new_canonical.clone_into(&mut info.path);
        new_canonical
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("/")
            .clone_into(&mut info.name);
    }
}

/// Observer notified by [`ArcDriveVfs`] whenever a file is modified, renamed, or deleted so
/// background debounced writeback can schedule or cancel uploads.
pub trait VfsWriteObserver: Send + Sync + 'static {
    /// Records that `drive_path` was modified locally in `staging_path`.
    fn on_file_modified(&self, drive_path: &str, staging_path: &Path, base_sha256: Option<&str>);

    /// Records that `from_path` was renamed or moved to `to_path`.
    fn on_path_renamed(&self, from_path: &str, to_path: &str);

    /// Records that `drive_path` (file or folder) was moved to 30-day virtual `Trash`.
    fn on_path_deleted(&self, drive_path: &str);
}

/// Backend seam connecting [`ArcDriveVfs`] to ARC Drive's `Metadata Cache` and `Content Cache`.
pub trait VfsBackend: Send + Sync + 'static {
    /// Looks up metadata for canonical `drive_path` strictly from the `Metadata Cache`.
    fn stat(&self, drive_path: &str) -> Result<VfsNodeInfo, VfsError>;

    /// Lists direct children of canonical `drive_path` strictly from the `Metadata Cache`.
    fn list_dir(&self, drive_path: &str) -> Result<Vec<VfsNodeInfo>, VfsError>;

    /// Hydrates canonical `drive_path` into the local `Content Cache` on demand and returns its
    /// disk path.
    fn hydrate(&self, drive_path: &str) -> Result<PathBuf, VfsError>;

    /// Returns virtual volume capacity and label metadata.
    fn volume_info(&self) -> Result<VfsVolumeInfo, VfsError>;

    /// Returns the last-synced remote SHA-256 hash stored in `Metadata Cache`, if any.
    fn file_sha256(&self, _drive_path: &str) -> Result<Option<String>, VfsError> {
        Ok(None)
    }

    /// Creates a new file entry (or truncates an existing one when `!create_new`) immediately in
    /// the `Metadata Cache`.
    fn create_file(&self, drive_path: &str, _create_new: bool) -> Result<VfsNodeInfo, VfsError> {
        Err(VfsError::ReadOnly(drive_path.to_owned()))
    }

    /// Creates a new folder immediately in the `Metadata Cache`.
    fn mkdir(&self, drive_path: &str) -> Result<VfsNodeInfo, VfsError> {
        Err(VfsError::ReadOnly(drive_path.to_owned()))
    }

    /// Updates a file's local `size` and `modified_at_ms` immediately in the `Metadata Cache`.
    fn update_file_metadata(
        &self,
        drive_path: &str,
        _size: u64,
        _modified_at_ms: i64,
    ) -> Result<VfsNodeInfo, VfsError> {
        Err(VfsError::ReadOnly(drive_path.to_owned()))
    }

    /// Renames or moves a file or folder subtree immediately in the `Metadata Cache`.
    fn rename(&self, from_path: &str, _to_path: &str) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly(from_path.to_owned()))
    }

    /// Moves an active file or folder subtree into 30-day virtual `Trash` (never permanent).
    fn move_to_trash(&self, drive_path: &str) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly(drive_path.to_owned()))
    }

    /// Restores the most recent virtual `Trash` entry whose `original_path` matches `drive_path`.
    fn restore_from_trash_by_path(&self, _drive_path: &str) -> Result<bool, VfsError> {
        Ok(false)
    }

    /// Returns total count of active files currently tracked in `Metadata Cache` (used by the
    /// mass-delete ratio protection guard).
    fn total_active_items(&self) -> usize {
        0
    }

    /// Returns the number of active files represented by `drive_path` (1 for a file, or the number
    /// of active descendant files when deleting a folder subtree).
    fn subtree_item_count(&self, _drive_path: &str) -> usize {
        1
    }
}

/// Production [`VfsBackend`] backed directly by a live [`TelegramDrive`].
pub struct TelegramVfsBackend {
    drive: Arc<TelegramDrive>,
    meter: Option<Arc<crate::daemon::TransferMeter>>,
}

impl TelegramVfsBackend {
    /// Wraps `drive` so [`ReadOnlyVfs`] reads from its offline `Metadata Cache` and hydrates via
    /// its bounded `Content Cache`.
    pub fn new(drive: Arc<TelegramDrive>) -> Self {
        Self { drive, meter: None }
    }

    /// Attaches a shared [`crate::daemon::TransferMeter`] so on-demand hydrations report live
    /// download throughput to the daemon status tile.
    #[must_use]
    pub fn with_transfer_meter(mut self, meter: Arc<crate::daemon::TransferMeter>) -> Self {
        self.meter = Some(meter);
        self
    }
}

fn map_remote_error(path: &str, err: RemoteError) -> VfsError {
    match err {
        RemoteError::NotFound => VfsError::NotFound(path.to_owned()),
        RemoteError::Exists => VfsError::AlreadyExists(path.to_owned()),
        RemoteError::NeedsLogin | RemoteError::LoginFailed | RemoteError::Denied => {
            VfsError::AccessDenied(path.to_owned())
        }
        RemoteError::Server(msg) if msg.starts_with("not a folder:") => {
            VfsError::NotADirectory(path.to_owned())
        }
        other => VfsError::Backend(other.to_string()),
    }
}

fn node_to_vfs_info(node: &DriveNode) -> VfsNodeInfo {
    if node.is_folder {
        VfsNodeInfo::directory(&node.path, &node.name, node.created_at, node.modified_at)
    } else {
        VfsNodeInfo::file(
            &node.path,
            &node.name,
            node.size,
            node.created_at,
            node.modified_at,
        )
    }
}

fn system_time_to_ms(time: Option<std::time::SystemTime>) -> i64 {
    time.and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn entry_to_vfs_info(canonical_path: String, entry: &arke_core::Entry) -> VfsNodeInfo {
    let modified = system_time_to_ms(entry.modified);
    let created = entry
        .created
        .map_or(modified, |t| system_time_to_ms(Some(t)));
    match entry.kind {
        EntryKind::Dir => {
            VfsNodeInfo::directory(canonical_path, entry.name.as_ref(), created, modified)
        }
        EntryKind::File | EntryKind::Link { .. } => VfsNodeInfo::file(
            canonical_path,
            entry.name.as_ref(),
            entry.size,
            created,
            modified,
        ),
    }
}

impl VfsBackend for TelegramVfsBackend {
    fn stat(&self, drive_path: &str) -> Result<VfsNodeInfo, VfsError> {
        if drive_path == "/" {
            return Ok(VfsNodeInfo::directory("/", "/", 0, 0));
        }
        let entry = self
            .drive
            .stat(drive_path)
            .map_err(|err| map_remote_error(drive_path, err))?;
        Ok(entry_to_vfs_info(drive_path.to_owned(), &entry))
    }

    fn list_dir(&self, drive_path: &str) -> Result<Vec<VfsNodeInfo>, VfsError> {
        let entries = self
            .drive
            .list_dir(drive_path)
            .map_err(|err| map_remote_error(drive_path, err))?;
        let mut out = Vec::with_capacity(entries.len());
        for entry in &entries {
            let child_path = if drive_path == "/" {
                format!("/{}", entry.name)
            } else {
                format!("{drive_path}/{}", entry.name)
            };
            out.push(entry_to_vfs_info(child_path, entry));
        }
        Ok(out)
    }

    fn hydrate(&self, drive_path: &str) -> Result<PathBuf, VfsError> {
        let already_cached = self.drive.is_file_cached(drive_path);
        let _active = (!already_cached)
            .then(|| {
                self.meter
                    .as_ref()
                    .map(crate::daemon::TransferMeter::begin_transfer)
            })
            .flatten();
        let path = self
            .drive
            .fetch_to_cache(drive_path, u64::MAX)
            .map_err(|err| map_remote_error(drive_path, err))?;
        if !already_cached
            && let Some(meter) = &self.meter
            && let Ok(meta) = fs::metadata(&path)
        {
            meter.record_download_bytes(meta.len());
        }
        Ok(path)
    }

    fn volume_info(&self) -> Result<VfsVolumeInfo, VfsError> {
        let used = self.drive.storage_stats().map_or(0, |s| {
            s.drive_bytes
                .saturating_add(s.inbox_bytes)
                .saturating_add(s.trash_bytes)
        });
        let total = DEFAULT_VIRTUAL_CAPACITY_BYTES.max(used.saturating_add(1024 * 1024 * 1024));
        Ok(VfsVolumeInfo {
            total_bytes: total,
            free_bytes: total.saturating_sub(used),
            label: "ARC Drive".to_owned(),
        })
    }

    fn file_sha256(&self, drive_path: &str) -> Result<Option<String>, VfsError> {
        let node = self
            .drive
            .stat_node(drive_path)
            .map_err(|err| map_remote_error(drive_path, err))?;
        Ok(node.and_then(|n| n.sha256))
    }

    fn create_file(&self, drive_path: &str, create_new: bool) -> Result<VfsNodeInfo, VfsError> {
        let node = self
            .drive
            .vfs_create_file(drive_path, create_new)
            .map_err(|err| map_remote_error(drive_path, err))?;
        Ok(node_to_vfs_info(&node))
    }

    fn mkdir(&self, drive_path: &str) -> Result<VfsNodeInfo, VfsError> {
        let node = self
            .drive
            .vfs_mkdir(drive_path)
            .map_err(|err| map_remote_error(drive_path, err))?;
        Ok(node_to_vfs_info(&node))
    }

    fn update_file_metadata(
        &self,
        drive_path: &str,
        size: u64,
        modified_at_ms: i64,
    ) -> Result<VfsNodeInfo, VfsError> {
        let node = self
            .drive
            .vfs_update_file_metadata(drive_path, size, modified_at_ms)
            .map_err(|err| map_remote_error(drive_path, err))?;
        Ok(node_to_vfs_info(&node))
    }

    fn rename(&self, from_path: &str, to_path: &str) -> Result<(), VfsError> {
        self.drive
            .vfs_rename(from_path, to_path)
            .map_err(|err| map_remote_error(to_path, err))
    }

    fn move_to_trash(&self, drive_path: &str) -> Result<(), VfsError> {
        self.drive
            .vfs_move_to_trash(drive_path)
            .map(|_| ())
            .map_err(|err| map_remote_error(drive_path, err))
    }

    fn restore_from_trash_by_path(&self, drive_path: &str) -> Result<bool, VfsError> {
        self.drive
            .vfs_restore_from_trash_by_path(drive_path)
            .map(|count| count > 0)
            .map_err(|err| map_remote_error(drive_path, err))
    }

    fn total_active_items(&self) -> usize {
        self.drive
            .storage_stats()
            .ok()
            .and_then(|s| usize::try_from(s.drive_files).ok())
            .unwrap_or(0)
    }

    fn subtree_item_count(&self, drive_path: &str) -> usize {
        let Ok(Some(node)) = self.drive.stat_node(drive_path) else {
            return 1;
        };
        if !node.is_folder {
            return 1;
        }
        self.drive.list_subtree(drive_path).ok().map_or(1, |nodes| {
            nodes.iter().filter(|n| !n.is_folder).count().max(1)
        })
    }
}

/// Normalizes a Windows VFS path (e.g. `r"\Docs\readme.txt"`) into a canonical ARC Drive path
/// (`"/Docs/readme.txt"`), rejecting traversal segments, NUL bytes, and alternate data streams.
pub fn normalize_vfs_path(win_path: &str) -> Result<String, VfsError> {
    if win_path.contains(':') {
        return Err(VfsError::InvalidPath(format!(
            "colon / alternate data stream not allowed: {win_path}"
        )));
    }
    normalize_path(win_path).map_err(|err| VfsError::InvalidPath(err.to_string()))
}

/// Returns `true` when `drive_path` refers to virtual `Trash` (`/.trash`) or a reserved Windows
/// system path (`System Volume Information`, `$RECYCLE.BIN`, etc.).
pub fn is_protected_path(drive_path: &str) -> bool {
    let Ok(canonical) = normalize_path(drive_path) else {
        return false;
    };
    if canonical == TRASH_PATH || canonical.starts_with("/.trash/") {
        return true;
    }
    let first_segment = canonical
        .trim_start_matches('/')
        .split('/')
        .next()
        .unwrap_or("");
    let lower = first_segment.to_ascii_lowercase();
    PROTECTED_TOP_SEGMENTS.iter().any(|&p| p == lower)
}

/// Builds a protected read-only Windows SDDL security descriptor restricting access strictly to
/// `user_sid`.
pub fn build_vfs_sddl(user_sid: &str, drive_path: &str) -> Result<String, VfsError> {
    build_vfs_sddl_for_mode(user_sid, drive_path, false)
}

/// Builds a protected Windows SDDL security descriptor restricting access strictly to `user_sid`.
///
/// The protected DACL (`D:P(...)`) blocks inheritance and never grants access to `WD` (Everyone)
/// or `BU` (Builtin Users):
/// - Protected system and virtual `Trash` paths ALWAYS receive `FRFX` (file read + execute only,
///   blocking write, delete, and ACL edits even on writable mounts).
/// - Normal paths receive `FA` (current-user full access) when `writable` is `true`, or `GRGX`
///   when read-only.
pub fn build_vfs_sddl_for_mode(
    user_sid: &str,
    drive_path: &str,
    writable: bool,
) -> Result<String, VfsError> {
    if !crate::sec::is_plain_sid(user_sid) {
        return Err(VfsError::AccessDenied(format!(
            "invalid Windows SID for VFS ACL: {user_sid}"
        )));
    }
    let canonical = normalize_vfs_path(drive_path)?;
    let rights = if is_protected_path(&canonical) {
        "FRFX"
    } else if writable {
        "FA"
    } else {
        "GRGX"
    };
    Ok(format!(
        "O:{user_sid}G:{user_sid}D:P(A;;{rights};;;{user_sid})"
    ))
}

/// Backwards-compatible alias for [`ArcDriveVfs`].
pub type ReadOnlyVfs = ArcDriveVfs;

#[derive(Clone, Debug)]
struct ActiveStaging {
    path: PathBuf,
    base_sha256: Option<String>,
}

/// Pure-Rust VFS core serving directory metadata from `Metadata Cache`, hydrating opened files on
/// demand into `Content Cache`, and staging writable edits for debounced `Upload Queue` sync.
pub struct ArcDriveVfs {
    backend: Arc<dyn VfsBackend>,
    writable: bool,
    staging_dir: Option<PathBuf>,
    staging_seq: AtomicU64,
    active_staging: RwLock<HashMap<String, ActiveStaging>>,
    observer: RwLock<Option<Arc<dyn VfsWriteObserver>>>,
    safety_guard: RwLock<Option<Arc<SafetyGuard>>>,
}

impl ArcDriveVfs {
    /// Creates a new read-only VFS backed by `backend`.
    pub fn new(backend: Arc<dyn VfsBackend>) -> Arc<Self> {
        Arc::new(Self {
            backend,
            writable: false,
            staging_dir: None,
            staging_seq: AtomicU64::new(0),
            active_staging: RwLock::new(HashMap::new()),
            observer: RwLock::new(None),
            safety_guard: RwLock::new(None),
        })
    }

    /// Creates a writable VFS backed by `backend` using `staging_dir` for Copy-on-Write local
    /// edits so shared deduplicated `Content Cache` files are never mutated in place.
    pub fn new_writable(backend: Arc<dyn VfsBackend>, staging_dir: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            backend,
            writable: true,
            staging_dir: Some(staging_dir),
            staging_seq: AtomicU64::new(0),
            active_staging: RwLock::new(HashMap::new()),
            observer: RwLock::new(None),
            safety_guard: RwLock::new(None),
        })
    }

    /// Returns `true` when this VFS instance permits write, rename, and soft-delete operations.
    pub const fn is_writable(&self) -> bool {
        self.writable
    }

    /// Attaches a [`VfsWriteObserver`] notified on local writes, renames, and soft-deletes.
    pub fn set_write_observer(&self, observer: Arc<dyn VfsWriteObserver>) {
        *self.observer.write() = Some(observer);
    }

    /// Attaches a shared [`SafetyGuard`] that blocks abnormal mass-delete bursts and unmount
    /// deletions inside the virtual drive.
    pub fn set_safety_guard(&self, guard: Arc<SafetyGuard>) {
        *self.safety_guard.write() = Some(guard);
    }

    /// Returns metadata for `win_path` directly from `Metadata Cache` without hydrating bytes.
    pub fn stat_path(&self, win_path: &str) -> Result<VfsNodeInfo, VfsError> {
        let canonical = normalize_vfs_path(win_path)?;
        let info = self.backend.stat(&canonical)?;
        Ok(info.with_writable(self.writable))
    }

    /// Lists children of `win_path` directly from `Metadata Cache` without hydrating bytes.
    pub fn list_directory(&self, win_path: &str) -> Result<Vec<VfsNodeInfo>, VfsError> {
        let canonical = normalize_vfs_path(win_path)?;
        let entries = self.backend.list_dir(&canonical)?;
        Ok(entries
            .into_iter()
            .map(|e| e.with_writable(self.writable))
            .collect())
    }

    /// Returns volume capacity and label metadata.
    pub fn volume_info(&self) -> Result<VfsVolumeInfo, VfsError> {
        self.backend.volume_info()
    }

    /// Opens `win_path` according to `intent`.
    ///
    /// Rejects writes on read-only mounts (`ReadOnly`) and on protected system/`Trash` paths
    /// (`AccessDenied`). Opening never eagerly downloads bytes so Explorer probes remain instant.
    pub fn open(&self, win_path: &str, intent: AccessIntent) -> Result<OpenHandle, VfsError> {
        let canonical = normalize_vfs_path(win_path)?;
        let wants_write = intent == AccessIntent::Write;
        if wants_write {
            self.require_writable_target(&canonical)?;
        }
        let info = self.backend.stat(&canonical)?.with_writable(self.writable);
        let base_sha256 = if wants_write && info.kind == VfsNodeKind::File {
            self.backend.file_sha256(&canonical).ok().flatten()
        } else {
            None
        };
        let staged = self.current_active_staging(&canonical);
        Ok(OpenHandle {
            info: Mutex::new(info),
            writable: wants_write,
            base_sha256,
            dirty: AtomicBool::new(false),
            hydrated_path: Mutex::new(None),
            staging_path: Mutex::new(staged),
        })
    }

    /// Creates a new file (or truncates an existing file when `!create_new`) in `Metadata Cache`
    /// immediately and returns a writable [`OpenHandle`].
    pub fn create_file(&self, win_path: &str, create_new: bool) -> Result<OpenHandle, VfsError> {
        let canonical = normalize_vfs_path(win_path)?;
        self.require_writable_target(&canonical)?;
        if canonical == "/" {
            return Err(VfsError::IsADirectory(canonical));
        }
        let base_sha256 = if create_new {
            None
        } else {
            self.backend.file_sha256(&canonical).ok().flatten()
        };
        let info = self
            .backend
            .create_file(&canonical, create_new)?
            .with_writable(self.writable);
        let staging = self.allocate_staging_file(&canonical, &[])?;
        self.active_staging.write().insert(
            canonical.clone(),
            ActiveStaging {
                path: staging.clone(),
                base_sha256: base_sha256.clone(),
            },
        );
        self.notify_modified(&canonical, &staging, base_sha256.as_deref());
        Ok(OpenHandle {
            info: Mutex::new(info),
            writable: true,
            base_sha256,
            dirty: AtomicBool::new(true),
            hydrated_path: Mutex::new(None),
            staging_path: Mutex::new(Some(staging)),
        })
    }

    /// Creates a folder immediately in the `Metadata Cache`.
    pub fn mkdir(&self, win_path: &str) -> Result<VfsNodeInfo, VfsError> {
        let canonical = normalize_vfs_path(win_path)?;
        self.require_writable_target(&canonical)?;
        if canonical == "/" {
            return Err(VfsError::AlreadyExists(canonical));
        }
        let info = self.backend.mkdir(&canonical)?.with_writable(self.writable);
        Ok(info)
    }

    /// Reads up to `buf.len()` bytes starting at `offset` from an open file handle, serving from
    /// active local staging when modified or hydrating on demand into `Content Cache` on first read.
    pub fn read_at(
        &self,
        handle: &OpenHandle,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, VfsError> {
        let snapshot = handle.info();
        if snapshot.kind == VfsNodeKind::Directory {
            return Err(VfsError::IsADirectory(snapshot.path));
        }
        if buf.is_empty() {
            return Ok(0);
        }

        let local_path = self.resolve_readable_path(handle, &snapshot.path)?;
        let mut file = File::open(&local_path)?;
        let actual_len = file.metadata()?.len();
        if offset >= actual_len {
            return Ok(0);
        }
        file.seek(SeekFrom::Start(offset))?;
        let mut total = 0usize;
        while total < buf.len() {
            let n = file.read(&mut buf[total..])?;
            if n == 0 {
                break;
            }
            total += n;
        }
        Ok(total)
    }

    /// Writes `data` at `offset` into a writable staging file and immediately updates the
    /// `Metadata Cache` size and timestamp.
    pub fn write_at(
        &self,
        handle: &OpenHandle,
        offset: u64,
        data: &[u8],
    ) -> Result<usize, VfsError> {
        let snapshot = handle.info();
        self.require_writable_handle(handle, &snapshot)?;

        let staging_path = self.ensure_staging_file(handle, &snapshot)?;
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&staging_path)?;
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(data)?;
        file.flush()?;
        let new_size = file.metadata()?.len();
        drop(file);

        let updated = self
            .backend
            .update_file_metadata(&snapshot.path, new_size, now_epoch_ms())?
            .with_writable(self.writable);
        *handle.info.lock() = updated;
        handle.dirty.store(true, Ordering::Release);
        self.notify_modified(&snapshot.path, &staging_path, handle.base_sha256());
        Ok(data.len())
    }

    /// Truncates or extends a writable file handle to `new_size` bytes and updates the
    /// `Metadata Cache` immediately.
    pub fn truncate(&self, handle: &OpenHandle, new_size: u64) -> Result<VfsNodeInfo, VfsError> {
        let snapshot = handle.info();
        self.require_writable_handle(handle, &snapshot)?;

        let staging_path = self.ensure_staging_file(handle, &snapshot)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&staging_path)?;
        file.set_len(new_size)?;
        drop(file);

        let updated = self
            .backend
            .update_file_metadata(&snapshot.path, new_size, now_epoch_ms())?
            .with_writable(self.writable);
        *handle.info.lock() = updated.clone();
        handle.dirty.store(true, Ordering::Release);
        self.notify_modified(&snapshot.path, &staging_path, handle.base_sha256());
        Ok(updated)
    }

    /// Renames or moves a file or folder subtree immediately in the `Metadata Cache`, updating
    /// active staging paths and notifying the writeback observer.
    pub fn rename(&self, from_win_path: &str, to_win_path: &str) -> Result<(), VfsError> {
        let from = normalize_vfs_path(from_win_path)?;
        let to = normalize_vfs_path(to_win_path)?;
        self.require_writable_target(&from)?;
        self.require_writable_target(&to)?;
        if from == "/" || to == "/" {
            return Err(VfsError::AccessDenied(
                "cannot rename root directory".to_owned(),
            ));
        }
        self.backend.rename(&from, &to)?;

        // Update any in-flight staged file keys for the moved path or subtree.
        {
            let mut staging = self.active_staging.write();
            let prefix = format!("{from}/");
            let moved_keys: Vec<String> = staging
                .keys()
                .filter(|k| *k == &from || k.starts_with(&prefix))
                .cloned()
                .collect();
            for old_key in moved_keys {
                if let Some(local_path) = staging.remove(&old_key) {
                    let new_key = if old_key == from {
                        to.clone()
                    } else {
                        format!("{to}{}", &old_key[from.len()..])
                    };
                    staging.insert(new_key, local_path);
                }
            }
        }
        let observer = self.observer.read().clone();
        if let Some(obs) = observer {
            obs.on_path_renamed(&from, &to);
        }
        Ok(())
    }

    /// Soft-deletes a file or folder into 30-day virtual `Trash` instead of permanent deletion,
    /// consulting the attached [`SafetyGuard`] to pause on unmount or abnormal mass-delete bursts.
    pub fn delete(&self, win_path: &str) -> Result<(), VfsError> {
        let canonical = normalize_vfs_path(win_path)?;
        self.require_writable_target(&canonical)?;
        if canonical == "/" {
            return Err(VfsError::AccessDenied(
                "cannot delete root directory".to_owned(),
            ));
        }

        let guard = self.safety_guard.read().clone();
        if let Some(guard) = guard {
            let weight = self.backend.subtree_item_count(&canonical).max(1);
            let total = self.backend.total_active_items().max(weight);
            match guard.check_or_record_deletions(
                &GuardScope::VirtualDrive,
                PendingDeleteDirection::LocalToRemoteTrash,
                vec![canonical.clone()],
                weight,
                total,
                Instant::now(),
                now_epoch_ms(),
            ) {
                GuardCheck::Allow => {}
                GuardCheck::Paused(_) | GuardCheck::Triggered(_) => {
                    return Err(VfsError::AccessDenied(format!(
                        "ARC Drive virtual volume sync paused by safety guard while deleting '{canonical}'"
                    )));
                }
            }
        }

        self.execute_delete_unchecked(&canonical)
    }

    /// Applies an explicit user [`MassDeleteDecision`] for a pending [`GuardScope::VirtualDrive`]
    /// alert: either completing propagation of held deletions to 30-day virtual `Trash`, or
    /// restoring every item trashed during the blocked 5-second burst.
    pub fn resolve_mass_delete(
        &self,
        alert_id: u64,
        decision: MassDeleteDecision,
    ) -> Result<(), VfsError> {
        let guard = self
            .safety_guard
            .read()
            .clone()
            .ok_or_else(|| VfsError::Backend("safety guard not attached to VFS".to_owned()))?;
        let batch = guard
            .get_pending_batch(alert_id)
            .ok_or_else(|| VfsError::NotFound(format!("mass-delete alert #{alert_id}")))?;
        if batch.alert.scope != GuardScope::VirtualDrive {
            return Err(VfsError::InvalidPath(format!(
                "alert #{alert_id} does not belong to VirtualDrive"
            )));
        }

        match decision {
            MassDeleteDecision::Approve => {
                for path in &batch.held_paths {
                    match self.execute_delete_unchecked(path) {
                        Ok(()) | Err(VfsError::NotFound(_)) => {}
                        Err(err) => return Err(err),
                    }
                }
            }
            MassDeleteDecision::RejectAndRestore => {
                for path in batch.burst_propagated_paths.iter().rev() {
                    let _ = self.backend.restore_from_trash_by_path(path)?;
                }
            }
        }
        let _ = guard.finish_alert(alert_id);
        Ok(())
    }

    fn execute_delete_unchecked(&self, canonical: &str) -> Result<(), VfsError> {
        self.backend.move_to_trash(canonical)?;

        // Discard any local staged edits for the trashed path or subtree.
        {
            let mut staging = self.active_staging.write();
            let prefix = format!("{canonical}/");
            let removed_keys: Vec<String> = staging
                .keys()
                .filter(|k| *k == canonical || k.starts_with(&prefix))
                .cloned()
                .collect();
            for key in removed_keys {
                if let Some(entry) = staging.remove(&key) {
                    let _ = fs::remove_file(entry.path);
                }
            }
        }
        let observer = self.observer.read().clone();
        if let Some(obs) = observer {
            obs.on_path_deleted(canonical);
        }
        Ok(())
    }

    /// Clears the active local staging path for `drive_path` once its upload has been enqueued or
    /// superseded.
    pub fn clear_active_staging(&self, drive_path: &str) {
        self.active_staging.write().remove(drive_path);
    }

    /// Returns `true` when any active Copy-on-Write VFS staging file exists for `drive_path` or a
    /// descendant beneath it (indicating an unsynced live edit or open write handle).
    pub fn has_active_staging_under(&self, drive_path: &str) -> bool {
        let trimmed = drive_path.trim_end_matches('/');
        let candidates: Vec<String> = {
            let staging = self.active_staging.read();
            if trimmed.is_empty() || trimmed == "/" {
                staging.keys().cloned().collect()
            } else {
                let prefix = format!("{trimmed}/");
                staging
                    .keys()
                    .filter(|key| *key == trimmed || key.starts_with(&prefix))
                    .cloned()
                    .collect()
            }
        };
        candidates
            .into_iter()
            .any(|path| self.current_active_staging(&path).is_some())
    }

    /// Returns the active local staging path for `drive_path` only if its `base_sha256` still
    /// matches `Metadata Cache` (preventing obsolete staging from shadowing completed uploads or
    /// newer remote `Manifest` updates).
    fn current_active_staging(&self, drive_path: &str) -> Option<PathBuf> {
        let entry = self.active_staging.read().get(drive_path).cloned()?;
        if !entry.path.is_file() {
            self.active_staging.write().remove(drive_path);
            return None;
        }
        if let Ok(remote_sha) = self.backend.file_sha256(drive_path)
            && remote_sha != entry.base_sha256
        {
            self.active_staging.write().remove(drive_path);
            let _ = fs::remove_file(entry.path);
            return None;
        }
        Some(entry.path)
    }

    fn require_writable_target(&self, canonical: &str) -> Result<(), VfsError> {
        if is_protected_path(canonical) {
            return Err(VfsError::AccessDenied(format!(
                "protected path cannot be modified: {canonical}"
            )));
        }
        if !self.writable {
            return Err(VfsError::ReadOnly(canonical.to_owned()));
        }
        Ok(())
    }

    fn require_writable_handle(
        &self,
        handle: &OpenHandle,
        snapshot: &VfsNodeInfo,
    ) -> Result<(), VfsError> {
        self.require_writable_target(&snapshot.path)?;
        if !handle.writable {
            return Err(VfsError::AccessDenied(format!(
                "handle is not opened for write: {}",
                snapshot.path
            )));
        }
        if snapshot.kind == VfsNodeKind::Directory {
            return Err(VfsError::IsADirectory(snapshot.path.clone()));
        }
        Ok(())
    }

    fn resolve_readable_path(
        &self,
        handle: &OpenHandle,
        drive_path: &str,
    ) -> Result<PathBuf, VfsError> {
        if handle.is_dirty()
            && let Some(staged) = handle.staging_path.lock().clone()
            && staged.is_file()
        {
            return Ok(staged);
        }
        if let Some(staged) = self.current_active_staging(drive_path) {
            return Ok(staged);
        }
        self.ensure_hydrated(handle, drive_path)
    }

    fn ensure_hydrated(&self, handle: &OpenHandle, drive_path: &str) -> Result<PathBuf, VfsError> {
        {
            let guard = handle.hydrated_path.lock();
            if let Some(existing) = guard.as_ref()
                && existing.is_file()
            {
                return Ok(existing.clone());
            }
        }
        let path = self.backend.hydrate(drive_path)?;
        let mut guard = handle.hydrated_path.lock();
        *guard = Some(path.clone());
        drop(guard);
        Ok(path)
    }

    fn ensure_staging_file(
        &self,
        handle: &OpenHandle,
        snapshot: &VfsNodeInfo,
    ) -> Result<PathBuf, VfsError> {
        if let Some(existing) = handle.staging_path.lock().clone()
            && existing.is_file()
        {
            return Ok(existing);
        }
        if let Some(existing) = self.current_active_staging(&snapshot.path) {
            *handle.staging_path.lock() = Some(existing.clone());
            return Ok(existing);
        }

        // Copy-on-Write from hydrated Content Cache if the remote file already has content.
        let staging = if snapshot.size > 0 {
            let hydrated = self.ensure_hydrated(handle, &snapshot.path)?;
            self.copy_to_staging_file(&hydrated)?
        } else {
            self.allocate_staging_file(&snapshot.path, &[])?
        };

        self.active_staging.write().insert(
            snapshot.path.clone(),
            ActiveStaging {
                path: staging.clone(),
                base_sha256: handle.base_sha256.clone(),
            },
        );
        *handle.staging_path.lock() = Some(staging.clone());
        Ok(staging)
    }

    fn next_staging_path(&self) -> Result<PathBuf, VfsError> {
        let dir = self
            .staging_dir
            .as_ref()
            .ok_or_else(|| VfsError::ReadOnly("VFS staging directory not configured".to_owned()))?;
        fs::create_dir_all(dir)?;
        let seq = self.staging_seq.fetch_add(1, Ordering::Relaxed);
        Ok(dir.join(format!("vfs_{}_{seq}.stage", std::process::id())))
    }

    fn allocate_staging_file(&self, _drive_path: &str, bytes: &[u8]) -> Result<PathBuf, VfsError> {
        let path = self.next_staging_path()?;
        fs::write(&path, bytes)?;
        Ok(path)
    }

    fn copy_to_staging_file(&self, src: &Path) -> Result<PathBuf, VfsError> {
        let dest = self.next_staging_path()?;
        fs::copy(src, &dest)?;
        Ok(dest)
    }

    fn notify_modified(&self, drive_path: &str, staging_path: &Path, base_sha256: Option<&str>) {
        let observer = self.observer.read().clone();
        if let Some(obs) = observer {
            obs.on_file_modified(drive_path, staging_path, base_sha256);
        }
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
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use parking_lot::Mutex;

    use super::*;

    struct FakeVfsBackend {
        nodes: BTreeMap<String, VfsNodeInfo>,
        bodies: BTreeMap<String, Vec<u8>>,
        cache_dir: tempfile::TempDir,
        hydrations: AtomicUsize,
        hydrated_paths: Mutex<Vec<String>>,
    }

    impl FakeVfsBackend {
        fn sample() -> Arc<Self> {
            let cache_dir = tempfile::tempdir().expect("tempdir");
            let mut nodes = BTreeMap::new();
            nodes.insert(
                "/".to_owned(),
                VfsNodeInfo::directory("/", "/", 1_700_000_000_000, 1_700_000_000_000),
            );
            nodes.insert(
                "/Docs".to_owned(),
                VfsNodeInfo::directory("/Docs", "Docs", 1_700_000_001_000, 1_700_000_002_000),
            );
            nodes.insert(
                "/Docs/readme.txt".to_owned(),
                VfsNodeInfo::file(
                    "/Docs/readme.txt",
                    "readme.txt",
                    24,
                    1_700_000_003_000,
                    1_700_000_004_000,
                ),
            );
            nodes.insert(
                "/.trash".to_owned(),
                VfsNodeInfo::directory("/.trash", ".trash", 1_700_000_000_000, 1_700_000_000_000),
            );
            nodes.insert(
                "/.trash/old.txt".to_owned(),
                VfsNodeInfo::file(
                    "/.trash/old.txt",
                    "old.txt",
                    11,
                    1_700_000_000_000,
                    1_700_000_000_000,
                ),
            );

            let mut bodies = BTreeMap::new();
            bodies.insert(
                "/Docs/readme.txt".to_owned(),
                b"Hello from ARC Drive VFS".to_vec(),
            );
            bodies.insert("/.trash/old.txt".to_owned(), b"trashed doc".to_vec());

            Arc::new(Self {
                nodes,
                bodies,
                cache_dir,
                hydrations: AtomicUsize::new(0),
                hydrated_paths: Mutex::new(Vec::new()),
            })
        }
    }

    impl VfsBackend for FakeVfsBackend {
        fn stat(&self, drive_path: &str) -> Result<VfsNodeInfo, VfsError> {
            self.nodes
                .get(drive_path)
                .cloned()
                .ok_or_else(|| VfsError::NotFound(drive_path.to_owned()))
        }

        fn list_dir(&self, drive_path: &str) -> Result<Vec<VfsNodeInfo>, VfsError> {
            let parent = self.stat(drive_path)?;
            if parent.kind != VfsNodeKind::Directory {
                return Err(VfsError::NotADirectory(drive_path.to_owned()));
            }
            let prefix = if drive_path == "/" {
                "/".to_owned()
            } else {
                format!("{drive_path}/")
            };
            let mut out = Vec::new();
            for (path, info) in &self.nodes {
                if path == drive_path {
                    continue;
                }
                if let Some(rest) = path.strip_prefix(&prefix)
                    && !rest.contains('/')
                {
                    out.push(info.clone());
                }
            }
            Ok(out)
        }

        fn hydrate(&self, drive_path: &str) -> Result<PathBuf, VfsError> {
            let body = self
                .bodies
                .get(drive_path)
                .ok_or_else(|| VfsError::NotFound(drive_path.to_owned()))?;
            self.hydrations.fetch_add(1, Ordering::SeqCst);
            self.hydrated_paths.lock().push(drive_path.to_owned());
            let dest = self.cache_dir.path().join(format!(
                "file_{}.bin",
                self.hydrations.load(Ordering::SeqCst)
            ));
            std::fs::write(&dest, body)?;
            Ok(dest)
        }

        fn volume_info(&self) -> Result<VfsVolumeInfo, VfsError> {
            Ok(VfsVolumeInfo {
                total_bytes: 100 * 1024 * 1024 * 1024,
                free_bytes: 99 * 1024 * 1024 * 1024,
                label: "ARC Drive".to_owned(),
            })
        }
    }

    #[test]
    fn browsing_folders_and_stats_uses_metadata_cache_without_hydrating_bodies() {
        let backend = FakeVfsBackend::sample();
        let vfs = ReadOnlyVfs::new(Arc::clone(&backend) as Arc<dyn VfsBackend>);

        let root_entries = vfs.list_directory(r"\").expect("list root");
        assert!(root_entries.iter().any(|e| e.name == "Docs"));

        let docs_entries = vfs.list_directory(r"\Docs").expect("list Docs");
        assert_eq!(docs_entries.len(), 1);
        assert_eq!(docs_entries[0].name, "readme.txt");
        assert_eq!(docs_entries[0].size, 24);
        assert_eq!(docs_entries[0].modified_at_ms, 1_700_000_004_000);

        let info = vfs.stat_path(r"\Docs\readme.txt").expect("stat file");
        assert_eq!(info.size, 24);
        assert_eq!(info.kind, VfsNodeKind::File);

        // Opening for attributes/metadata only (as Explorer does while browsing) must NOT hydrate.
        let _attr_handle = vfs
            .open(r"\Docs\readme.txt", AccessIntent::MetadataOnly)
            .expect("open metadata only");
        assert_eq!(
            backend.hydrations.load(Ordering::SeqCst),
            0,
            "browsing and attribute probes must not download file bodies"
        );
    }

    #[test]
    fn opening_and_reading_file_hydrates_on_demand_once_and_streams_slices() {
        let backend = FakeVfsBackend::sample();
        let vfs = ReadOnlyVfs::new(Arc::clone(&backend) as Arc<dyn VfsBackend>);

        let handle = vfs
            .open(r"\Docs\readme.txt", AccessIntent::ReadData)
            .expect("open for read");

        let mut head = [0u8; 5];
        let n1 = vfs.read_at(&handle, 0, &mut head).expect("read head");
        assert_eq!(n1, 5);
        assert_eq!(&head, b"Hello");
        assert_eq!(
            backend.hydrations.load(Ordering::SeqCst),
            1,
            "first read must hydrate on demand into Content Cache"
        );

        let mut tail = [0u8; 32];
        let n2 = vfs.read_at(&handle, 11, &mut tail).expect("read tail");
        assert_eq!(&tail[..n2], b"ARC Drive VFS");
        assert_eq!(
            backend.hydrations.load(Ordering::SeqCst),
            1,
            "subsequent slice reads on the open handle reuse the hydrated cache file"
        );

        let mut eof = [0u8; 8];
        assert_eq!(vfs.read_at(&handle, 999, &mut eof).expect("eof read"), 0);
    }

    #[test]
    fn security_descriptors_restrict_to_current_user_and_block_system_and_trash_writes() {
        let backend = FakeVfsBackend::sample();
        let vfs = ReadOnlyVfs::new(Arc::clone(&backend) as Arc<dyn VfsBackend>);

        // Regular write is blocked because Ticket 03 mount is Read-Only.
        let err = vfs
            .open(r"\Docs\readme.txt", AccessIntent::Write)
            .unwrap_err();
        assert!(matches!(err, VfsError::ReadOnly(_)));

        // Protected Trash & system paths reject writes with AccessDenied.
        assert!(is_protected_path("/.trash"));
        assert!(is_protected_path("/.trash/old.txt"));
        assert!(is_protected_path("/System Volume Information"));
        assert!(is_protected_path("/$RECYCLE.BIN/foo"));
        assert!(!is_protected_path("/Docs/readme.txt"));

        let trash_err = vfs
            .open(r"\.trash\old.txt", AccessIntent::Write)
            .unwrap_err();
        assert!(matches!(trash_err, VfsError::AccessDenied(_)));

        // Path traversal is rejected.
        let trav_err = vfs.stat_path(r"\Docs\..\secret.txt").unwrap_err();
        assert!(matches!(trav_err, VfsError::InvalidPath(_)));

        // SDDL restricts access strictly to the current Windows user SID and never grants Everyone/Users.
        let sid = "S-1-5-21-1004336348-1177238915-682003330-1001";
        let file_sddl = build_vfs_sddl(sid, "/Docs/readme.txt").expect("file sddl");
        assert!(file_sddl.starts_with(&format!("O:{sid}G:{sid}D:P(")));
        assert!(!file_sddl.contains("WD"), "must not grant Everyone");
        assert!(!file_sddl.contains("BU"), "must not grant Builtin Users");
        assert!(
            !file_sddl.contains(";GA;") && !file_sddl.contains(";FA;"),
            "read-only mount must not grant generic write/all"
        );

        let trash_sddl = build_vfs_sddl(sid, "/.trash/old.txt").expect("trash sddl");
        assert!(trash_sddl.starts_with(&format!("O:{sid}G:{sid}D:P(")));
        assert!(!trash_sddl.contains(";GA;") && !trash_sddl.contains(";FA;"));

        // SDDL injection attempt is rejected.
        assert!(build_vfs_sddl("S-1-5-18)(A;;GA;;;WD", "/Docs").is_err());

        #[cfg(windows)]
        {
            let real_sid = crate::sec::current_user_sid().expect("current user sid");
            let real_sddl = build_vfs_sddl(&real_sid, "/Docs/readme.txt").expect("real sddl");
            assert!(
                crate::sec::SecurityDescriptor::from_sddl(&real_sddl).is_ok(),
                "Windows must parse generated VFS SDDL: {real_sddl}"
            );
        }
    }

    #[test]
    fn writable_vfs_creates_writes_truncates_renames_and_updates_metadata_immediately() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let drive = Arc::new(
            TelegramDrive::with_transport(
                Arc::new(arke_remote::tg_ffi::MockTdJson::new()),
                arke_remote::tg_ffi::TdClientConfig {
                    request_timeout: std::time::Duration::from_millis(200),
                    receive_poll_secs: 0.01,
                },
                arke_remote::tg::TelegramDriveConfig::new(tmp.path().join("acct")),
            )
            .expect("drive"),
        );
        let backend = Arc::new(TelegramVfsBackend::new(Arc::clone(&drive)));
        let vfs = ArcDriveVfs::new_writable(backend, drive.vfs_staging_dir());
        assert!(vfs.is_writable());

        // Create folder and new file: Metadata Cache updates immediately.
        let dir = vfs.mkdir(r"\Projects").expect("mkdir");
        assert_eq!(dir.path, "/Projects");
        assert_eq!(dir.kind, VfsNodeKind::Directory);
        assert_eq!(dir.attributes & ATTR_READONLY, 0);

        let handle = vfs
            .create_file(r"\Projects\notes.txt", true)
            .expect("create_file");
        assert_eq!(handle.info().path, "/Projects/notes.txt");
        assert_eq!(handle.info().size, 0);

        // Creating again with create_new=true fails with AlreadyExists.
        assert!(matches!(
            vfs.create_file(r"\Projects\notes.txt", true).unwrap_err(),
            VfsError::AlreadyExists(_)
        ));

        // Write and immediately read back + stat from Metadata Cache.
        let written = vfs.write_at(&handle, 0, b"Hello ARC Drive").expect("write");
        assert_eq!(written, 15);
        assert_eq!(
            vfs.stat_path(r"\Projects\notes.txt").expect("stat").size,
            15
        );

        // Read back through a fresh handle before any Telegram upload has occurred.
        let reader = vfs
            .open(r"\Projects\notes.txt", AccessIntent::ReadData)
            .expect("open reader");
        let mut buf = [0u8; 32];
        let n = vfs.read_at(&reader, 0, &mut buf).expect("read back");
        assert_eq!(&buf[..n], b"Hello ARC Drive");

        // Truncate shrinks file and updates Metadata Cache immediately.
        let truncated = vfs.truncate(&handle, 5).expect("truncate");
        assert_eq!(truncated.size, 5);
        assert_eq!(vfs.stat_path(r"\Projects\notes.txt").expect("stat").size, 5);

        // Rename / move updates Metadata Cache and preserves staged content.
        vfs.mkdir(r"\Archive").expect("mkdir archive");
        vfs.rename(r"\Projects\notes.txt", r"\Archive\renamed.txt")
            .expect("rename");
        assert!(matches!(
            vfs.stat_path(r"\Projects\notes.txt").unwrap_err(),
            VfsError::NotFound(_)
        ));
        let moved = vfs.stat_path(r"\Archive\renamed.txt").expect("stat moved");
        assert_eq!(moved.size, 5);
        let moved_reader = vfs
            .open(r"\Archive\renamed.txt", AccessIntent::ReadData)
            .expect("open moved");
        let n2 = vfs.read_at(&moved_reader, 0, &mut buf).expect("read moved");
        assert_eq!(&buf[..n2], b"Hello");
    }

    #[test]
    fn writable_vfs_delete_moves_files_and_folders_to_trash_never_permanent() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let drive = Arc::new(
            TelegramDrive::with_transport(
                Arc::new(arke_remote::tg_ffi::MockTdJson::new()),
                arke_remote::tg_ffi::TdClientConfig {
                    request_timeout: std::time::Duration::from_millis(200),
                    receive_poll_secs: 0.01,
                },
                arke_remote::tg::TelegramDriveConfig::new(tmp.path().join("acct")),
            )
            .expect("drive"),
        );
        let backend = Arc::new(TelegramVfsBackend::new(Arc::clone(&drive)));
        let vfs = ArcDriveVfs::new_writable(backend, drive.vfs_staging_dir());

        vfs.mkdir(r"\Work").expect("mkdir");
        let h = vfs.create_file(r"\Work\draft.txt", true).expect("create");
        vfs.write_at(&h, 0, b"important draft").expect("write");

        // Deleting a file moves it to virtual Trash instead of permanently deleting it.
        vfs.delete(r"\Work\draft.txt").expect("delete file");
        assert!(matches!(
            vfs.stat_path(r"\Work\draft.txt").unwrap_err(),
            VfsError::NotFound(_)
        ));
        let trash = drive.list_trash().expect("list trash");
        assert_eq!(trash.len(), 1);
        assert_eq!(trash[0].original_path, "/Work/draft.txt");

        // Deleting a folder also moves it into virtual Trash.
        vfs.delete(r"\Work").expect("delete folder");
        let trash = drive.list_trash().expect("list trash after dir delete");
        assert!(
            trash
                .iter()
                .any(|t| t.original_path == "/Work" && t.is_folder)
        );
    }

    #[test]
    fn writable_vfs_enforces_current_user_acl_and_protects_trash_and_system_paths() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let drive = Arc::new(
            TelegramDrive::with_transport(
                Arc::new(arke_remote::tg_ffi::MockTdJson::new()),
                arke_remote::tg_ffi::TdClientConfig {
                    request_timeout: std::time::Duration::from_millis(200),
                    receive_poll_secs: 0.01,
                },
                arke_remote::tg::TelegramDriveConfig::new(tmp.path().join("acct")),
            )
            .expect("drive"),
        );
        let backend = Arc::new(TelegramVfsBackend::new(Arc::clone(&drive)));
        let vfs = ArcDriveVfs::new_writable(backend, drive.vfs_staging_dir());

        assert!(matches!(
            vfs.create_file(r"\.trash\hack.txt", true).unwrap_err(),
            VfsError::AccessDenied(_)
        ));
        assert!(matches!(
            vfs.mkdir(r"\System Volume Information\x").unwrap_err(),
            VfsError::AccessDenied(_)
        ));
        assert!(matches!(
            vfs.delete(r"\.trash").unwrap_err(),
            VfsError::AccessDenied(_)
        ));
        assert!(matches!(
            vfs.rename(r"\.trash\old.txt", r"\recovered.txt")
                .unwrap_err(),
            VfsError::AccessDenied(_)
        ));

        let sid = "S-1-5-21-1004336348-1177238915-682003330-1001";
        let writable_file_sddl =
            build_vfs_sddl_for_mode(sid, "/Docs/readme.txt", true).expect("writable sddl");
        assert!(writable_file_sddl.contains(&format!("(A;;FA;;;{sid})")));
        assert!(!writable_file_sddl.contains("WD") && !writable_file_sddl.contains("BU"));

        // Protected Trash and system paths MUST remain read-only FRFX even in writable mode.
        let trash_sddl =
            build_vfs_sddl_for_mode(sid, "/.trash/old.txt", true).expect("trash writable sddl");
        assert!(trash_sddl.contains(&format!("(A;;FRFX;;;{sid})")));
        assert!(!trash_sddl.contains(";FA;") && !trash_sddl.contains(";GA;"));

        #[cfg(windows)]
        {
            let real_sid = crate::sec::current_user_sid().expect("current user sid");
            let sddl =
                build_vfs_sddl_for_mode(&real_sid, "/Docs/readme.txt", true).expect("real sddl");
            assert!(crate::sec::SecurityDescriptor::from_sddl(&sddl).is_ok());
        }
    }

    #[test]
    fn stale_active_staging_yields_to_newer_remote_synced_version() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let drive = Arc::new(
            TelegramDrive::with_transport(
                Arc::new(arke_remote::tg_ffi::MockTdJson::new()),
                arke_remote::tg_ffi::TdClientConfig {
                    request_timeout: std::time::Duration::from_millis(200),
                    receive_poll_secs: 0.01,
                },
                arke_remote::tg::TelegramDriveConfig::new(tmp.path().join("acct")),
            )
            .expect("drive"),
        );
        let backend = Arc::new(TelegramVfsBackend::new(Arc::clone(&drive)));
        let vfs = ArcDriveVfs::new_writable(backend, drive.vfs_staging_dir());

        // Write a brand-new local file (pending placeholder: sha256 = None).
        let h = vfs.create_file(r"\Docs\sync.txt", true).expect("create");
        vfs.write_at(&h, 0, b"local pending bytes").expect("write");

        // While remote sha256 is still None, fresh reads serve active local staging.
        let r1 = vfs
            .open(r"\Docs\sync.txt", AccessIntent::ReadData)
            .expect("open r1");
        let mut buf = [0u8; 64];
        let n1 = vfs.read_at(&r1, 0, &mut buf).expect("read staged");
        assert_eq!(&buf[..n1], b"local pending bytes");

        // Simulate a newer remote version arriving in Metadata Cache (0-byte remote marker with
        // updated sha256 so hydration serves from Content Cache without needing Telegram network).
        let new_sha = arke_remote::tg_store::hash_bytes(b"");
        drive
            .upsert_file_reference(
                arke_remote::tg_store::FileReference::new(
                    "/Docs/sync.txt",
                    0,
                    1_700_000_050_000,
                    Some(new_sha),
                    0,
                    "empty".to_owned(),
                    None,
                )
                .expect("file ref"),
            )
            .expect("upsert remote");

        // Subsequent open/read must evict obsolete staging rather than shadowing the remote state.
        let r2 = vfs
            .open(r"\Docs\sync.txt", AccessIntent::ReadData)
            .expect("open r2");
        let n2 = vfs.read_at(&r2, 0, &mut buf).expect("read remote");
        assert_eq!(n2, 0);
    }

    #[test]
    fn vfs_mass_delete_burst_pauses_and_supports_reject_restore_and_approve() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let drive = Arc::new(
            TelegramDrive::with_transport(
                Arc::new(arke_remote::tg_ffi::MockTdJson::new()),
                arke_remote::tg_ffi::TdClientConfig {
                    request_timeout: std::time::Duration::from_millis(200),
                    receive_poll_secs: 0.01,
                },
                arke_remote::tg::TelegramDriveConfig::new(tmp.path().join("acct")),
            )
            .expect("drive"),
        );

        // Seed 6 active files in Metadata Cache.
        for i in 1..=6 {
            let path = format!("/Docs/f{i}.txt");
            let sha = arke_remote::tg_store::hash_bytes(path.as_bytes());
            drive
                .upsert_file_reference(
                    arke_remote::tg_store::FileReference::new(
                        &path,
                        path.len() as u64,
                        1_700_000_000_000,
                        Some(sha),
                        i,
                        format!("file_{i}"),
                        None,
                    )
                    .expect("file ref"),
                )
                .expect("upsert");
        }

        let guard = SafetyGuard::with_defaults(None);
        let backend = Arc::new(TelegramVfsBackend::new(Arc::clone(&drive)));
        let vfs = ArcDriveVfs::new_writable(backend, drive.vfs_staging_dir());
        vfs.set_safety_guard(Arc::clone(&guard));

        // Deleting 3 of 6 files (50%) is within <= 50%, 4th delete (66% > 50% in 5s) trips guard!
        vfs.delete(r"\Docs\f1.txt").expect("f1");
        vfs.delete(r"\Docs\f2.txt").expect("f2");
        vfs.delete(r"\Docs\f3.txt").expect("f3");
        let err = vfs
            .delete(r"\Docs\f4.txt")
            .expect_err("4th delete (>50%) must be blocked");
        assert!(matches!(err, VfsError::AccessDenied(_)));

        let alerts = guard.pending_alerts();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].affected_count, 4);
        assert_eq!(alerts[0].total_items, 6);
        assert!(drive.stat_node("/Docs/f4.txt").unwrap().is_some());

        // Reject & Restore recovers f1..f3 back out of Trash AND keeps f4 intact!
        vfs.resolve_mass_delete(alerts[0].id, MassDeleteDecision::RejectAndRestore)
            .expect("reject and restore");
        assert!(guard.pending_alerts().is_empty());
        for i in 1..=6 {
            assert!(
                drive
                    .stat_node(&format!("/Docs/f{i}.txt"))
                    .unwrap()
                    .is_some(),
                "expected /Docs/f{i}.txt restored"
            );
        }

        // Trip guard again by deleting a folder containing all 6 files (100% > 50%), then Approve!
        let err2 = vfs
            .delete(r"\Docs")
            .expect_err("deleting folder with 6/6 files must trip guard");
        assert!(matches!(err2, VfsError::AccessDenied(_)));
        let folder_alert_id = guard.pending_alerts()[0].id;
        assert!(drive.stat_node("/Docs/f1.txt").unwrap().is_some());

        vfs.resolve_mass_delete(folder_alert_id, MassDeleteDecision::Approve)
            .expect("approve");
        assert!(guard.pending_alerts().is_empty());
        assert!(drive.stat_node("/Docs/f1.txt").unwrap().is_none());
        assert!(!drive.list_trash().unwrap().is_empty());
    }
}
