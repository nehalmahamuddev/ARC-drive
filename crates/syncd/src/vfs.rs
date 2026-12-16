//! Read-only Virtual File System (VFS) core, on-demand `Content Cache` hydration, and
//! current-user Windows ACL policy for mounting ARC Drive via WinFsp.

use std::fs::File;
use std::io::{self, Read as _, Seek as _, SeekFrom};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use arke_core::EntryKind;
use arke_remote::RemoteError;
use arke_remote::tg::{TRASH_PATH, TelegramDrive};
use arke_remote::tg_store::normalize_path;
use parking_lot::Mutex;
use thiserror::Error;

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

/// Open handle returned by [`ReadOnlyVfs::open`] and passed to [`ReadOnlyVfs::read_at`].
#[derive(Debug)]
pub struct OpenHandle {
    info: VfsNodeInfo,
    hydrated_path: Mutex<Option<PathBuf>>,
}

impl OpenHandle {
    /// Metadata snapshot captured when the handle was opened.
    pub const fn info(&self) -> &VfsNodeInfo {
        &self.info
    }
}

/// Backend seam connecting [`ReadOnlyVfs`] to ARC Drive's `Metadata Cache` and `Content Cache`.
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
}

/// Production [`VfsBackend`] backed directly by a live [`TelegramDrive`].
pub struct TelegramVfsBackend {
    drive: Arc<TelegramDrive>,
}

impl TelegramVfsBackend {
    /// Wraps `drive` so [`ReadOnlyVfs`] reads from its offline `Metadata Cache` and hydrates via
    /// its bounded `Content Cache`.
    pub fn new(drive: Arc<TelegramDrive>) -> Self {
        Self { drive }
    }
}

fn map_remote_error(path: &str, err: RemoteError) -> VfsError {
    match err {
        RemoteError::NotFound => VfsError::NotFound(path.to_owned()),
        RemoteError::NeedsLogin | RemoteError::LoginFailed => {
            VfsError::AccessDenied(path.to_owned())
        }
        RemoteError::Server(msg) if msg.starts_with("not a folder:") => {
            VfsError::NotADirectory(path.to_owned())
        }
        other => VfsError::Backend(other.to_string()),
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
        self.drive
            .fetch_to_cache(drive_path, u64::MAX)
            .map_err(|err| map_remote_error(drive_path, err))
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

/// Builds a protected Windows SDDL security descriptor restricting access strictly to `user_sid`.
///
/// The DACL (`D:P(...)`) blocks inheritance and grants only Generic Read + Generic Execute
/// (`GRGX`) to `user_sid`. Protected system and virtual `Trash` paths receive an explicit
/// `FRFX` (file read + execute only, no write/delete/ACL-modify bits) ACE so even when writable
/// mounts are introduced in Ticket 04, system and `Trash` paths remain read-only protected.
pub fn build_vfs_sddl(user_sid: &str, drive_path: &str) -> Result<String, VfsError> {
    if !crate::sec::is_plain_sid(user_sid) {
        return Err(VfsError::AccessDenied(format!(
            "invalid Windows SID for VFS ACL: {user_sid}"
        )));
    }
    let canonical = normalize_vfs_path(drive_path)?;
    // Owner and primary group are the current Windows user; protected DACL grants read/execute
    // strictly to this user SID (never Everyone/WD, Builtin Users/BU, or write rights).
    let rights = if is_protected_path(&canonical) {
        "FRFX"
    } else {
        "GRGX"
    };
    Ok(format!(
        "O:{user_sid}G:{user_sid}D:P(A;;{rights};;;{user_sid})"
    ))
}

/// Pure-Rust read-only VFS core serving directory metadata from `Metadata Cache` and hydrating
/// opened files on demand into `Content Cache`.
pub struct ReadOnlyVfs {
    backend: Arc<dyn VfsBackend>,
}

impl ReadOnlyVfs {
    /// Creates a new read-only VFS backed by `backend`.
    pub fn new(backend: Arc<dyn VfsBackend>) -> Arc<Self> {
        Arc::new(Self { backend })
    }

    /// Returns metadata for `win_path` directly from `Metadata Cache` without hydrating bytes.
    pub fn stat_path(&self, win_path: &str) -> Result<VfsNodeInfo, VfsError> {
        let canonical = normalize_vfs_path(win_path)?;
        self.backend.stat(&canonical)
    }

    /// Lists children of `win_path` directly from `Metadata Cache` without hydrating bytes.
    pub fn list_directory(&self, win_path: &str) -> Result<Vec<VfsNodeInfo>, VfsError> {
        let canonical = normalize_vfs_path(win_path)?;
        self.backend.list_dir(&canonical)
    }

    /// Returns volume capacity and label metadata.
    pub fn volume_info(&self) -> Result<VfsVolumeInfo, VfsError> {
        self.backend.volume_info()
    }

    /// Opens `win_path` according to `intent`.
    ///
    /// Rejects writes (`AccessDenied` on protected system/Trash paths, `ReadOnly` elsewhere).
    /// Opening never eagerly downloads bytes so Explorer attribute/icon probes remain instant.
    pub fn open(&self, win_path: &str, intent: AccessIntent) -> Result<OpenHandle, VfsError> {
        let canonical = normalize_vfs_path(win_path)?;
        if intent == AccessIntent::Write {
            if is_protected_path(&canonical) {
                return Err(VfsError::AccessDenied(format!(
                    "protected path cannot be modified: {canonical}"
                )));
            }
            return Err(VfsError::ReadOnly(canonical));
        }
        let info = self.backend.stat(&canonical)?;
        Ok(OpenHandle {
            info,
            hydrated_path: Mutex::new(None),
        })
    }

    /// Reads up to `buf.len()` bytes starting at `offset` from an open file handle, hydrating the
    /// file on demand into the `Content Cache` on the first read.
    pub fn read_at(
        &self,
        handle: &OpenHandle,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, VfsError> {
        if handle.info.kind == VfsNodeKind::Directory {
            return Err(VfsError::IsADirectory(handle.info.path.clone()));
        }
        if buf.is_empty() || offset >= handle.info.size {
            return Ok(0);
        }

        let local_path = self.ensure_hydrated(handle)?;
        let mut file = File::open(&local_path)?;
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

    fn ensure_hydrated(&self, handle: &OpenHandle) -> Result<PathBuf, VfsError> {
        {
            let guard = handle.hydrated_path.lock();
            if let Some(existing) = guard.as_ref()
                && existing.is_file()
            {
                return Ok(existing.clone());
            }
        }
        let path = self.backend.hydrate(&handle.info.path)?;
        let mut guard = handle.hydrated_path.lock();
        *guard = Some(path.clone());
        drop(guard);
        Ok(path)
    }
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
}
