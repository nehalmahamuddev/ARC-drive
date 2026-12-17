//! End-to-end integration test exercising `arke-shell-ext` over real Named Pipe / Unix socket
//! IPC against a live `arke_syncd::server::IpcServer` and `SyncDaemon`.

#![expect(
    clippy::unwrap_used,
    reason = "integration tests assert directly on fallible setup steps"
)]

use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use arke_remote::tg::{DriveNodePresence, DrivePathSyncStatus};
use arke_remote::tg_store::QueuePrefixStatus;
use arke_shell_ext::ids::OverlayKind;
use arke_shell_ext::ipc::{FastIpcConfig, FastIpcShellBackend, ShellBackend};
use arke_shell_ext::menu_logic::{MenuAction, execute_menu_action, plan_context_menu};
use arke_syncd::daemon::{SyncBackend, SyncDaemon, SyncError, TickOutcome};
use arke_syncd::folder_sync::{
    FolderSyncBackend, FolderSyncOptions, LocalFolderSyncManager, RemoteItem,
};
use arke_syncd::mount::{
    DriveLetter, DriveProbe, MountError, MountManager, MountedVolume, VolumeMounter,
};
use arke_syncd::proto::{ConnectionState, ShellPathKind, SyncBadge, SyncFolderConfig};
use arke_syncd::server::IpcServer;
use arke_syncd::vfs::{ArcDriveVfs, VfsBackend, VfsError, VfsNodeInfo, VfsVolumeInfo};
use parking_lot::Mutex;

struct LiveTestBackend {
    statuses: Mutex<HashMap<String, DrivePathSyncStatus>>,
    pinned: Mutex<Vec<String>>,
    freed: Mutex<Vec<String>>,
}

impl SyncBackend for LiveTestBackend {
    fn connection_state(&self) -> ConnectionState {
        ConnectionState::Connected {
            account_label: "@e2e_shell".to_owned(),
        }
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

    fn pin_to_device(&self, drive_path: &str) -> Result<(), SyncError> {
        self.pinned.lock().push(drive_path.to_owned());
        Ok(())
    }

    fn free_up_space(&self, drive_path: &str) -> Result<(), SyncError> {
        self.freed.lock().push(drive_path.to_owned());
        Ok(())
    }

    fn drive_path_sync_status(&self, drive_path: &str) -> DrivePathSyncStatus {
        self.statuses
            .lock()
            .get(drive_path)
            .copied()
            .unwrap_or_default()
    }
}

struct StubVfs;
impl VfsBackend for StubVfs {
    fn stat(&self, drive_path: &str) -> Result<VfsNodeInfo, VfsError> {
        Ok(VfsNodeInfo::directory(drive_path, drive_path, 0, 0))
    }
    fn list_dir(&self, _drive_path: &str) -> Result<Vec<VfsNodeInfo>, VfsError> {
        Ok(Vec::new())
    }
    fn hydrate(&self, drive_path: &str) -> Result<std::path::PathBuf, VfsError> {
        Err(VfsError::NotFound(drive_path.to_owned()))
    }
    fn volume_info(&self) -> Result<VfsVolumeInfo, VfsError> {
        Ok(VfsVolumeInfo {
            total_bytes: 1024,
            free_bytes: 1024,
            label: "ARC Drive".to_owned(),
        })
    }
}

struct StubProbe(Arc<AtomicU32>);
impl DriveProbe for StubProbe {
    fn in_use_mask(&self) -> u32 {
        self.0.load(Ordering::SeqCst)
    }
}

struct StubVol {
    letter: DriveLetter,
    mask: Arc<AtomicU32>,
}
impl MountedVolume for StubVol {
    fn drive_letter(&self) -> DriveLetter {
        self.letter
    }
    fn unmount(self: Box<Self>) -> Result<(), MountError> {
        self.mask.fetch_and(!self.letter.bit(), Ordering::SeqCst);
        Ok(())
    }
}

struct StubMounter(Arc<AtomicU32>);
impl VolumeMounter for StubMounter {
    fn mount(
        &self,
        letter: DriveLetter,
        _vfs: Arc<ArcDriveVfs>,
    ) -> Result<Box<dyn MountedVolume>, MountError> {
        self.0.fetch_or(letter.bit(), Ordering::SeqCst);
        Ok(Box::new(StubVol {
            letter,
            mask: Arc::clone(&self.0),
        }))
    }
}

struct StubFolderBackend;
impl FolderSyncBackend for StubFolderBackend {
    fn max_file_size(&self) -> u64 {
        100 * 1024 * 1024
    }
    fn is_premium(&self) -> bool {
        false
    }
    fn is_remote_ready(&self) -> bool {
        true
    }
    fn list_remote_subtree(&self, _remote_root: &str) -> Result<Vec<RemoteItem>, String> {
        Ok(Vec::new())
    }
    fn ensure_remote_folder(&self, _drive_path: &str) -> Result<(), String> {
        Ok(())
    }
    fn link_dedup_if_available(
        &self,
        _drive_path: &str,
        _local_path: &Path,
        _sha256: &str,
        _size: u64,
        _mtime_ms: i64,
    ) -> Result<Option<i64>, String> {
        Ok(None)
    }
    fn enqueue_upload(
        &self,
        _local_path: &Path,
        _target_drive_path: &str,
        _is_live_edit: bool,
        _keep_both: bool,
    ) -> Result<(), String> {
        Ok(())
    }
    fn rename_remote(&self, _from: &str, _to: &str) -> Result<(), String> {
        Ok(())
    }
    fn move_remote_to_trash(&self, _drive_path: &str) -> Result<(), String> {
        Ok(())
    }
    fn download_remote_file(&self, _drive_path: &str, _dest: &Path) -> Result<(), String> {
        Ok(())
    }
}

fn file_status(cached: bool, pending: bool, failed: bool) -> DrivePathSyncStatus {
    DrivePathSyncStatus {
        presence: DriveNodePresence::File {
            cached_locally: cached,
        },
        queue: QueuePrefixStatus {
            has_pending: pending,
            has_failed: failed,
        },
    }
}

fn build_e2e_daemon(
    smart_dir: &Path,
    synced_dir: &Path,
) -> (Arc<SyncDaemon>, Arc<LiveTestBackend>) {
    let statuses = HashMap::from([
        (
            "/Docs/synced.pdf".to_owned(),
            file_status(true, false, false),
        ),
        (
            "/Docs/cloud.mkv".to_owned(),
            file_status(false, false, false),
        ),
        (
            "/Docs/uploading.bin".to_owned(),
            file_status(true, true, false),
        ),
        (
            "/Docs/failed.bin".to_owned(),
            file_status(true, false, true),
        ),
        (
            "/Computers/SHELL-PC/Smart/video.mp4".to_owned(),
            file_status(false, false, false),
        ),
        (
            "/Computers/SHELL-PC/Synced/doc.md".to_owned(),
            file_status(true, false, false),
        ),
    ]);
    let backend = Arc::new(LiveTestBackend {
        statuses: Mutex::new(statuses),
        pinned: Mutex::new(Vec::new()),
        freed: Mutex::new(Vec::new()),
    });
    let daemon = SyncDaemon::start_paused(
        Arc::clone(&backend) as Arc<dyn SyncBackend>,
        Duration::from_millis(50),
    );
    let mask = Arc::new(AtomicU32::new(0));
    let mount = MountManager::new(
        ArcDriveVfs::new(Arc::new(StubVfs)),
        Arc::new(StubMounter(Arc::clone(&mask))),
        Arc::new(StubProbe(mask)),
    );
    daemon.attach_mount_manager(mount);
    daemon.set_drive_letter(Some('A')).unwrap();
    daemon.attach_folder_sync_manager(Arc::new(LocalFolderSyncManager::new(
        Arc::new(StubFolderBackend),
        FolderSyncOptions {
            pc_name: "SHELL-PC".to_owned(),
            watch_fs: false,
            ..FolderSyncOptions::default()
        },
        Arc::new(|_| true),
        Arc::new(|_| {}),
    )));
    daemon
        .set_sync_folders(
            vec![
                SyncFolderConfig {
                    local_path: smart_dir.display().to_string(),
                    remote_path: "/Computers/SHELL-PC/Smart".to_owned(),
                    enabled: true,
                    smart_synced: true,
                },
                SyncFolderConfig {
                    local_path: synced_dir.display().to_string(),
                    remote_path: "/Computers/SHELL-PC/Synced".to_owned(),
                    enabled: true,
                    smart_synced: false,
                },
            ],
            Vec::new(),
        )
        .unwrap();
    (daemon, backend)
}

fn assert_live_overlay_badges(ipc: &FastIpcShellBackend, smart_dir: &Path, synced_dir: &Path) {
    assert_eq!(
        ipc.query_badge_fail_open(r"A:\Docs\synced.pdf"),
        OverlayKind::Synced.badge()
    );
    assert_eq!(
        ipc.query_badge_fail_open(r"A:\Docs\cloud.mkv"),
        OverlayKind::CloudOnly.badge()
    );
    assert_eq!(
        ipc.query_badge_fail_open(r"A:\Docs\uploading.bin"),
        OverlayKind::Syncing.badge()
    );
    assert_eq!(
        ipc.query_badge_fail_open(r"A:\Docs\failed.bin"),
        OverlayKind::Error.badge()
    );
    assert_eq!(
        ipc.query_badge_fail_open(&smart_dir.join("video.mp4").display().to_string()),
        SyncBadge::CloudOnly
    );
    assert_eq!(
        ipc.query_badge_fail_open(&synced_dir.join("doc.md").display().to_string()),
        SyncBadge::Synced
    );
    let ignored_upper = synced_dir
        .join("scratch.tmp")
        .display()
        .to_string()
        .to_uppercase();
    assert_eq!(ipc.query_badge_fail_open(&ignored_upper), SyncBadge::None);
}

#[test]
fn shell_extension_end_to_end_overlays_context_menu_and_graceful_daemon_stop() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let smart_dir = tmp.path().join("Smart");
    let synced_dir = tmp.path().join("Synced");
    let unsynced_dir = tmp.path().join("BrandNewFolder");
    let dup_leaf_dir = tmp.path().join("OtherParent").join("BrandNewFolder");
    std::fs::create_dir_all(&smart_dir)?;
    std::fs::create_dir_all(&synced_dir)?;
    std::fs::create_dir_all(&unsynced_dir)?;
    std::fs::create_dir_all(&dup_leaf_dir)?;
    std::fs::write(synced_dir.join("doc.md"), b"ok")?;
    std::fs::write(synced_dir.join("scratch.tmp"), b"ignored")?;

    let (daemon, backend) = build_e2e_daemon(&smart_dir, &synced_dir);
    #[cfg(windows)]
    let endpoint = format!(r"\\.\pipe\arke-shell-ext-e2e-{}", std::process::id());
    #[cfg(not(windows))]
    let endpoint = tmp.path().join("e2e.sock").display().to_string();

    let server = IpcServer::new(Arc::clone(&daemon), &endpoint);
    let server_handle = server.spawn_run()?;

    let ipc = FastIpcShellBackend::new(FastIpcConfig {
        endpoint,
        query_timeout: Duration::from_millis(300),
        action_timeout: Duration::from_millis(500),
        cache_ttl: Duration::from_millis(500),
        unavailable_backoff: Duration::from_secs(2),
    });

    // 1. Live overlay badges across ARC Drive and synced/Smart-Synced folders (including uppercase
    //    path variant for ignored files on Windows).
    assert_live_overlay_badges(&ipc, &smart_dir, &synced_dir);

    // 2. Context menu on ARC Drive & Smart-Synced items exposes Pin to device + Free up space,
    //    and resolves both Windows virtual/Smart-Synced paths to canonical ARC Drive paths.
    let smart_file = smart_dir.join("video.mp4").display().to_string();
    let virtual_plan = plan_context_menu(&ipc, &[r"A:\Docs\cloud.mkv".to_owned(), smart_file]);
    assert_eq!(
        virtual_plan.items,
        vec![MenuAction::PinToDevice, MenuAction::FreeUpSpace]
    );
    execute_menu_action(&ipc, MenuAction::PinToDevice, &virtual_plan.targets)
        .map_err(io::Error::other)?;
    execute_menu_action(&ipc, MenuAction::FreeUpSpace, &virtual_plan.targets)
        .map_err(io::Error::other)?;
    assert_eq!(
        backend.pinned.lock().as_slice(),
        &["/Docs/cloud.mkv", "/Computers/SHELL-PC/Smart/video.mp4"]
    );
    assert_eq!(
        backend.freed.lock().as_slice(),
        &["/Docs/cloud.mkv", "/Computers/SHELL-PC/Smart/video.mp4"]
    );

    // 3. Context menu on unsynced local folders registers them (and disambiguates duplicate leaf names).
    let unsynced_path = unsynced_dir.display().to_string();
    let folder_plan = plan_context_menu(&ipc, std::slice::from_ref(&unsynced_path));
    assert_eq!(folder_plan.items, vec![MenuAction::SyncFolderWithArcDrive]);
    execute_menu_action(
        &ipc,
        MenuAction::SyncFolderWithArcDrive,
        &folder_plan.targets,
    )
    .map_err(io::Error::other)?;

    let after = ipc
        .query_shell_state(&unsynced_path)
        .map_err(io::Error::other)?;
    assert_eq!(after.kind, ShellPathKind::SyncedLocalFolder);
    assert_eq!(after.badge, SyncBadge::Synced);
    assert!(!after.actions.sync_folder);

    let dup_path = dup_leaf_dir.display().to_string();
    execute_menu_action(
        &ipc,
        MenuAction::SyncFolderWithArcDrive,
        std::slice::from_ref(&dup_path),
    )
    .map_err(io::Error::other)?;
    let dup_state = ipc.query_shell_state(&dup_path).map_err(io::Error::other)?;
    assert_eq!(dup_state.kind, ShellPathKind::SyncedLocalFolder);
    assert_eq!(
        dup_state.drive_path.as_deref(),
        Some("/Computers/SHELL-PC/BrandNewFolder (2)")
    );

    // 4. Stopping arke-syncd makes shell queries fail open immediately without blocking Explorer.
    server.stop();
    daemon.shutdown(Duration::from_secs(1));
    let _ = server_handle.join();

    ipc.invalidate_path(r"A:\Docs\synced.pdf");
    let t0 = Instant::now();
    assert_eq!(
        ipc.query_badge_fail_open(r"A:\Docs\synced.pdf"),
        SyncBadge::None
    );
    assert!(plan_context_menu(&ipc, &[r"A:\Docs\synced.pdf".to_owned()]).is_empty());
    assert!(
        t0.elapsed() < Duration::from_millis(300),
        "shell extension must fail open fast when daemon stops (took {:?})",
        t0.elapsed()
    );
    Ok(())
}
