//! Standalone single-instance `arke-syncd` background sync daemon entrypoint.
//!
//! Usage:
//! ```text
//! arke-syncd [run] [--pipe <endpoint>] [--account-dir <path>]
//! arke-syncd status | pause | resume | shutdown | prepare-uninstall [--pipe <endpoint>]
//! arke-syncd install-startup [--exe <path>] | uninstall-startup
//! ```

// No console window in release builds (started silently on Windows user sign-in via HKCU\...\Run);
// debug builds keep one for developer logs.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use arke_remote::tg::{TelegramDrive, TelegramDriveConfig};
use arke_remote::tg_ffi::TdLibSearchConfig;
use arke_syncd::client::{DEFAULT_CONNECT_TIMEOUT, SyncClient, default_endpoint};
use arke_syncd::daemon::{
    DEFAULT_SYNC_TICK, IdleBackend, LiveTelegramBackend, SyncBackend, SyncDaemon,
};
use arke_syncd::folder_sync::{LocalFolderSyncManager, TelegramFolderSyncBackend};
use arke_syncd::lifecycle::{
    DEFAULT_GRACEFUL_STOP_TIMEOUT, StopOutcome, graceful_stop_daemon, load_configured_drive_letter,
};
#[cfg(not(all(windows, feature = "winfsp")))]
use arke_syncd::mount::UnavailableWinFspMounter;
use arke_syncd::mount::{MountManager, SystemDriveProbe, VolumeMounter};
use arke_syncd::proto::ConnectionState;
use arke_syncd::server::IpcServer;
use arke_syncd::smart_sync::{SmartSyncManager, TelegramSmartSyncBackend};
use arke_syncd::vfs::{ArcDriveVfs, TelegramVfsBackend, VfsWriteObserver};
use arke_syncd::writeback::{TelegramWritebackSink, WritebackCoordinator};

const SESSION_MARKER_FILE: &str = ".session_verified";

#[derive(Clone, Copy)]
enum ClientCommand {
    Status,
    Pause,
    Resume,
    Shutdown,
    PrepareUninstall,
    InstallStartup,
    UninstallStartup,
}

impl ClientCommand {
    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "status" => Some(Self::Status),
            "pause" => Some(Self::Pause),
            "resume" => Some(Self::Resume),
            "shutdown" => Some(Self::Shutdown),
            "prepare-uninstall" => Some(Self::PrepareUninstall),
            "install-startup" => Some(Self::InstallStartup),
            "uninstall-startup" => Some(Self::UninstallStartup),
            _ => None,
        }
    }
}

fn write_out(line: &str) {
    let _ = writeln!(std::io::stdout(), "{line}");
}

fn fail(msg: &str) -> ExitCode {
    let _ = writeln!(std::io::stderr(), "arke-syncd: {msg}");
    log::error!("{msg}");
    ExitCode::FAILURE
}

fn arg_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
}

fn default_account_dir() -> PathBuf {
    arke_platform::paths::local_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("arc-drive")
        .join("default")
}

fn tdlib_search_config() -> TdLibSearchConfig {
    let configured = std::env::var_os("ARC_DRIVE_TDJSON_PATH")
        .or_else(|| std::env::var_os("TDJSON_PATH"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let mut extra_search_dirs = Vec::new();
    if let Some(local) = arke_platform::paths::local_dir() {
        extra_search_dirs.push(local.join("tdlib"));
    }
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            extra_search_dirs.push(PathBuf::from(local).join("Programs").join("ARC Drive"));
        }
        for var in ["ProgramFiles", "ProgramFiles(x86)"] {
            if let Some(base) = std::env::var_os(var).filter(|v| !v.is_empty()) {
                extra_search_dirs.push(PathBuf::from(base).join("ARC Drive"));
            }
        }
    }
    TdLibSearchConfig {
        configured_path: configured,
        search_exe_dir: true,
        extra_search_dirs,
        search_system_path: true,
    }
}

fn default_mounter() -> Arc<dyn VolumeMounter> {
    #[cfg(all(windows, feature = "winfsp"))]
    {
        Arc::new(arke_syncd::vfs::winfsp_host::WinFspMounter)
    }
    #[cfg(not(all(windows, feature = "winfsp")))]
    {
        Arc::new(UnavailableWinFspMounter::new(
            "build arke-syncd with --features winfsp and install WinFsp to mount a Windows drive letter",
        ))
    }
}

struct VirtualDriveBundle {
    drive: Arc<TelegramDrive>,
    vfs: Arc<ArcDriveVfs>,
    mount: Arc<MountManager>,
    meter: Arc<arke_syncd::daemon::TransferMeter>,
}

fn build_backend(account_dir: PathBuf) -> (Arc<dyn SyncBackend>, Option<VirtualDriveBundle>) {
    build_backend_with_extra(account_dir, None)
}

fn build_backend_with_extra(
    account_dir: PathBuf,
    extra_tdlib_dir: Option<&std::path::Path>,
) -> (Arc<dyn SyncBackend>, Option<VirtualDriveBundle>) {
    let has_cached_session = account_dir.join(SESSION_MARKER_FILE).is_file()
        && account_dir.join("metadata.db").is_file();
    let cfg = TelegramDriveConfig::new(account_dir);
    let mut search = tdlib_search_config();
    if let Some(dir) = extra_tdlib_dir {
        search.extra_search_dirs.insert(0, dir.to_path_buf());
    }

    match TelegramDrive::from_dynamic(&search, cfg) {
        Ok(drive) => {
            let drive = Arc::new(drive);
            if let Err(err) = drive.init_tdlib() {
                log::warn!("arke-syncd TDLib init did not reach ready state yet: {err}");
            }
            let live = Arc::new(LiveTelegramBackend::new(
                Arc::clone(&drive),
                has_cached_session,
            ));
            let meter = live.transfer_meter();
            let vfs = ArcDriveVfs::new_writable(
                Arc::new(
                    TelegramVfsBackend::new(Arc::clone(&drive))
                        .with_transfer_meter(Arc::clone(&meter)),
                ),
                drive.vfs_staging_dir(),
            );
            let mount = MountManager::new(
                Arc::clone(&vfs),
                default_mounter(),
                Arc::new(SystemDriveProbe),
            );
            (
                live,
                Some(VirtualDriveBundle {
                    drive,
                    vfs,
                    mount,
                    meter,
                }),
            )
        }
        Err(err) => {
            log::info!("arke-syncd starting in idle/offline mode (TDLib unavailable: {err})");
            let state = if has_cached_session {
                ConnectionState::Offline {
                    has_cached_session: true,
                }
            } else {
                ConnectionState::SignedOut { expired: false }
            };
            (Arc::new(IdleBackend::new(state)), None)
        }
    }
}

fn run_daemon(args: &[String]) -> ExitCode {
    #[cfg(windows)]
    if arke_platform::windows::redirection_guard::restart_unguarded(|| false) {
        return ExitCode::SUCCESS;
    }

    let endpoint = arg_value(args, "--pipe").map_or_else(default_endpoint, str::to_owned);
    let account_dir =
        arg_value(args, "--account-dir").map_or_else(default_account_dir, PathBuf::from);

    #[cfg(windows)]
    let _instance_guard = {
        let mutex_name =
            arg_value(args, "--mutex").unwrap_or(arke_syncd::sec::DEFAULT_INSTANCE_MUTEX);
        match arke_syncd::sec::InstanceGuard::acquire(mutex_name) {
            Ok(guard) => guard,
            Err(err) => return fail(&format!("already running: {err}")),
        }
    };

    let (backend, vfs_bundle) = build_backend(account_dir.clone());
    let daemon = SyncDaemon::start(backend, DEFAULT_SYNC_TICK);
    if let Some(bundle) = vfs_bundle {
        attach_live_bundle(&daemon, &account_dir, bundle);
    }
    let weak_daemon = Arc::downgrade(&daemon);
    let reload_account_dir = account_dir;
    daemon.set_tdlib_reload_hook(move |extra_dir| {
        let Some(daemon) = weak_daemon.upgrade() else {
            return Err("daemon is shutting down".to_owned());
        };
        if daemon.telegram_drive().is_some() {
            return Ok(());
        }
        let (backend, vfs_bundle) = build_backend_with_extra(reload_account_dir.clone(), extra_dir);
        let Some(bundle) = vfs_bundle else {
            return Err("TDLib shared library could not be loaded by arke-syncd".to_owned());
        };
        daemon.swap_backend(backend);
        attach_live_bundle(&daemon, &reload_account_dir, bundle);
        Ok(())
    });
    let server = IpcServer::new(Arc::clone(&daemon), &endpoint);
    log::info!("arke-syncd listening on {endpoint}");

    let res = server.run();
    daemon.shutdown(Duration::from_secs(15));
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => fail(&format!("IPC server exited with error: {err}")),
    }
}

fn attach_live_bundle(
    daemon: &Arc<SyncDaemon>,
    account_dir: &std::path::Path,
    bundle: VirtualDriveBundle,
) {
    daemon.attach_telegram_drive(Arc::clone(&bundle.drive));
    let daemon_err_wb = Arc::clone(daemon);
    let writeback = Arc::new(WritebackCoordinator::with_defaults(
        Arc::new(TelegramWritebackSink::new(Arc::clone(&bundle.drive))),
        Arc::new(move |entry| {
            let _ = daemon_err_wb.record_error(entry);
        }),
    ));
    let vfs_for_release = Arc::clone(&bundle.vfs);
    writeback.set_on_staging_released(Arc::new(move |drive_path| {
        vfs_for_release.clear_active_staging(drive_path);
    }));
    bundle
        .vfs
        .set_write_observer(Arc::clone(&writeback) as Arc<dyn VfsWriteObserver>);
    daemon.attach_vfs(bundle.vfs);
    daemon.attach_writeback_coordinator(writeback);

    let daemon_err_fs = Arc::clone(daemon);
    let folder_sync = Arc::new(LocalFolderSyncManager::with_defaults(
        Arc::new(
            TelegramFolderSyncBackend::new(Arc::clone(&bundle.drive))
                .with_transfer_meter(bundle.meter),
        ),
        Some(account_dir.join("folder_sync_state.json")),
        Some(account_dir.join("sync_folders.json")),
        Arc::new(move |entry| {
            let _ = daemon_err_fs.record_error(entry);
        }),
    ));
    daemon.attach_folder_sync_manager(folder_sync);

    let smart_err_daemon = Arc::clone(daemon);
    let smart_sync = Arc::new(SmartSyncManager::with_defaults(
        Arc::new(TelegramSmartSyncBackend::new(bundle.drive)),
        Arc::new(move |entry| {
            let _ = smart_err_daemon.record_error(entry);
        }),
    ));
    daemon.attach_smart_sync_manager(smart_sync);
    daemon.attach_mount_manager(bundle.mount);
    daemon.set_account_dir(account_dir.to_path_buf());
    let preferred_letter = load_configured_drive_letter(
        account_dir,
        arke_platform::paths::settings_file().as_deref(),
    );
    daemon.enable_auto_mount(preferred_letter);
}

fn run_client_cmd(cmd: ClientCommand, args: &[String]) -> ExitCode {
    let endpoint = arg_value(args, "--pipe").map_or_else(default_endpoint, str::to_owned);
    match cmd {
        ClientCommand::PrepareUninstall => return run_prepare_uninstall(&endpoint),
        ClientCommand::InstallStartup => return run_install_startup(args),
        ClientCommand::UninstallStartup => return run_uninstall_startup(),
        ClientCommand::Shutdown => {
            return match graceful_stop_daemon(&endpoint, DEFAULT_GRACEFUL_STOP_TIMEOUT) {
                Ok(StopOutcome::Stopped) => {
                    write_out("stopped cleanly");
                    ExitCode::SUCCESS
                }
                Ok(StopOutcome::NotRunning) => {
                    write_out("not running");
                    ExitCode::SUCCESS
                }
                Ok(StopOutcome::TimedOut) => {
                    fail("timed out waiting for arke-syncd to finish shutdown")
                }
                Err(err) => fail(&format!("shutdown failed: {err}")),
            };
        }
        ClientCommand::Status | ClientCommand::Pause | ClientCommand::Resume => {}
    }

    let mut client = match SyncClient::connect(&endpoint, DEFAULT_CONNECT_TIMEOUT) {
        Ok(c) => c,
        Err(err) => return fail(&format!("cannot connect to {endpoint}: {err}")),
    };
    match cmd {
        ClientCommand::Status => match client.status() {
            Ok(status) => match serde_json::to_string_pretty(&status) {
                Ok(json) => {
                    write_out(&json);
                    ExitCode::SUCCESS
                }
                Err(err) => fail(&format!("failed to serialize status: {err}")),
            },
            Err(err) => fail(&format!("status query failed: {err}")),
        },
        ClientCommand::Pause => match client.pause() {
            Ok(()) => {
                write_out("paused");
                ExitCode::SUCCESS
            }
            Err(err) => fail(&format!("pause failed: {err}")),
        },
        ClientCommand::Resume => match client.resume() {
            Ok(()) => {
                write_out("resumed");
                ExitCode::SUCCESS
            }
            Err(err) => fail(&format!("resume failed: {err}")),
        },
        ClientCommand::Shutdown
        | ClientCommand::PrepareUninstall
        | ClientCommand::InstallStartup
        | ClientCommand::UninstallStartup => ExitCode::SUCCESS,
    }
}

fn run_prepare_uninstall(endpoint: &str) -> ExitCode {
    let stop_res = graceful_stop_daemon(endpoint, DEFAULT_GRACEFUL_STOP_TIMEOUT);
    let startup_res = {
        #[cfg(windows)]
        {
            arke_syncd::lifecycle::remove_startup_registration(
                &arke_syncd::lifecycle::Win32RunKeyRegistry,
            )
            .map_err(|err| err.to_string())
        }
        #[cfg(not(windows))]
        {
            Ok::<(), String>(())
        }
    };
    match (stop_res, startup_res) {
        (Ok(StopOutcome::Stopped | StopOutcome::NotRunning), Ok(())) => {
            write_out("prepared for uninstall");
            ExitCode::SUCCESS
        }
        (Ok(StopOutcome::TimedOut), _) => {
            fail("timed out waiting for arke-syncd to unmount and exit")
        }
        (Err(err), _) => fail(&format!("failed to stop arke-syncd cleanly: {err}")),
        (_, Err(err)) => fail(&format!("failed to remove startup registration: {err}")),
    }
}

fn run_install_startup(args: &[String]) -> ExitCode {
    #[cfg(windows)]
    {
        let exe_path = match arg_value(args, "--exe") {
            Some(raw) => PathBuf::from(raw),
            None => match std::env::current_exe() {
                Ok(p) => p,
                Err(err) => return fail(&format!("cannot resolve arke-syncd.exe path: {err}")),
            },
        };
        match arke_syncd::lifecycle::install_startup_registration(
            &arke_syncd::lifecycle::Win32RunKeyRegistry,
            &exe_path,
        ) {
            Ok(cmd) => {
                write_out(&format!("registered startup: {cmd}"));
                ExitCode::SUCCESS
            }
            Err(err) => fail(&format!("startup registration failed: {err}")),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = args;
        ExitCode::SUCCESS
    }
}

fn run_uninstall_startup() -> ExitCode {
    #[cfg(windows)]
    {
        match arke_syncd::lifecycle::remove_startup_registration(
            &arke_syncd::lifecycle::Win32RunKeyRegistry,
        ) {
            Ok(()) => {
                write_out("startup registration removed");
                ExitCode::SUCCESS
            }
            Err(err) => fail(&format!("startup unregistration failed: {err}")),
        }
    }
    #[cfg(not(windows))]
    {
        ExitCode::SUCCESS
    }
}

fn main() -> ExitCode {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();

    match args.first().map(String::as_str) {
        None | Some("run") => run_daemon(&args),
        Some(flag) if flag.starts_with("--") => run_daemon(&args),
        Some(raw) => match ClientCommand::parse(raw) {
            Some(cmd) => run_client_cmd(cmd, &args),
            None => fail(&format!(
                "unknown subcommand '{raw}' (expected run | status | pause | resume | shutdown | prepare-uninstall | install-startup | uninstall-startup)"
            )),
        },
    }
}
