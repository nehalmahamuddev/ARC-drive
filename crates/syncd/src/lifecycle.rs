//! Installer/uninstaller lifecycle helpers for `arke-syncd`:
//! - Persisting and loading the user's configured ARC Drive virtual drive letter across restarts
//!   and Windows user sign-ins (`daemon_config.json` + `settings.json` fallback).
//! - Registering/removing `arke-syncd` auto-start for the current user under
//!   `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\ArkeSyncd` via a testable
//!   [`StartupRegistry`] seam (never touching arbitrary registry keys).
//! - Probing whether the WinFsp kernel driver is already installed ([`WinFspProbe`]).
//! - Gracefully stopping a running `arke-syncd` instance over IPC during upgrades or uninstalls
//!   so the WinFsp volume unmounts cleanly without triggering any cloud or `Trash` deletions.

use std::fs;
use std::io;
use std::path::Path;
#[cfg(any(windows, test))]
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::client::SyncClient;
use crate::mount::DriveLetter;

/// Persisted daemon configuration filename inside the per-account data directory.
pub const DAEMON_CONFIG_FILENAME: &str = "daemon_config.json";

/// Current-user Windows auto-start registry key (`HKEY_CURRENT_USER`).
pub const RUN_KEY_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

/// Value name under [`RUN_KEY_PATH`] launching `arke-syncd` on Windows sign-in.
pub const STARTUP_VALUE_NAME: &str = "ArkeSyncd";

/// Default timeout when waiting for a running `arke-syncd` instance to flush, unmount, and exit.
pub const DEFAULT_GRACEFUL_STOP_TIMEOUT: Duration = Duration::from_secs(20);

/// Persisted startup configuration owned by `arke-syncd`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonPersistedConfig {
    /// User's preferred ARC Drive virtual drive letter (`A`–`Z`, excluding `C`), or `None` for
    /// automatic free-letter selection starting at `A:`.
    #[serde(default)]
    pub preferred_drive_letter: Option<char>,
}

/// Validates and normalizes an optional drive letter preference (`A`–`Z`, excluding `'C'`).
pub fn normalize_preferred_letter(letter: Option<char>) -> Option<char> {
    letter
        .and_then(|ch| DriveLetter::new(ch).ok())
        .map(DriveLetter::as_char)
        .filter(|&ch| ch != 'C')
}

/// Extracts a single-character drive letter from a JSON string value (`"g"`), rejecting
/// multi-character strings such as `"auto"`.
fn single_letter(value: Option<&serde_json::Value>) -> Option<char> {
    let text = value?.as_str()?.trim();
    let mut chars = text.chars();
    let ch = chars.next()?;
    chars.next().is_none().then_some(ch)
}

/// Loads the user's configured ARC Drive virtual drive letter for startup remounting:
/// 1. `arc_drive_letter` in `settings_file` (`%APPDATA%\ARC Drive\settings.json`) is
///    authoritative whenever that file is readable JSON; an absent key means automatic selection.
///    This keeps startup in step with Settings even if a live `SetDriveLetter` push was missed.
/// 2. Otherwise `account_dir/daemon_config.json` (written whenever `SetDriveLetter` runs).
/// 3. Otherwise `None` (automatic free-letter selection).
pub fn load_configured_drive_letter(
    account_dir: &Path,
    settings_file: Option<&Path>,
) -> Option<char> {
    if let Some(settings_path) = settings_file
        && let Ok(bytes) = fs::read(settings_path)
        && let Ok(json) = serde_json::from_slice::<serde_json::Value>(&bytes)
        && json.is_object()
    {
        return normalize_preferred_letter(single_letter(json.get("arc_drive_letter")));
    }
    let config_path = account_dir.join(DAEMON_CONFIG_FILENAME);
    if let Ok(bytes) = fs::read(&config_path)
        && let Ok(cfg) = serde_json::from_slice::<DaemonPersistedConfig>(&bytes)
    {
        return normalize_preferred_letter(cfg.preferred_drive_letter);
    }
    None
}

/// Atomically persists the user's preferred ARC Drive virtual drive letter inside `account_dir`.
pub fn save_configured_drive_letter(account_dir: &Path, letter: Option<char>) -> io::Result<()> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    fs::create_dir_all(account_dir)?;
    let cfg = DaemonPersistedConfig {
        preferred_drive_letter: normalize_preferred_letter(letter),
    };
    let payload = serde_json::to_vec_pretty(&cfg)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    let target = account_dir.join(DAEMON_CONFIG_FILENAME);
    let tmp = account_dir.join(format!(
        "{DAEMON_CONFIG_FILENAME}.{}.{}.tmp",
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::write(&tmp, payload)?;
    fs::rename(&tmp, &target).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

/// Typed error returned by current-user `arke-syncd` startup registration operations.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum StartupError {
    /// Provided executable path is not an absolute `.exe` path or contains unsafe characters.
    #[error("invalid arke-syncd executable path: {0}")]
    InvalidExePath(String),
    /// Underlying OS registry call failed.
    #[error("startup registry error: {0}")]
    Registry(String),
}

/// Builds the command line stored in `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\ArkeSyncd`.
pub fn format_startup_command(exe_path: &Path) -> Result<String, StartupError> {
    let text = exe_path.to_string_lossy().trim().to_owned();
    let valid_ext = exe_path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
    if !exe_path.is_absolute()
        || !valid_ext
        || text.is_empty()
        || text.contains(['"', '\0', '\r', '\n'])
    {
        return Err(StartupError::InvalidExePath(text));
    }
    Ok(format!("\"{text}\" run"))
}

/// Seam for managing the single current-user `Run\ArkeSyncd` value (implemented by
/// [`Win32RunKeyRegistry`] on Windows and [`InMemoryStartupRegistry`] in unit tests).
pub trait StartupRegistry: Send + Sync {
    /// Writes `command` to `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\ArkeSyncd`.
    fn write_run_value(&self, command: &str) -> Result<(), StartupError>;
    /// Reads the current `Run\ArkeSyncd` value, if present.
    fn read_run_value(&self) -> Result<Option<String>, StartupError>;
    /// Deletes `Run\ArkeSyncd` (no-op if already absent).
    fn delete_run_value(&self) -> Result<(), StartupError>;
}

/// Registers `arke-syncd` to start automatically on Windows sign-in for the current user.
pub fn install_startup_registration(
    reg: &dyn StartupRegistry,
    exe_path: &Path,
) -> Result<String, StartupError> {
    let command = format_startup_command(exe_path)?;
    reg.write_run_value(&command)?;
    Ok(command)
}

/// Removes `arke-syncd`'s current-user Windows sign-in registration (idempotent).
pub fn remove_startup_registration(reg: &dyn StartupRegistry) -> Result<(), StartupError> {
    reg.delete_run_value()
}

/// Returns `true` when `arke-syncd` is currently registered to start on user sign-in.
pub fn is_startup_registered(reg: &dyn StartupRegistry) -> Result<bool, StartupError> {
    Ok(reg.read_run_value()?.is_some())
}

/// Thread-safe in-memory [`StartupRegistry`] for isolated unit tests.
#[derive(Default)]
pub struct InMemoryStartupRegistry {
    value: Mutex<Option<String>>,
}

impl InMemoryStartupRegistry {
    /// Creates an empty in-memory startup registry.
    pub fn new() -> Self {
        Self::default()
    }
}

impl StartupRegistry for InMemoryStartupRegistry {
    fn write_run_value(&self, command: &str) -> Result<(), StartupError> {
        *self.value.lock() = Some(command.to_owned());
        Ok(())
    }

    fn read_run_value(&self) -> Result<Option<String>, StartupError> {
        Ok(self.value.lock().clone())
    }

    fn delete_run_value(&self) -> Result<(), StartupError> {
        *self.value.lock() = None;
        Ok(())
    }
}

/// Production Windows `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\ArkeSyncd` implementation.
#[cfg(windows)]
pub struct Win32RunKeyRegistry;

#[cfg(windows)]
impl StartupRegistry for Win32RunKeyRegistry {
    fn write_run_value(&self, command: &str) -> Result<(), StartupError> {
        use arke_core::wide;
        use windows::Win32::Foundation::ERROR_SUCCESS;
        use windows::Win32::System::Registry::{
            HKEY, HKEY_CURRENT_USER, KEY_WRITE, REG_OPEN_CREATE_OPTIONS, REG_SZ, RegCreateKeyExW,
            RegSetValueExW,
        };
        use windows::core::{Owned, PCWSTR};

        let wide_key = wide(RUN_KEY_PATH);
        let mut handle = HKEY::default();
        // SAFETY: wide_key is NUL-terminated; handle is a valid out pointer.
        let open = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(wide_key.as_ptr()),
                None,
                PCWSTR::null(),
                REG_OPEN_CREATE_OPTIONS(0),
                KEY_WRITE,
                None,
                &raw mut handle,
                None,
            )
        };
        if open != ERROR_SUCCESS {
            return Err(StartupError::Registry(format!(
                "RegCreateKeyExW({RUN_KEY_PATH}) failed: error {}",
                open.0
            )));
        }
        // SAFETY: RegCreateKeyExW opened a new HKEY owned exclusively by `owned`.
        let owned = unsafe { Owned::new(handle) };
        let wide_val = wide(STARTUP_VALUE_NAME);
        let wide_data = wide(command);
        let bytes: Vec<u8> = wide_data.iter().flat_map(|u| u.to_le_bytes()).collect();
        // SAFETY: owned is a valid open HKEY; wide_val is NUL-terminated; bytes holds UTF-16LE + NUL.
        let set = unsafe {
            RegSetValueExW(
                *owned,
                PCWSTR(wide_val.as_ptr()),
                None,
                REG_SZ,
                Some(&bytes),
            )
        };
        if set != ERROR_SUCCESS {
            return Err(StartupError::Registry(format!(
                "RegSetValueExW({STARTUP_VALUE_NAME}) failed: error {}",
                set.0
            )));
        }
        Ok(())
    }

    fn read_run_value(&self) -> Result<Option<String>, StartupError> {
        use arke_core::wide;
        use windows::Win32::Foundation::{
            ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS,
        };
        use windows::Win32::System::Registry::{
            HKEY, HKEY_CURRENT_USER, KEY_READ, REG_SZ, REG_VALUE_TYPE, RegOpenKeyExW,
            RegQueryValueExW,
        };
        use windows::core::{Owned, PCWSTR};

        let wide_key = wide(RUN_KEY_PATH);
        let mut handle = HKEY::default();
        // SAFETY: wide_key is NUL-terminated; handle is a valid out pointer.
        let open = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(wide_key.as_ptr()),
                None,
                KEY_READ,
                &raw mut handle,
            )
        };
        if open == ERROR_FILE_NOT_FOUND || open == ERROR_PATH_NOT_FOUND {
            return Ok(None);
        }
        if open != ERROR_SUCCESS {
            return Err(StartupError::Registry(format!(
                "RegOpenKeyExW({RUN_KEY_PATH}) failed: error {}",
                open.0
            )));
        }
        // SAFETY: RegOpenKeyExW opened a new HKEY owned exclusively by `owned`.
        let owned = unsafe { Owned::new(handle) };
        let wide_val = wide(STARTUP_VALUE_NAME);
        let mut kind = REG_VALUE_TYPE(0);
        let mut len = 0u32;
        // SAFETY: probes required byte count with null data pointer.
        let q1 = unsafe {
            RegQueryValueExW(
                *owned,
                PCWSTR(wide_val.as_ptr()),
                None,
                Some(&raw mut kind),
                None,
                Some(&raw mut len),
            )
        };
        if q1 == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if q1 != ERROR_SUCCESS {
            return Err(StartupError::Registry(format!(
                "RegQueryValueExW({STARTUP_VALUE_NAME}) size failed: error {}",
                q1.0
            )));
        }
        if kind != REG_SZ {
            return Ok(None);
        }
        let mut buf = vec![0u8; len as usize];
        // SAFETY: buf has `len` writable bytes matching the queried value size.
        let q2 = unsafe {
            RegQueryValueExW(
                *owned,
                PCWSTR(wide_val.as_ptr()),
                None,
                Some(&raw mut kind),
                Some(buf.as_mut_ptr()),
                Some(&raw mut len),
            )
        };
        if q2 != ERROR_SUCCESS {
            return Err(StartupError::Registry(format!(
                "RegQueryValueExW({STARTUP_VALUE_NAME}) read failed: error {}",
                q2.0
            )));
        }
        buf.truncate(len as usize);
        let units: Vec<u16> = buf
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect();
        let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
        Ok(String::from_utf16(&units[..end]).ok())
    }

    fn delete_run_value(&self) -> Result<(), StartupError> {
        use arke_core::wide;
        use windows::Win32::Foundation::{
            ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS,
        };
        use windows::Win32::System::Registry::{
            HKEY, HKEY_CURRENT_USER, KEY_WRITE, RegDeleteValueW, RegOpenKeyExW,
        };
        use windows::core::{Owned, PCWSTR};

        let wide_key = wide(RUN_KEY_PATH);
        let mut handle = HKEY::default();
        // SAFETY: wide_key is NUL-terminated; handle is a valid out pointer.
        let open = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(wide_key.as_ptr()),
                None,
                KEY_WRITE,
                &raw mut handle,
            )
        };
        if open == ERROR_FILE_NOT_FOUND || open == ERROR_PATH_NOT_FOUND {
            return Ok(());
        }
        if open != ERROR_SUCCESS {
            return Err(StartupError::Registry(format!(
                "RegOpenKeyExW({RUN_KEY_PATH}) failed: error {}",
                open.0
            )));
        }
        // SAFETY: RegOpenKeyExW opened a new HKEY owned exclusively by `owned`.
        let owned = unsafe { Owned::new(handle) };
        let wide_val = wide(STARTUP_VALUE_NAME);
        // SAFETY: owned is a valid HKEY; wide_val is strictly STARTUP_VALUE_NAME ("ArkeSyncd").
        let del = unsafe { RegDeleteValueW(*owned, PCWSTR(wide_val.as_ptr())) };
        if del == ERROR_SUCCESS || del == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            Err(StartupError::Registry(format!(
                "RegDeleteValueW({STARTUP_VALUE_NAME}) failed: error {}",
                del.0
            )))
        }
    }
}

/// Probe seam checking whether the WinFsp kernel driver is already installed on this machine.
pub trait WinFspProbe: Send + Sync {
    /// Returns `true` when WinFsp is already installed and does not need silent MSI installation.
    fn is_winfsp_installed(&self) -> bool;
}

/// Production Windows probe checking standard WinFsp registry keys and DLL locations.
pub struct SystemWinFspProbe;

impl WinFspProbe for SystemWinFspProbe {
    fn is_winfsp_installed(&self) -> bool {
        #[cfg(windows)]
        {
            use arke_core::wide;
            use windows::Win32::Foundation::ERROR_SUCCESS;
            use windows::Win32::System::Registry::{
                HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, RegOpenKeyExW,
            };
            use windows::core::{Owned, PCWSTR};

            let subkey = wide(r"SOFTWARE\WinFsp");
            for view in [KEY_WOW64_32KEY, KEY_WOW64_64KEY] {
                let mut handle = HKEY::default();
                // SAFETY: subkey is NUL-terminated; read-only existence probe.
                let code = unsafe {
                    RegOpenKeyExW(
                        HKEY_LOCAL_MACHINE,
                        PCWSTR(subkey.as_ptr()),
                        None,
                        KEY_READ | view,
                        &raw mut handle,
                    )
                };
                if code == ERROR_SUCCESS {
                    // SAFETY: RegOpenKeyExW opened a valid handle closed immediately on drop.
                    let _owned = unsafe { Owned::new(handle) };
                    return true;
                }
            }
            for env_var in ["ProgramFiles(x86)", "ProgramFiles"] {
                if let Some(base) = std::env::var_os(env_var).filter(|v| !v.is_empty()) {
                    let bin = PathBuf::from(base).join("WinFsp").join("bin");
                    if bin.join("winfsp-x64.dll").is_file()
                        || bin.join("winfsp-a64.dll").is_file()
                        || bin.join("winfsp-x86.dll").is_file()
                    {
                        return true;
                    }
                }
            }
            false
        }
        #[cfg(not(windows))]
        {
            false
        }
    }
}

/// Outcome of [`graceful_stop_daemon`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopOutcome {
    /// Daemon was running, received `Shutdown`, cleanly unmounted the WinFsp volume and flushed
    /// `Manifest` without touching cloud files or `Trash`, and stopped listening on its IPC pipe.
    Stopped,
    /// No running `arke-syncd` instance was listening on the endpoint.
    NotRunning,
    /// `Shutdown` was sent, but the IPC endpoint did not finish closing before `timeout` elapsed.
    TimedOut,
}

/// Gracefully stops a running `arke-syncd` instance over IPC during an upgrade or uninstall.
///
/// Sending [`crate::proto::Request::Shutdown`] triggers [`crate::daemon::SyncDaemon::shutdown`],
/// which halts the background sync loop, cleanly unmounts the WinFsp volume, and flushes pending
/// `Manifest` changes without deleting any files in the `Drive Channel` or `Trash`.
pub fn graceful_stop_daemon(endpoint: &str, timeout: Duration) -> io::Result<StopOutcome> {
    let deadline = Instant::now() + timeout;
    let connect_budget = timeout.min(Duration::from_secs(2));
    let mut client = match SyncClient::connect_fast(endpoint, connect_budget) {
        Ok(c) => c,
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotConnected
                    | io::ErrorKind::NotFound
                    | io::ErrorKind::ConnectionRefused
            ) =>
        {
            return Ok(StopOutcome::NotRunning);
        }
        Err(err) if err.kind() == io::ErrorKind::TimedOut => return Ok(StopOutcome::TimedOut),
        Err(err) => return Err(err),
    };

    // Ignore BrokenPipe/UnexpectedEof if the daemon exits right after acking Shutdown.
    if let Err(err) = client.shutdown()
        && !matches!(
            err.kind(),
            io::ErrorKind::BrokenPipe
                | io::ErrorKind::UnexpectedEof
                | io::ErrorKind::ConnectionReset
        )
    {
        return Err(err);
    }
    drop(client);

    // Wait until the IPC pipe/socket actually disappears so installer/uninstaller file removal
    // never races with a still-exiting daemon or mounted WinFsp volume.
    while Instant::now() < deadline {
        match SyncClient::connect_fast(endpoint, Duration::from_millis(80)) {
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotConnected
                        | io::ErrorKind::NotFound
                        | io::ErrorKind::ConnectionRefused
                ) =>
            {
                return Ok(if wait_for_instance_exit(deadline) {
                    StopOutcome::Stopped
                } else {
                    StopOutcome::TimedOut
                });
            }
            Err(_) | Ok(_) => std::thread::sleep(Duration::from_millis(40)),
        }
    }
    Ok(StopOutcome::TimedOut)
}

/// Waits until the previous `arke-syncd` process has released its single-instance mutex (it
/// drops it last, right before exiting), so Setup never replaces `arke-syncd.exe`, deletes TDLib
/// or SQLite data, or starts a new daemon while the old one is still winding down.
#[cfg(windows)]
fn wait_for_instance_exit(deadline: Instant) -> bool {
    use crate::sec::{DEFAULT_INSTANCE_MUTEX, InstanceGuard};
    while Instant::now() < deadline {
        if InstanceGuard::acquire(DEFAULT_INSTANCE_MUTEX).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

#[cfg(not(windows))]
fn wait_for_instance_exit(_deadline: Instant) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persists_and_loads_preferred_drive_letter_with_settings_fallback() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let account_dir = dir.path().join("account");
        let settings_path = dir.path().join("settings.json");

        // Neither file exists -> automatic selection (None).
        assert_eq!(
            load_configured_drive_letter(&account_dir, Some(&settings_path)),
            None
        );

        // Falls back to `arc_drive_letter` in settings.json when daemon_config.json is absent.
        fs::write(&settings_path, br#"{"arc_drive_letter": "g"}"#)?;
        assert_eq!(
            load_configured_drive_letter(&account_dir, Some(&settings_path)),
            Some('G')
        );

        // System drive 'C' and multi-character values like "auto" are always rejected.
        fs::write(&settings_path, br#"{"arc_drive_letter": "C"}"#)?;
        assert_eq!(
            load_configured_drive_letter(&account_dir, Some(&settings_path)),
            None
        );
        fs::write(&settings_path, br#"{"arc_drive_letter": "auto"}"#)?;
        assert_eq!(
            load_configured_drive_letter(&account_dir, Some(&settings_path)),
            None
        );

        // Settings is authoritative while readable (a missed live push never leaves a stale
        // daemon_config.json winning); absent key means automatic selection.
        fs::write(&settings_path, br#"{"arc_drive_letter": "G"}"#)?;
        save_configured_drive_letter(&account_dir, Some('Z'))?;
        assert_eq!(
            load_configured_drive_letter(&account_dir, Some(&settings_path)),
            Some('G')
        );
        fs::write(&settings_path, br#"{"theme": "dark"}"#)?;
        assert_eq!(
            load_configured_drive_letter(&account_dir, Some(&settings_path)),
            None
        );

        // Without a readable settings file the persisted daemon_config.json applies.
        let missing_settings = dir.path().join("missing.json");
        assert_eq!(
            load_configured_drive_letter(&account_dir, Some(&missing_settings)),
            Some('Z')
        );

        // Saving None explicitly switches back to automatic free-letter selection, and no
        // temp files are left behind.
        save_configured_drive_letter(&account_dir, None)?;
        assert_eq!(
            load_configured_drive_letter(&account_dir, Some(&missing_settings)),
            None
        );
        let leftovers = fs::read_dir(&account_dir)?
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        assert_eq!(leftovers, 0);
        Ok(())
    }

    #[test]
    fn startup_registration_validates_exe_and_round_trips_cleanly() -> Result<(), StartupError> {
        let reg = InMemoryStartupRegistry::new();
        assert!(!is_startup_registered(&reg)?);

        #[cfg(windows)]
        let valid_exe = PathBuf::from(r"C:\Program Files\ARC Drive\arke-syncd.exe");
        #[cfg(not(windows))]
        let valid_exe = PathBuf::from("/opt/arc-drive/arke-syncd.exe");

        let cmd = install_startup_registration(&reg, &valid_exe)?;
        assert!(cmd.ends_with("\" run"));
        assert!(is_startup_registered(&reg)?);
        assert_eq!(reg.read_run_value()?, Some(cmd));

        remove_startup_registration(&reg)?;
        remove_startup_registration(&reg)?;
        assert!(!is_startup_registered(&reg)?);

        // Rejects relative paths, non-.exe paths, and embedded quotes.
        for bad in [
            r"relative\arke-syncd.exe",
            r"C:\Program Files\ARC Drive\arke-syncd.dll",
            r#"C:\Program Files\ARC "Drive"\arke-syncd.exe"#,
        ] {
            assert!(matches!(
                install_startup_registration(&reg, Path::new(bad)),
                Err(StartupError::InvalidExePath(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn graceful_stop_daemon_returns_not_running_when_stopped() -> io::Result<()> {
        #[cfg(windows)]
        let ep = format!(
            r"\\.\pipe\arke-syncd-lifecycle-missing-{}",
            std::process::id()
        );
        #[cfg(not(windows))]
        let ep = tempfile::tempdir()?
            .path()
            .join("missing.sock")
            .display()
            .to_string();

        let outcome = graceful_stop_daemon(&ep, Duration::from_millis(500))?;
        assert_eq!(outcome, StopOutcome::NotRunning);
        Ok(())
    }
}
