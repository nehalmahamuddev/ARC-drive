//! Live ARC Drive runtime bridge connecting `crates/app` to [`arke_remote::tg::TelegramDrive`].
//!
//! Owns:
//! - Non-blocking startup verification of Telegram authentication and TDLib runtime availability
//!   (`tdjson.dll` / `libtdjson.so`), including verified on-demand provisioning for portable
//!   single-file executables (per ADR-0004).
//! - Reactive [`TgSessionStore`] GPUI entity observed by workspaces and sidebars so sign-in,
//!   sign-out, auto-login, and remote session revocation update every window immediately.
//! - [`LiveTgAuthBridge`], the concrete [`TgAuthBridge`] implementation driving Phone OTP -> 2FA
//!   and QR authentication, Drive Channel hydration, `pending_upload_count`, and
//!   `log_out_and_wipe` (with automatic clean client re-initialization for immediate re-sign-in).
//! - [`TgWorkerHandle`], the background worker thread that monitors live session validity, drains
//!   the durable SQLite `Upload Queue` (`process_upload_queue_once`), runs throttled `Manifest`
//!   commits (`maybe_flush_manifest`), and flushes pending `Manifest` changes on graceful app exit.

use std::fmt::Write as _;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use arke_remote::tg::{QueueStepOutcome, TelegramDrive, TelegramDriveConfig};
use arke_remote::tg_ffi::{AuthState, TDJSON_LIB_NAME, TdLibSearchConfig, UserProfile};
use arke_remote::tg_store::DriveStore;
use arke_remote::{RemoteError, Remotes};
use gpui::{App, AppContext as _, Context, Entity, Global};
use parking_lot::Mutex;
use sha2::{Digest as _, Sha256};

use crate::syncd_bridge::SyncDaemonBridge;
use crate::tg_auth::{TgAuthBridge, TgAuthError, TgAuthState};

/// Canonical root URL for the user's ARC Drive (`Drive Channel`).
pub(crate) const TG_DRIVE_ROOT: &str = "tg://drive";

/// Canonical virtual `/Inbox` URL for unmanaged files posted directly to the `Drive Channel`.
pub(crate) const TG_INBOX_PATH: &str = "tg://drive/Inbox";

/// Canonical virtual `/.trash` URL inside the `Manifest`.
pub(crate) const TG_TRASH_PATH: &str = "tg://drive/.trash";

/// Periodic interval for background `Upload Queue` retry, auth health check, and throttled
/// `Manifest` flushing.
const DEFAULT_WORKER_TICK: Duration = Duration::from_secs(5);

/// Maximum time app exit waits for a final `Manifest` flush so quitting never hangs.
const SHUTDOWN_FLUSH_TIMEOUT: Duration = Duration::from_secs(3);

/// Short poll window used by [`TgAuthBridge::poll_qr_status`] off the UI thread.
const QR_POLL_TIMEOUT_SECS: f64 = 0.25;

/// Short non-blocking poll window used by the background worker to notice remote session logout.
const WORKER_AUTH_POLL_SECS: f64 = 0.02;

/// Marker file written inside `account_dir` only after TDLib confirms `AuthState::Ready`.
///
/// Prevents an empty `metadata.db` created by an unsigned run from ever masquerading as an
/// authenticated session or valid offline cache.
const SESSION_MARKER_FILE: &str = ".session_verified";

/// Pinned prebuilt TDLib distribution metadata used to provision `tdjson.dll` / `libtdjson.so`
/// automatically for standalone portable binaries.
#[derive(Clone, Copy)]
struct PrebuiltTdlibSpec {
    url: &'static str,
    tarball_sha256: &'static str,
    member_path: &'static str,
    library_sha256: &'static str,
}

#[cfg(all(windows, target_arch = "x86_64"))]
const PREBUILT_TDLIB: Option<PrebuiltTdlibSpec> = Some(PrebuiltTdlibSpec {
    url: "https://registry.npmjs.org/@prebuilt-tdlib/win32-x64/-/win32-x64-0.1008072.0.tgz",
    tarball_sha256: "02d75e746ccf126f1c942472bd5279b5f9aeae77e6666623131f6afce22024f8",
    member_path: "package/tdjson.dll",
    library_sha256: "32a08a95422315259654ef8857c2cebc419d8afa3795af105c84dcf778bf2501",
});

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const PREBUILT_TDLIB: Option<PrebuiltTdlibSpec> = Some(PrebuiltTdlibSpec {
    url: "https://registry.npmjs.org/@prebuilt-tdlib/linux-x64-glibc/-/linux-x64-glibc-0.1008072.0.tgz",
    tarball_sha256: "78da56a1ce83b61f2a10047ad0ed26fcfba5e623e935b6ef4a3a9e6c0c061051",
    member_path: "package/libtdjson.so",
    library_sha256: "235c6eb447a27ef21ccc62446d8993c54f7a01833fe56ecfc25fb7c795b905fc",
});

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const PREBUILT_TDLIB: Option<PrebuiltTdlibSpec> = Some(PrebuiltTdlibSpec {
    url: "https://registry.npmjs.org/@prebuilt-tdlib/linux-arm64-glibc/-/linux-arm64-glibc-0.1008072.0.tgz",
    tarball_sha256: "f33ac093be3f42593aedea4612b82da9ff6458a320612668f95779d04f13f4bb",
    member_path: "package/libtdjson.so",
    library_sha256: "f5ef3715027324c3f9924b79af6e9e55221303b82b0547c92c29852d05a0711f",
});

#[cfg(not(any(
    all(windows, target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
)))]
const PREBUILT_TDLIB: Option<PrebuiltTdlibSpec> = None;

/// Authoritative connection & authentication lifecycle status for ARC Drive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TgSessionStatus {
    /// Startup check is verifying TDLib and any existing Telegram session in the background.
    Checking,
    /// Downloading and verifying the TDLib shared library (`tdjson.dll` / `libtdjson.so`).
    SettingUpEngine,
    /// Authenticated and connected to Telegram (`AuthState::Ready`).
    Connected {
        /// Display label of the signed-in account (`@username`, full name, or phone).
        account_label: String,
    },
    /// Not signed in (first run, signed out locally, or session revoked/expired remotely).
    SignedOut {
        /// `true` when a previously verified session expired or was revoked on another device.
        expired: bool,
    },
    /// TDLib shared library (`tdjson.dll` / `libtdjson.so`) is unavailable and could not be
    /// provisioned yet (for example, offline on first portable launch).
    LibraryMissing {
        /// Diagnostic detail explaining what failed.
        reason: String,
    },
    /// Network is offline while checking Telegram authentication.
    Offline {
        /// `true` when a previously verified local `Metadata Cache` can still be browsed offline.
        has_cached_session: bool,
        /// Optional diagnostic detail.
        reason: Option<String>,
    },
}

impl TgSessionStatus {
    /// Whether the user has an active, verified Telegram session (`Connected`).
    pub(crate) const fn is_connected(&self) -> bool {
        matches!(self, Self::Connected { .. })
    }

    /// Whether `tg://drive` can currently be browsed (live connection or verified offline cache).
    pub(crate) const fn can_browse_drive(&self) -> bool {
        matches!(
            self,
            Self::Connected { .. }
                | Self::Offline {
                    has_cached_session: true,
                    ..
                }
        )
    }

    /// Signed-in account label when connected.
    pub(crate) fn account_label(&self) -> Option<&str> {
        match self {
            Self::Connected { account_label } => Some(account_label.as_str()),
            _ => None,
        }
    }
}

/// Reactive GPUI entity holding the current [`TgSessionStatus`].
///
/// Workspaces and sidebars observe this entity so startup verification, sign-in, sign-out, and
/// remote session revocation update every window without polling on the UI thread.
pub(crate) struct TgSessionStore {
    status: TgSessionStatus,
    revision: u64,
}

impl TgSessionStore {
    const fn new(status: TgSessionStatus) -> Self {
        Self {
            status,
            revision: 0,
        }
    }

    /// Current ARC Drive session status.
    pub(crate) const fn status(&self) -> &TgSessionStatus {
        &self.status
    }

    /// Monotonically increasing revision bumped on every status transition.
    pub(crate) const fn revision(&self) -> u64 {
        self.revision
    }

    fn apply(&mut self, next: TgSessionStatus, cx: &mut Context<Self>) {
        if self.status != next {
            self.status = next;
            self.revision = self.revision.saturating_add(1);
            cx.notify();
        }
    }
}

/// Default per-account directory under ARC Drive's local data directory
/// (`%LOCALAPPDATA%\ARC Drive\arc-drive\default` on Windows, `$XDG_STATE_HOME/arc-drive/arc-drive/default`
/// on Linux, or portable `data/arc-drive/default`).
pub(crate) fn default_account_dir() -> PathBuf {
    crate::paths::local_dir()
        .unwrap_or_else(|| std::env::temp_dir().join("arc-drive"))
        .join("arc-drive")
        .join("default")
}

/// Managed per-user directory where ARC Drive stores auto-provisioned TDLib binaries
/// (`%LOCALAPPDATA%\ARC Drive\tdlib` on Windows, `$XDG_STATE_HOME/arc-drive/tdlib` on Linux,
/// or portable `data/tdlib`).
pub(crate) fn managed_tdlib_dir() -> PathBuf {
    crate::paths::local_dir()
        .unwrap_or_else(|| std::env::temp_dir().join("arc-drive"))
        .join("tdlib")
}

/// Builds the ADR-0004 `tdjson` library search configuration:
/// 1. Explicit `ARC_DRIVE_TDJSON_PATH` / `TDJSON_PATH` override
/// 2. Executable directory (`<exe_dir>/tdjson.dll`)
/// 3. Managed app runtime directory (`<local_dir>/tdlib/tdjson.dll`)
/// 4. Standard installation directories (e.g. `%LOCALAPPDATA%\Programs\ARC Drive`)
/// 5. System `PATH` / `LD_LIBRARY_PATH`
pub(crate) fn tdlib_search_config() -> TdLibSearchConfig {
    let configured = std::env::var_os("ARC_DRIVE_TDJSON_PATH")
        .or_else(|| std::env::var_os("TDJSON_PATH"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);

    let mut extra_dirs = vec![managed_tdlib_dir()];
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            extra_dirs.push(PathBuf::from(local).join("Programs").join("ARC Drive"));
        }
        for var in ["ProgramFiles", "ProgramFiles(x86)"] {
            if let Some(base) = std::env::var_os(var).filter(|v| !v.is_empty()) {
                extra_dirs.push(PathBuf::from(base).join("ARC Drive"));
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        extra_dirs.push(PathBuf::from("/usr/lib/arc-drive"));
        extra_dirs.push(PathBuf::from("/usr/local/lib"));
    }

    TdLibSearchConfig::with_configured_path(configured).with_extra_search_dirs(extra_dirs)
}

/// Checks whether `account_dir` contains a previously verified Telegram session marker alongside a
/// local SQLite `Metadata Cache`.
pub(crate) fn has_verified_offline_cache(account_dir: &Path) -> bool {
    account_dir.join(SESSION_MARKER_FILE).is_file() && account_dir.join("metadata.db").is_file()
}

fn has_session_marker(account_dir: &Path) -> bool {
    account_dir.join(SESSION_MARKER_FILE).is_file()
}

fn write_session_marker(account_dir: &Path, account_label: &str) {
    if let Err(err) = std::fs::create_dir_all(account_dir) {
        log::warn!("ARC Drive: could not create account dir for session marker: {err}");
        return;
    }
    if let Err(err) = std::fs::write(account_dir.join(SESSION_MARKER_FILE), account_label) {
        log::warn!("ARC Drive: could not write verified session marker: {err}");
    }
}

fn clear_session_marker(account_dir: &Path) {
    let path = account_dir.join(SESSION_MARKER_FILE);
    if let Err(err) = std::fs::remove_file(&path)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        log::warn!("ARC Drive: could not remove session marker: {err}");
    }
}

/// Resolves the startup location when no explicit path or restored session was requested.
///
/// When `enable_local_drives` is `false`, opens `tg://drive`; otherwise opens the local user home
/// folder while Telegram auth verification runs in the background.
pub(crate) fn default_startup_location(
    enable_local_drives: bool,
    _has_tg_session_or_cache: bool,
) -> PathBuf {
    if enable_local_drives {
        crate::platform::paths::home()
    } else {
        PathBuf::from(TG_DRIVE_ROOT)
    }
}

/// Formats a user-facing account label from TDLib's [`UserProfile`].
fn format_account_label(profile: Option<&UserProfile>) -> String {
    let Some(profile) = profile else {
        return "Telegram".to_owned();
    };
    if let Some(username) = profile.username.as_deref().filter(|s| !s.is_empty()) {
        return format!("@{username}");
    }
    let full = format!("{} {}", profile.first_name.trim(), profile.last_name.trim())
        .trim()
        .to_owned();
    if !full.is_empty() {
        return full;
    }
    if let Some(phone) = profile.phone_number.as_deref().filter(|s| !s.is_empty()) {
        return phone.to_owned();
    }
    "Telegram".to_owned()
}

/// Maps a [`RemoteError`] from [`TelegramDrive`] into a UI-ready [`TgAuthError`].
fn map_remote_error(err: RemoteError) -> TgAuthError {
    match err {
        RemoteError::Unreachable(msg) | RemoteError::NoSuchHost(msg) => TgAuthError::Offline(msg),
        RemoteError::Timeout | RemoteError::Lost => TgAuthError::Offline(err.to_string()),
        RemoteError::LoginFailed => TgAuthError::InvalidInput(err.to_string()),
        RemoteError::Server(msg) => {
            if let Some(secs) = parse_flood_wait_secs(&msg) {
                TgAuthError::RateLimited {
                    message: msg,
                    retry_after_secs: secs,
                }
            } else if is_invalid_input_error(&msg) {
                TgAuthError::InvalidInput(msg)
            } else {
                TgAuthError::Backend(msg)
            }
        }
        other => TgAuthError::Backend(other.to_string()),
    }
}

fn parse_flood_wait_secs(message: &str) -> Option<u32> {
    let upper = message.to_ascii_uppercase();
    if let Some(at) = upper.find("FLOOD_WAIT_") {
        let digits: String = upper[at + "FLOOD_WAIT_".len()..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        if let Ok(secs) = digits.parse::<u32>() {
            return Some(secs.max(1));
        }
    }
    if let Some(at) = upper.find("RETRY AFTER ") {
        let digits: String = upper[at + "RETRY AFTER ".len()..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        if let Ok(secs) = digits.parse::<u32>() {
            return Some(secs.max(1));
        }
    }
    None
}

fn is_invalid_input_error(message: &str) -> bool {
    let upper = message.to_ascii_uppercase();
    upper.contains("PHONE_NUMBER_INVALID")
        || upper.contains("PHONE_CODE_INVALID")
        || upper.contains("PHONE_CODE_EXPIRED")
        || upper.contains("PHONE_CODE_EMPTY")
        || upper.contains("PASSWORD_HASH_INVALID")
}

fn is_tdlib_lock_error(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("can't lock file") || lower.contains("td.binlog")
}

/// Initializes TDLib (or refreshes auth state), retrying briefly when `td.binlog` is transiently
/// locked by an exiting prior instance (e.g. immediately after an auto-update restart).
fn init_or_refresh_with_lock_retry(drive: &TelegramDrive) -> arke_remote::RemoteResult<AuthState> {
    const MAX_LOCK_ATTEMPTS: usize = 6;
    const LOCK_RETRY_DELAY: Duration = Duration::from_millis(350);

    for attempt in 0..MAX_LOCK_ATTEMPTS {
        let res = if drive.auth_state() == AuthState::WaitTdlibParameters {
            drive.init_tdlib()
        } else {
            drive.refresh_auth_state()
        };
        match res {
            Err(err)
                if attempt + 1 < MAX_LOCK_ATTEMPTS && is_tdlib_lock_error(&err.to_string()) =>
            {
                log::info!(
                    "ARC Drive: TDLib database locked (attempt {}/{}), retrying shortly",
                    attempt + 1,
                    MAX_LOCK_ATTEMPTS
                );
                std::thread::sleep(LOCK_RETRY_DELAY);
            }
            other => return other,
        }
    }
    unreachable!("loop returns on final attempt")
}

fn sha256_hex_reader<R: std::io::Read>(reader: &mut R) -> std::io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let read = reader.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    let mut out = String::with_capacity(64);
    for byte in hasher.finalize() {
        let _ = write!(out, "{byte:02x}");
    }
    Ok(out)
}

fn sha256_hex_file(path: &Path) -> std::io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    sha256_hex_reader(&mut file)
}

/// Downloads and SHA-256-verifies the pinned prebuilt TDLib shared library into `target_dir`.
///
/// Used automatically when running a standalone portable executable without `tdjson.dll` beside it.
fn provision_tdlib_library(target_dir: &Path) -> Result<PathBuf, String> {
    let Some(spec) = PREBUILT_TDLIB else {
        return Err(format!(
            "Automatic TDLib download is not available for this platform/architecture. Place {TDJSON_LIB_NAME} next to the executable or set ARC_DRIVE_TDJSON_PATH."
        ));
    };

    std::fs::create_dir_all(target_dir).map_err(|err| {
        format!(
            "Could not create TDLib directory {}: {err}",
            target_dir.display()
        )
    })?;

    let final_lib = target_dir.join(TDJSON_LIB_NAME);
    if final_lib.is_file()
        && sha256_hex_file(&final_lib)
            .is_ok_and(|hash| hash.eq_ignore_ascii_case(spec.library_sha256))
    {
        return Ok(final_lib);
    }

    let tgz_part = target_dir.join("tdlib-download.tgz.part");
    let lib_part = target_dir.join(format!("{TDJSON_LIB_NAME}.part"));
    let _ = std::fs::remove_file(&lib_part);

    {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .read(true)
            .open(&tgz_part)
            .map_err(|err| format!("Could not open temporary TDLib archive: {err}"))?;
        let download_res =
            crate::platform::http::get_resumed_via(spec.url, &mut file, &mut |_, _| true, None);
        if let Err(err) = download_res {
            return Err(format!("Could not download Telegram engine (TDLib): {err}"));
        }
    }

    let tgz_hash = sha256_hex_file(&tgz_part)
        .map_err(|err| format!("Could not hash downloaded TDLib archive: {err}"))?;
    if !tgz_hash.eq_ignore_ascii_case(spec.tarball_sha256) {
        let _ = std::fs::remove_file(&tgz_part);
        return Err(
            "Downloaded TDLib archive failed SHA-256 integrity verification; retry download."
                .to_owned(),
        );
    }

    extract_verified_tdlib(&tgz_part, &lib_part, spec)?;
    let _ = std::fs::remove_file(&tgz_part);

    let _ = std::fs::remove_file(&final_lib);
    std::fs::rename(&lib_part, &final_lib).map_err(|err| {
        let _ = std::fs::remove_file(&lib_part);
        format!("Could not install {TDJSON_LIB_NAME}: {err}")
    })?;

    log::info!(
        "ARC Drive: provisioned verified TDLib runtime at {}",
        final_lib.display()
    );
    Ok(final_lib)
}

fn extract_verified_tdlib(
    tgz_path: &Path,
    dest_part: &Path,
    spec: PrebuiltTdlibSpec,
) -> Result<(), String> {
    let file = std::fs::File::open(tgz_path)
        .map_err(|err| format!("Could not read downloaded TDLib archive: {err}"))?;
    let gz = flate2::read::GzDecoder::new(file);
    let mut archive = tar::Archive::new(gz);
    let entries = archive
        .entries()
        .map_err(|err| format!("Could not read TDLib archive entries: {err}"))?;

    for entry_res in entries {
        let mut entry =
            entry_res.map_err(|err| format!("Corrupt entry in TDLib archive: {err}"))?;
        let entry_path = entry
            .path()
            .map_err(|err| format!("Invalid path in TDLib archive: {err}"))?;
        let normalized = entry_path.to_string_lossy().replace('\\', "/");
        if normalized != spec.member_path {
            continue;
        }

        let mut out = std::fs::File::create(dest_part)
            .map_err(|err| format!("Could not create {TDJSON_LIB_NAME}: {err}"))?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = entry
                .read(&mut buf)
                .map_err(|err| format!("Failed extracting {TDJSON_LIB_NAME}: {err}"))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            std::io::Write::write_all(&mut out, &buf[..n])
                .map_err(|err| format!("Failed writing {TDJSON_LIB_NAME}: {err}"))?;
        }
        drop(out);

        let mut actual_hex = String::with_capacity(64);
        for byte in hasher.finalize() {
            let _ = write!(actual_hex, "{byte:02x}");
        }
        if !actual_hex.eq_ignore_ascii_case(spec.library_sha256) {
            let _ = std::fs::remove_file(dest_part);
            return Err(format!(
                "Extracted {TDJSON_LIB_NAME} failed SHA-256 verification."
            ));
        }
        return Ok(());
    }

    Err(format!(
        "Expected {} was not found inside downloaded TDLib archive.",
        spec.member_path
    ))
}

struct CoordinatorInner {
    drive: Option<Arc<TelegramDrive>>,
    worker: Option<TgWorkerHandle>,
    status: TgSessionStatus,
    init_error: Option<String>,
    last_phone: Option<String>,
    /// True once a live `TelegramDrive` was created dynamically (allowing hot-reload and clean
    /// recreation after logout). False for injected mock drives in unit tests.
    dynamic_factory: bool,
}

/// Shared, thread-safe ARC Drive lifecycle coordinator backing both [`TgRuntime`] and
/// [`LiveTgAuthBridge`].
///
/// Manages TDLib loading, on-demand engine provisioning, non-blocking startup auth verification,
/// automatic session-revocation detection, clean logout/wipe (even without TDLib loaded), and
/// hot recreation of the TDLib client so re-sign-in works immediately without an app restart.
pub(crate) struct TgCoordinator {
    remotes: Option<Arc<Remotes>>,
    account_dir: PathBuf,
    search_config: TdLibSearchConfig,
    status_tx: Option<flume::Sender<TgSessionStatus>>,
    provision_lock: Mutex<()>,
    inner: Mutex<CoordinatorInner>,
}

impl TgCoordinator {
    fn new_live(
        remotes: Arc<Remotes>,
        account_dir: PathBuf,
        search_config: TdLibSearchConfig,
        status_tx: flume::Sender<TgSessionStatus>,
    ) -> Arc<Self> {
        Arc::new(Self {
            remotes: Some(remotes),
            account_dir,
            search_config,
            status_tx: Some(status_tx),
            provision_lock: Mutex::new(()),
            inner: Mutex::new(CoordinatorInner {
                drive: None,
                worker: None,
                status: TgSessionStatus::Checking,
                init_error: None,
                last_phone: None,
                dynamic_factory: true,
            }),
        })
    }

    #[cfg(test)]
    fn from_injected_drive(drive: Arc<TelegramDrive>, remotes: Option<Arc<Remotes>>) -> Arc<Self> {
        let account_dir = drive.account_dir().to_path_buf();
        let status = if drive.auth_state() == AuthState::Ready {
            TgSessionStatus::Connected {
                account_label: format_account_label(drive.user_profile().as_ref()),
            }
        } else {
            TgSessionStatus::SignedOut { expired: false }
        };
        Arc::new(Self {
            remotes,
            account_dir,
            search_config: TdLibSearchConfig::default(),
            status_tx: None,
            provision_lock: Mutex::new(()),
            inner: Mutex::new(CoordinatorInner {
                drive: Some(drive),
                worker: None,
                status,
                init_error: None,
                last_phone: None,
                dynamic_factory: false,
            }),
        })
    }

    #[cfg(test)]
    fn unavailable(reason: impl Into<String>, account_dir: PathBuf) -> Arc<Self> {
        let reason = reason.into();
        Arc::new(Self {
            remotes: None,
            account_dir,
            search_config: TdLibSearchConfig::default(),
            status_tx: None,
            provision_lock: Mutex::new(()),
            inner: Mutex::new(CoordinatorInner {
                drive: None,
                worker: None,
                status: TgSessionStatus::LibraryMissing {
                    reason: reason.clone(),
                },
                init_error: Some(reason),
                last_phone: None,
                dynamic_factory: false,
            }),
        })
    }

    fn drive(&self) -> Option<Arc<TelegramDrive>> {
        self.inner.lock().drive.as_ref().map(Arc::clone)
    }

    fn is_dynamic_factory(&self) -> bool {
        self.inner.lock().dynamic_factory
    }

    /// Closes any existing TDLib client instance and allocates a fresh [`TelegramDrive`] so
    /// subsequent sign-in attempts (phone or QR) start cleanly from `WaitTdlibParameters`.
    fn recreate_fresh_drive(self: &Arc<Self>) -> Result<Arc<TelegramDrive>, TgAuthError> {
        let old_drive = {
            let mut guard = self.inner.lock();
            if !guard.dynamic_factory {
                return guard.drive.as_ref().map(Arc::clone).ok_or_else(|| {
                    TgAuthError::Backend("Telegram Drive backend is unavailable".to_owned())
                });
            }
            guard.last_phone = None;
            guard.drive.take()
        };

        if let Some(old) = old_drive {
            if !old.is_remote_proxy() {
                let state = old.auth_state();
                if !matches!(state, AuthState::Closed | AuthState::WaitTdlibParameters)
                    && let Some(client) = old.client()
                {
                    if !matches!(state, AuthState::LoggingOut | AuthState::Closing) {
                        let _ = client.close();
                    }
                    let _ = client.wait_until_closed(Duration::from_secs(3));
                }
            }
            drop(old);
        }

        let fresh = self
            .open_drive(
                &self.search_config,
                TelegramDriveConfig::new(&self.account_dir),
            )
            .map_err(|err| TgAuthError::Backend(err.to_string()))?;
        let fresh = Arc::new(fresh);
        let mut guard = self.inner.lock();
        guard.drive = Some(Arc::clone(&fresh));
        guard.init_error = None;
        drop(guard);
        Ok(fresh)
    }

    fn status(&self) -> TgSessionStatus {
        self.inner.lock().status.clone()
    }

    fn set_status(&self, next: TgSessionStatus) {
        let changed = {
            let mut guard = self.inner.lock();
            if guard.status == next {
                false
            } else {
                guard.status = next.clone();
                true
            }
        };
        if changed && let Some(tx) = &self.status_tx {
            let _ = tx.send(next);
        }
    }

    fn wake_worker(&self) {
        if let Some(worker) = self.inner.lock().worker.as_ref() {
            worker.wake();
        }
    }

    fn set_sync_paused(&self, paused: bool) {
        if let Some(worker) = self.inner.lock().worker.as_ref() {
            worker.set_paused(paused);
        }
    }

    fn shutdown(&self) {
        let worker = self.inner.lock().worker.take();
        if let Some(worker) = worker {
            worker.flush_and_stop(SHUTDOWN_FLUSH_TIMEOUT);
        }
    }

    fn has_offline_cache(&self) -> bool {
        has_verified_offline_cache(&self.account_dir)
    }

    /// Loads `TelegramDrive` dynamically if not already loaded. When `allow_auto_download` is
    /// `true` and `tdjson.dll` / `libtdjson.so` cannot be found on disk, automatically downloads
    /// and verifies the pinned prebuilt library into [`managed_tdlib_dir`] and retries loading.
    fn open_drive(
        &self,
        search: &TdLibSearchConfig,
        config: TelegramDriveConfig,
    ) -> arke_remote::RemoteResult<TelegramDrive> {
        use arke_remote::tg::TelegramDriveRemote as _;
        if self.status_tx.is_some() && crate::syncd_bridge::ensure_syncd_running() {
            let proxy = Arc::new(crate::syncd_bridge::DaemonTelegramProxy::default());
            if proxy.remote_state().is_err() {
                let tdlib_dir = search
                    .configured_path
                    .as_deref()
                    .or_else(|| search.extra_search_dirs.first().map(PathBuf::as_path));
                proxy.reload_tdlib(tdlib_dir)?;
            }
            return TelegramDrive::with_remote_proxy(proxy, config);
        }
        TelegramDrive::from_dynamic(search, config)
    }

    fn ensure_drive_loaded(
        self: &Arc<Self>,
        allow_auto_download: bool,
    ) -> Result<Arc<TelegramDrive>, String> {
        if let Some(existing) = self.drive() {
            return Ok(existing);
        }
        let dynamic_factory = self.inner.lock().dynamic_factory;
        if !dynamic_factory {
            let reason = self
                .inner
                .lock()
                .init_error
                .clone()
                .unwrap_or_else(|| "Telegram Drive backend is unavailable".to_owned());
            return Err(reason);
        }

        let _provision_guard = self.provision_lock.lock();
        if let Some(existing) = self.drive() {
            return Ok(existing);
        }

        let config = TelegramDriveConfig::new(&self.account_dir);
        match self.open_drive(&self.search_config, config.clone()) {
            Ok(drive) => {
                let drive = Arc::new(drive);
                let mut guard = self.inner.lock();
                guard.drive = Some(Arc::clone(&drive));
                guard.init_error = None;
                drop(guard);
                Ok(drive)
            }
            Err(first_err) => {
                let first_reason = first_err.to_string();
                if !allow_auto_download {
                    self.inner.lock().init_error = Some(first_reason.clone());
                    return Err(first_reason);
                }

                log::info!(
                    "ARC Drive: TDLib not found locally ({first_reason}); attempting automatic verified download"
                );
                self.set_status(TgSessionStatus::SettingUpEngine);

                let target_dir = managed_tdlib_dir();
                match provision_tdlib_library(&target_dir) {
                    Ok(lib_path) => {
                        let mut search = self.search_config.clone();
                        if !search.extra_search_dirs.contains(&target_dir) {
                            search.extra_search_dirs.insert(0, target_dir);
                        }
                        match self.open_drive(&search, config) {
                            Ok(drive) => {
                                let drive = Arc::new(drive);
                                let mut guard = self.inner.lock();
                                guard.drive = Some(Arc::clone(&drive));
                                guard.init_error = None;
                                drop(guard);
                                Ok(drive)
                            }
                            Err(load_err) => {
                                let msg = format!(
                                    "Downloaded {} to {} but failed to load it: {load_err}",
                                    TDJSON_LIB_NAME,
                                    lib_path.display()
                                );
                                log::warn!("ARC Drive: {msg}");
                                self.inner.lock().init_error = Some(msg.clone());
                                Err(msg)
                            }
                        }
                    }
                    Err(dl_err) => {
                        log::warn!("ARC Drive: automatic TDLib setup failed: {dl_err}");
                        self.inner.lock().init_error = Some(dl_err.clone());
                        Err(dl_err)
                    }
                }
            }
        }
    }

    /// Runs the full startup verification flow on a background thread:
    /// 1. Ensures `tdjson.dll` / `libtdjson.so` is loaded (provisioning it automatically if needed).
    /// 2. Initializes TDLib parameters (`setTdlibParameters`) and queries `getAuthorizationState`.
    /// 3. If `Ready`, attaches to `Remotes`, starts the background worker & sync, and transitions
    ///    silently to [`TgSessionStatus::Connected`].
    /// 4. If not signed in (or session revoked/expired), clears any stale verified marker and
    ///    transitions to [`TgSessionStatus::SignedOut`] so the UI prompts sign-in cleanly.
    pub(crate) fn verify_startup(self: &Arc<Self>, allow_auto_download: bool) -> TgSessionStatus {
        let drive = match self.ensure_drive_loaded(allow_auto_download) {
            Ok(drive) => drive,
            Err(reason) => {
                let status = TgSessionStatus::LibraryMissing { reason };
                self.set_status(status.clone());
                return status;
            }
        };

        let had_marker = has_session_marker(&self.account_dir);
        let init_result = init_or_refresh_with_lock_retry(&drive);

        match init_result {
            Ok(AuthState::Ready) => {
                let label = self.activate_connected_session(&drive, true);
                let status = TgSessionStatus::Connected {
                    account_label: label,
                };
                self.set_status(status.clone());
                status
            }
            Ok(AuthState::LoggingOut | AuthState::Closing | AuthState::Closed) => {
                self.deactivate_signed_out(had_marker, true);
                self.status()
            }
            Ok(
                AuthState::WaitPhoneNumber
                | AuthState::WaitRegistration
                | AuthState::WaitCode { .. }
                | AuthState::WaitPassword { .. }
                | AuthState::WaitOtherDeviceConfirmation { .. }
                | AuthState::WaitTdlibParameters
                | AuthState::Unknown(_),
            ) => {
                self.deactivate_signed_out(had_marker, false);
                self.status()
            }
            Err(RemoteError::Unreachable(reason) | RemoteError::NoSuchHost(reason)) => {
                self.enter_offline_state(Some(reason), &drive)
            }
            Err(err @ (RemoteError::Timeout | RemoteError::Lost)) => {
                self.enter_offline_state(Some(err.to_string()), &drive)
            }
            Err(err) => {
                log::warn!("ARC Drive startup auth verification failed: {err}");
                self.enter_offline_state(Some(err.to_string()), &drive)
            }
        }
    }

    fn enter_offline_state(
        self: &Arc<Self>,
        reason: Option<String>,
        drive: &Arc<TelegramDrive>,
    ) -> TgSessionStatus {
        let has_cached = self.has_offline_cache();
        if has_cached {
            drive.set_online(false);
            if let Some(remotes) = &self.remotes {
                remotes.set_telegram(Some(Arc::clone(drive)));
            }
        } else if let Some(remotes) = &self.remotes {
            remotes.set_telegram(None);
        }
        let status = TgSessionStatus::Offline {
            has_cached_session: has_cached,
            reason,
        };
        self.set_status(status.clone());
        status
    }

    /// Activates an authenticated `AuthState::Ready` session: persists the verified session
    /// marker, attaches `drive` to `Remotes`, starts the background worker (with session-loss
    /// observer), and optionally kicks off an async initial `drive.sync()`.
    fn activate_connected_session(
        self: &Arc<Self>,
        drive: &Arc<TelegramDrive>,
        spawn_background_sync: bool,
    ) -> String {
        drive.set_online(true);
        let profile = drive.user_profile();
        let account_label = format_account_label(profile.as_ref());
        write_session_marker(&self.account_dir, &account_label);

        if let Some(remotes) = &self.remotes {
            remotes.set_telegram(Some(Arc::clone(drive)));
        }

        // Start the in-app background worker only in standalone mode (when `arke-syncd` is not
        // active); when proxying to `arke-syncd`, the daemon owns upload draining and manifest
        // commits so the two processes never race.
        if self.status_tx.is_some() && !drive.is_remote_proxy() {
            let mut guard = self.inner.lock();
            if guard.worker.is_none() {
                let weak = Arc::downgrade(self);
                let worker = TgWorkerHandle::start_with_observer(
                    Arc::clone(drive),
                    DEFAULT_WORKER_TICK,
                    Arc::new(move || {
                        if let Some(coord) = weak.upgrade() {
                            coord.handle_remote_session_revoked();
                        }
                    }),
                );
                guard.worker = Some(worker);
            }
        }

        if spawn_background_sync && drive.is_online() && drive.drive_channel().is_none() {
            let sync_drive = Arc::clone(drive);
            crate::explorer::spawn_thread("tg-drive-initial-sync", move || {
                if let Err(err) = sync_drive.sync() {
                    log::warn!("ARC Drive initial background sync deferred: {err}");
                } else {
                    crate::remote_shell::changed_elsewhere(PathBuf::from(TG_DRIVE_ROOT));
                }
            });
        }

        account_label
    }

    fn deactivate_signed_out(self: &Arc<Self>, expired: bool, recreate_drive: bool) {
        clear_session_marker(&self.account_dir);
        if let Some(remotes) = &self.remotes {
            remotes.set_telegram(None);
        }
        let old_worker = self.inner.lock().worker.take();
        if let Some(worker) = old_worker {
            worker.flush_and_stop(Duration::from_secs(1));
        }
        if recreate_drive && self.inner.lock().dynamic_factory {
            let old_drive = self.inner.lock().drive.take();
            drop(old_drive);
            if let Ok(fresh) = self.open_drive(
                &self.search_config,
                TelegramDriveConfig::new(&self.account_dir),
            ) {
                self.inner.lock().drive = Some(Arc::new(fresh));
            }
        }
        self.set_status(TgSessionStatus::SignedOut { expired });
    }

    /// Invoked from the background worker when TDLib reports that an active `Ready` session was
    /// revoked or signed out on another Telegram device.
    fn handle_remote_session_revoked(self: &Arc<Self>) {
        log::warn!("ARC Drive: Telegram session ended remotely; prompting sign-in");
        clear_session_marker(&self.account_dir);
        if let Some(remotes) = &self.remotes {
            remotes.set_telegram(None);
        }
        let mut guard = self.inner.lock();
        // The worker thread calling us is about to exit on its own; drop our handle without
        // blocking on our own thread.
        guard.worker = None;
        guard.last_phone = None;
        let should_recreate = guard.dynamic_factory;
        if should_recreate {
            guard.drive = None;
        }
        drop(guard);

        if should_recreate
            && let Ok(fresh) = self.open_drive(
                &self.search_config,
                TelegramDriveConfig::new(&self.account_dir),
            )
        {
            self.inner.lock().drive = Some(Arc::new(fresh));
        }

        self.set_status(TgSessionStatus::SignedOut { expired: true });
    }

    /// Signs out of Telegram (when TDLib is available), wipes all local per-account caches and
    /// session files, and recreates a clean TDLib client so the user can immediately sign back in
    /// without restarting the application.
    ///
    /// Works even when `tdjson.dll` is missing so stale local caches can always be cleared.
    fn log_out_and_wipe(self: &Arc<Self>) -> Result<(), TgAuthError> {
        let worker = self.inner.lock().worker.take();
        if let Some(worker) = worker {
            worker.flush_and_stop(Duration::from_secs(2));
        }
        if let Some(remotes) = &self.remotes {
            remotes.set_telegram(None);
        }

        let (drive, dynamic_factory) = {
            let mut guard = self.inner.lock();
            guard.last_phone = None;
            let drive = if guard.dynamic_factory {
                guard.drive.take()
            } else {
                guard.drive.as_ref().map(Arc::clone)
            };
            (drive, guard.dynamic_factory)
        };

        let wipe_result = match drive {
            Some(drive) => {
                let res = drive.logout(true);
                drop(drive);
                if let Err(err) = res {
                    log::warn!("ARC Drive logout fallback wipe after error: {err}");
                    DriveStore::wipe_account_dir(&self.account_dir)
                        .map_err(|wipe_err| TgAuthError::Backend(wipe_err.to_string()))?;
                }
                Ok(())
            }
            None => DriveStore::wipe_account_dir(&self.account_dir)
                .map_err(|err| TgAuthError::Backend(err.to_string())),
        };
        wipe_result?;
        clear_session_marker(&self.account_dir);

        // Recreate a clean TDLib client when running dynamically so the user can immediately sign
        // in again without restarting ARC Drive (TDLib closes a client instance after `logOut`).
        if dynamic_factory {
            match self.open_drive(
                &self.search_config,
                TelegramDriveConfig::new(&self.account_dir),
            ) {
                Ok(fresh) => {
                    let mut guard = self.inner.lock();
                    guard.drive = Some(Arc::new(fresh));
                    guard.init_error = None;
                }
                Err(err) => {
                    let reason = err.to_string();
                    let mut guard = self.inner.lock();
                    guard.init_error = Some(reason.clone());
                    drop(guard);
                    self.set_status(TgSessionStatus::LibraryMissing { reason });
                    return Ok(());
                }
            }
        }

        self.set_status(TgSessionStatus::SignedOut { expired: false });
        Ok(())
    }
}

/// Real [`TgAuthBridge`] implementation backed by [`Arc<TgCoordinator>`].
pub(crate) struct LiveTgAuthBridge {
    coordinator: Arc<TgCoordinator>,
}

impl LiveTgAuthBridge {
    /// Creates a bridge backed by a shared [`TgCoordinator`].
    pub(crate) fn from_coordinator(coordinator: Arc<TgCoordinator>) -> Self {
        Self { coordinator }
    }

    /// Wraps a live [`TelegramDrive`] (including `MockTdJson`-backed instances in tests).
    #[cfg(test)]
    pub(crate) fn new(drive: Arc<TelegramDrive>, remotes: Option<Arc<Remotes>>) -> Self {
        Self {
            coordinator: TgCoordinator::from_injected_drive(drive, remotes),
        }
    }

    /// Creates a bridge that reports [`TgAuthState::LibraryMissing`] when `tdjson.dll` could not
    /// be loaded so the app starts normally without crashing and still permits local cache wipe.
    #[cfg(test)]
    pub(crate) fn unavailable_in(reason: impl Into<String>, account_dir: PathBuf) -> Self {
        Self {
            coordinator: TgCoordinator::unavailable(reason, account_dir),
        }
    }

    fn require_drive(&self) -> Result<Arc<TelegramDrive>, TgAuthError> {
        self.coordinator
            .ensure_drive_loaded(false)
            .map_err(TgAuthError::Backend)
    }

    fn ensure_initialized(drive: &TelegramDrive) -> Result<AuthState, TgAuthError> {
        if !drive.is_online() {
            return Ok(drive.auth_state());
        }
        if drive.auth_state() == AuthState::WaitTdlibParameters {
            return init_or_refresh_with_lock_retry(drive).map_err(map_remote_error);
        }
        Ok(drive.auth_state())
    }

    /// Ensures the active TDLib client is initialized and ready for a fresh login action (phone
    /// number submission or QR code request), recreating a closed/stale client when running
    /// dynamically and waiting briefly if TDLib is still transitioning past `WaitTdlibParameters`.
    fn prepare_for_login(
        &self,
        for_qr: bool,
    ) -> Result<(Arc<TelegramDrive>, AuthState), TgAuthError> {
        let mut drive = self.require_drive()?;
        let mut state = Self::ensure_initialized(&drive)?;

        let needs_fresh_client = matches!(
            state,
            AuthState::LoggingOut | AuthState::Closing | AuthState::Closed
        ) || (for_qr
            && matches!(
                state,
                AuthState::WaitCode { .. } | AuthState::WaitPassword { .. }
            ));

        if needs_fresh_client && self.coordinator.is_dynamic_factory() {
            drive = self.coordinator.recreate_fresh_drive()?;
            state = init_or_refresh_with_lock_retry(&drive).map_err(map_remote_error)?;
        }

        // After `setTdlibParameters` succeeds, TDLib may briefly still report `WaitTdlibParameters`
        // while opening its local database. Poll briefly so `requestQrCodeAuthentication` /
        // `setAuthenticationPhoneNumber` is not sent prematurely.
        if state == AuthState::WaitTdlibParameters && drive.is_online() {
            for _ in 0..10 {
                let polled = drive.poll_auth_state(0.2).map_err(map_remote_error)?;
                if polled != AuthState::WaitTdlibParameters {
                    state = polled;
                    break;
                }
            }
            if state == AuthState::WaitTdlibParameters {
                state = drive.refresh_auth_state().map_err(map_remote_error)?;
            }
        }

        Ok((drive, state))
    }

    fn map_auth_state(
        &self,
        drive: &Arc<TelegramDrive>,
        state: AuthState,
    ) -> Result<TgAuthState, TgAuthError> {
        match state {
            AuthState::WaitTdlibParameters => {
                if !drive.is_online() {
                    return Ok(TgAuthState::Offline { reason: None });
                }
                let next = drive.init_tdlib().map_err(map_remote_error)?;
                if next == AuthState::WaitTdlibParameters {
                    Ok(TgAuthState::Loading)
                } else {
                    self.map_auth_state(drive, next)
                }
            }
            AuthState::WaitPhoneNumber | AuthState::WaitRegistration => {
                Ok(TgAuthState::WaitPhoneNumber)
            }
            AuthState::WaitOtherDeviceConfirmation { link } => Ok(TgAuthState::WaitQrCode { link }),
            AuthState::WaitCode { code_type } => {
                let destination = self
                    .coordinator
                    .inner
                    .lock()
                    .last_phone
                    .clone()
                    .or(code_type)
                    .unwrap_or_else(|| "Telegram".to_owned());
                Ok(TgAuthState::WaitCode { destination })
            }
            AuthState::WaitPassword { password_hint, .. } => Ok(TgAuthState::WaitPassword {
                hint: (!password_hint.trim().is_empty()).then_some(password_hint),
            }),
            AuthState::Ready => {
                let spawn_sync = self.coordinator.status_tx.is_some();
                let account_label = self
                    .coordinator
                    .activate_connected_session(drive, spawn_sync);
                self.coordinator.set_status(TgSessionStatus::Connected {
                    account_label: account_label.clone(),
                });
                Ok(TgAuthState::Ready { account_label })
            }
            AuthState::LoggingOut
            | AuthState::Closing
            | AuthState::Closed
            | AuthState::Unknown(_) => Ok(TgAuthState::WaitPhoneNumber),
        }
    }

    fn query_auth_state(&self, allow_auto_download: bool) -> Result<TgAuthState, TgAuthError> {
        let drive = match self.coordinator.ensure_drive_loaded(allow_auto_download) {
            Ok(drive) => drive,
            Err(reason) => {
                self.coordinator
                    .set_status(TgSessionStatus::LibraryMissing {
                        reason: reason.clone(),
                    });
                return Ok(TgAuthState::LibraryMissing {
                    reason: Some(reason),
                });
            }
        };
        // Explicit Retry / Refresh from the UI must clear any prior offline fallback flag so
        // TDLib actually attempts to connect again instead of short-circuiting.
        if self.coordinator.status_tx.is_some() {
            drive.set_online(true);
        } else if !drive.is_online() {
            return Ok(TgAuthState::Offline { reason: None });
        }
        let state = init_or_refresh_with_lock_retry(&drive);
        match state {
            Ok(state) => self.map_auth_state(&drive, state),
            Err(RemoteError::Unreachable(reason) | RemoteError::NoSuchHost(reason)) => {
                let status = self
                    .coordinator
                    .enter_offline_state(Some(reason.clone()), &drive);
                if matches!(status, TgSessionStatus::Offline { .. }) {
                    Ok(TgAuthState::Offline {
                        reason: Some(reason),
                    })
                } else {
                    Ok(TgAuthState::Offline { reason: None })
                }
            }
            Err(err @ (RemoteError::Timeout | RemoteError::Lost)) => {
                let reason = err.to_string();
                let _ = self
                    .coordinator
                    .enter_offline_state(Some(reason.clone()), &drive);
                Ok(TgAuthState::Offline {
                    reason: Some(reason),
                })
            }
            Err(err) => {
                let reason = err.to_string();
                if is_tdlib_lock_error(&reason) {
                    let _ = self
                        .coordinator
                        .enter_offline_state(Some(reason.clone()), &drive);
                    return Ok(TgAuthState::Offline {
                        reason: Some(reason),
                    });
                }
                Err(map_remote_error(err))
            }
        }
    }
}

impl TgAuthBridge for LiveTgAuthBridge {
    fn auth_state(&self) -> Result<TgAuthState, TgAuthError> {
        self.query_auth_state(false)
    }

    fn setup_library(&self) -> Result<TgAuthState, TgAuthError> {
        self.query_auth_state(true)
    }

    fn has_offline_cache(&self) -> bool {
        self.coordinator.has_offline_cache()
    }

    fn submit_phone(&self, phone: &str) -> Result<TgAuthState, TgAuthError> {
        let (drive, state) = self.prepare_for_login(false)?;
        if state == AuthState::Ready {
            return self.map_auth_state(&drive, state);
        }
        self.coordinator.inner.lock().last_phone = Some(phone.to_owned());
        let state = drive.submit_phone_number(phone).map_err(map_remote_error)?;
        self.map_auth_state(&drive, state)
    }

    fn request_qr_code(&self) -> Result<TgAuthState, TgAuthError> {
        let (drive, state) = self.prepare_for_login(true)?;
        match state {
            AuthState::Ready => self.map_auth_state(&drive, state),
            AuthState::WaitOtherDeviceConfirmation { link } if !link.is_empty() => {
                Ok(TgAuthState::WaitQrCode { link })
            }
            _ => {
                let link = drive.request_qr_login().map_err(map_remote_error)?;
                Ok(TgAuthState::WaitQrCode { link })
            }
        }
    }

    fn poll_qr_status(&self) -> Result<TgAuthState, TgAuthError> {
        let drive = self.require_drive()?;
        let state = drive
            .poll_auth_state(QR_POLL_TIMEOUT_SECS)
            .map_err(map_remote_error)?;
        self.map_auth_state(&drive, state)
    }

    fn submit_code(&self, code: &str) -> Result<TgAuthState, TgAuthError> {
        let drive = self.require_drive()?;
        let state = drive.submit_auth_code(code).map_err(map_remote_error)?;
        self.map_auth_state(&drive, state)
    }

    fn submit_password(&self, password: &str) -> Result<TgAuthState, TgAuthError> {
        let drive = self.require_drive()?;
        let state = drive
            .submit_2fa_password(password)
            .map_err(map_remote_error)?;
        self.map_auth_state(&drive, state)
    }

    fn pending_upload_count(&self) -> Result<usize, TgAuthError> {
        let Some(drive) = self.coordinator.drive() else {
            return Ok(0);
        };
        match drive.pending_uploads_count() {
            Ok(count) => Ok(usize::try_from(count).unwrap_or(usize::MAX)),
            Err(RemoteError::NeedsLogin) => Ok(0),
            Err(err) => Err(map_remote_error(err)),
        }
    }

    fn log_out_and_wipe(&self) -> Result<(), TgAuthError> {
        self.coordinator.log_out_and_wipe()
    }
}

enum WorkerCmd {
    Wake,
    Shutdown(flume::Sender<()>),
}

type SessionLostCallback = Arc<dyn Fn() + Send + Sync>;

/// Handle to the ARC Drive background worker thread that monitors live session state, processes
/// the durable SQLite `Upload Queue`, and flushes throttled `Manifest` commits.
pub(crate) struct TgWorkerHandle {
    tx: flume::Sender<WorkerCmd>,
    paused: Arc<AtomicBool>,
}

impl TgWorkerHandle {
    /// Spawns the background worker thread on `drive` ticking every `tick`.
    #[cfg(test)]
    pub(crate) fn start(drive: Arc<TelegramDrive>, tick: Duration) -> Self {
        Self::start_with_observer(drive, tick, Arc::new(|| {}))
    }

    /// Spawns the background worker thread with a callback invoked if TDLib reports that the
    /// active session ended remotely (revoked or signed out on another device).
    pub(crate) fn start_with_observer(
        drive: Arc<TelegramDrive>,
        tick: Duration,
        on_session_lost: SessionLostCallback,
    ) -> Self {
        let (tx, rx) = flume::unbounded::<WorkerCmd>();
        let paused = Arc::new(AtomicBool::new(false));
        let worker_paused = Arc::clone(&paused);
        crate::explorer::spawn_thread("tg-drive-worker", move || {
            run_worker_loop(&drive, tick, &rx, &worker_paused, &on_session_lost);
        });
        Self { tx, paused }
    }

    /// Updates the global Pause/Resume state mirrored from `arke-syncd`.
    pub(crate) fn set_paused(&self, paused: bool) {
        let was_paused = self.paused.swap(paused, Ordering::SeqCst);
        if was_paused && !paused {
            self.wake();
        }
    }

    /// Wakes the worker immediately to drain queued uploads and check `Manifest` flush.
    pub(crate) fn wake(&self) {
        let _ = self.tx.send(WorkerCmd::Wake);
    }

    /// Requests an immediate `Manifest` flush and stops the worker thread, waiting up to
    /// `timeout` for completion.
    pub(crate) fn flush_and_stop(&self, timeout: Duration) {
        let (done_tx, done_rx) = flume::bounded(1);
        if self.tx.send(WorkerCmd::Shutdown(done_tx)).is_ok() {
            let _ = done_rx.recv_timeout(timeout);
        }
    }
}

fn run_worker_loop(
    drive: &TelegramDrive,
    tick: Duration,
    rx: &flume::Receiver<WorkerCmd>,
    paused: &AtomicBool,
    on_session_lost: &SessionLostCallback,
) {
    let mut was_ready = drive.auth_state() == AuthState::Ready;
    loop {
        match rx.recv_timeout(tick) {
            Ok(WorkerCmd::Wake) | Err(flume::RecvTimeoutError::Timeout) => {
                if check_session_revoked(drive, &mut was_ready) {
                    on_session_lost();
                    return;
                }
                if paused.load(Ordering::SeqCst) {
                    continue;
                }
                process_worker_tick(drive);
            }
            Ok(WorkerCmd::Shutdown(done)) => {
                if drive.is_online()
                    && drive.auth_state() == AuthState::Ready
                    && let Err(err) = drive.flush_manifest_now()
                {
                    log::warn!("ARC Drive manifest flush on exit failed: {err}");
                }
                let _ = done.send(());
                return;
            }
            Err(flume::RecvTimeoutError::Disconnected) => return,
        }
    }
}

/// Polls unsolicited TDLib updates briefly and returns `true` if a previously `Ready` session
/// transitioned to a logged-out / closed authorization state.
fn check_session_revoked(drive: &TelegramDrive, was_ready: &mut bool) -> bool {
    if !drive.is_online() || drive.has_foreground_uploads() {
        return false;
    }
    if let Ok(state) = drive.poll_auth_state(WORKER_AUTH_POLL_SECS) {
        if state == AuthState::Ready {
            *was_ready = true;
            return false;
        }
        if *was_ready
            && matches!(
                state,
                AuthState::WaitPhoneNumber
                    | AuthState::WaitRegistration
                    | AuthState::LoggingOut
                    | AuthState::Closing
                    | AuthState::Closed
            )
        {
            *was_ready = false;
            return true;
        }
    }
    false
}

/// Executes one background tick: drains ready `Upload Queue` jobs and runs throttled `Manifest`
/// flush when online, authenticated, and no foreground upload batch is actively running.
fn process_worker_tick(drive: &TelegramDrive) {
    if !drive.is_online()
        || drive.auth_state() != AuthState::Ready
        || drive.has_foreground_uploads()
    {
        return;
    }
    loop {
        if drive.has_foreground_uploads() {
            return;
        }
        match drive.process_upload_queue_once() {
            Ok(QueueStepOutcome::Uploaded { outcome, .. }) => {
                let parent = parent_drive_url(&outcome.path);
                crate::remote_shell::changed_elsewhere(parent);
            }
            Ok(QueueStepOutcome::Skipped { .. }) => {}
            Ok(
                QueueStepOutcome::Empty
                | QueueStepOutcome::Offline
                | QueueStepOutcome::DeferredRetry { .. },
            ) => break,
            Ok(QueueStepOutcome::RejectedTooLarge {
                size,
                limit,
                is_premium,
                ..
            }) => {
                log::warn!(
                    "ARC Drive upload rejected: file size {size} exceeds limit {limit} (premium={is_premium})"
                );
            }
            Err(err) => {
                log::warn!("ARC Drive upload queue step failed: {err}");
                break;
            }
        }
    }
    if drive.has_foreground_uploads() {
        return;
    }
    if let Err(err) = drive.maybe_flush_manifest() {
        log::warn!("ARC Drive throttled manifest flush failed: {err}");
    }
}

/// Converts a canonical Drive file path (e.g. `"/Docs/notes.txt"`) into its parent `tg://drive`
/// folder [`PathBuf`] for live view refresh.
pub(crate) fn parent_drive_url(drive_path: &str) -> PathBuf {
    let trimmed = drive_path.trim_end_matches('/');
    match trimmed.rsplit_once('/') {
        Some(("", _)) | None => PathBuf::from(TG_DRIVE_ROOT),
        Some((parent, _)) => PathBuf::from(format!("{TG_DRIVE_ROOT}{parent}")),
    }
}

/// App-wide ARC Drive runtime registered as a GPUI [`Global`] at startup.
pub(crate) struct TgRuntime {
    coordinator: Arc<TgCoordinator>,
    bridge: Arc<dyn TgAuthBridge>,
    session: Entity<TgSessionStore>,
    syncd: SyncDaemonBridge,
    _settings_sub: Option<gpui::Subscription>,
}

impl Global for TgRuntime {}

impl TgRuntime {
    /// Registers [`TgRuntime`] immediately with zero UI-thread blocking and launches background
    /// TDLib provisioning & Telegram session verification.
    pub(crate) fn init(remotes: &Arc<Remotes>, cx: &mut App) {
        let account_dir = default_account_dir();
        let search = tdlib_search_config();
        let (status_tx, status_rx) = flume::unbounded::<TgSessionStatus>();
        let session = cx.new(|_| TgSessionStore::new(TgSessionStatus::Checking));
        let coordinator =
            TgCoordinator::new_live(Arc::clone(remotes), account_dir, search, status_tx);
        let session_for_syncd = session.clone();
        let coordinator_for_syncd = Arc::clone(&coordinator);
        let syncd = SyncDaemonBridge::init(cx, move |daemon_status, cx| {
            coordinator_for_syncd.set_sync_paused(daemon_status.paused);
            crate::platform::tray::set_tooltip(&crate::tray_popover::format_tray_tooltip(
                daemon_status,
            ));
            if let Some(mapped) = map_daemon_connection(&daemon_status.connection) {
                session_for_syncd.update(cx, |store, cx| store.apply(mapped, cx));
            }
            if let Some(settings_entity) = crate::settings::SettingsStore::try_global(cx) {
                let smart_keys: std::collections::HashSet<String> = daemon_status
                    .smart_synced_folders
                    .iter()
                    .map(|p| arke_syncd::ignore::normalize_local_path_key(p))
                    .collect();
                let needs_update = settings_entity
                    .read(cx)
                    .settings
                    .arc_drive_sync_folders
                    .iter()
                    .any(|f| {
                        let key = arke_syncd::ignore::normalize_local_path_key(
                            &f.local_path.display().to_string(),
                        );
                        smart_keys.contains(&key) && !f.smart_synced
                    });
                if needs_update {
                    settings_entity.update(cx, |store, cx| {
                        store.update(
                            |st| {
                                for f in &mut st.arc_drive_sync_folders {
                                    let key = arke_syncd::ignore::normalize_local_path_key(
                                        &f.local_path.display().to_string(),
                                    );
                                    if smart_keys.contains(&key) {
                                        f.smart_synced = true;
                                    }
                                }
                            },
                            cx,
                        );
                    });
                }
            }
        });
        let bridge: Arc<dyn TgAuthBridge> =
            Arc::new(LiveTgAuthBridge::from_coordinator(Arc::clone(&coordinator)));

        let settings_sub = crate::settings::SettingsStore::try_global(cx).map(|settings_entity| {
            let pc_name = arke_syncd::writeback::default_pc_name();
            let initial = &settings_entity.read(cx).settings;
            let mut last_budget_bytes = initial.arc_drive_cache_max_bytes();
            let mut last_drive_letter = initial.arc_drive_letter_normalized();
            let mut last_sync_folders = initial.arc_drive_sync_folder_configs(&pc_name);
            let mut last_ignore_patterns = initial.arc_drive_ignore_patterns.clone();
            // Push persisted Settings at startup so `arke-syncd` converges even if changed offline.
            syncd.set_cache_budget(last_budget_bytes);
            syncd.set_drive_letter(last_drive_letter);
            syncd.set_sync_folders(last_sync_folders.clone(), last_ignore_patterns.clone());
            let coordinator_for_budget = Arc::clone(&coordinator);
            cx.observe(&settings_entity, move |entity, cx| {
                let s = &entity.read(cx).settings;
                let next_bytes = s.arc_drive_cache_max_bytes();
                let next_letter = s.arc_drive_letter_normalized();
                let next_folders = s.arc_drive_sync_folder_configs(&pc_name);
                let next_patterns = s.arc_drive_ignore_patterns.clone();
                if next_bytes != last_budget_bytes {
                    last_budget_bytes = next_bytes;
                    if let Some(rt) = cx.try_global::<Self>() {
                        rt.syncd.set_cache_budget(next_bytes);
                    }
                    if let Some(drive) = coordinator_for_budget.drive() {
                        crate::explorer::spawn_thread("tg-cache-budget", move || {
                            if let Err(err) = drive.set_content_cache_max_bytes(next_bytes) {
                                log::warn!("failed to apply ARC Drive cache budget: {err}");
                            }
                        });
                    }
                }
                if next_letter != last_drive_letter {
                    last_drive_letter = next_letter;
                    if let Some(rt) = cx.try_global::<Self>() {
                        rt.syncd.set_drive_letter(next_letter);
                    }
                }
                if next_folders != last_sync_folders || next_patterns != last_ignore_patterns {
                    last_sync_folders.clone_from(&next_folders);
                    last_ignore_patterns.clone_from(&next_patterns);
                    if let Some(rt) = cx.try_global::<Self>() {
                        rt.syncd.set_sync_folders(next_folders, next_patterns);
                    }
                }
            })
        });

        cx.set_global(Self {
            coordinator: Arc::clone(&coordinator),
            bridge,
            session: session.clone(),
            syncd,
            _settings_sub: settings_sub,
        });

        // Forward background status transitions to the reactive GPUI entity so all open
        // workspaces and sidebars update automatically without polling.
        cx.spawn(async move |cx| {
            while let Ok(next) = status_rx.recv_async().await {
                cx.update(|cx| {
                    session.update(cx, |store, cx| store.apply(next, cx));
                });
            }
        })
        .detach();

        // Verify Telegram auth & TDLib runtime off the UI thread.
        crate::explorer::spawn_thread("tg-startup-verify", move || {
            let _ = coordinator.verify_startup(true);
        });
    }

    /// Returns the reactive `arke-syncd` status store entity, if initialized.
    pub(crate) fn syncd_store(cx: &App) -> Option<Entity<crate::syncd_bridge::SyncDaemonStore>> {
        cx.try_global::<Self>().map(|rt| rt.syncd.store())
    }

    /// Globally pauses or resumes background sync across `arke-syncd`, the tray popover, and the
    /// main Arke window.
    pub(crate) fn set_sync_paused(paused: bool, cx: &App) {
        if let Some(rt) = cx.try_global::<Self>() {
            rt.coordinator.set_sync_paused(paused);
            rt.syncd.set_paused(paused);
        }
    }

    /// Retries or resolves an actionable daemon Error Log entry by `id`.
    pub(crate) fn retry_error_log(id: u64, cx: &App) {
        if let Some(rt) = cx.try_global::<Self>() {
            rt.syncd.retry_error_log(id);
        }
    }

    /// Dismisses a single daemon Error Log entry by `id`, or clears all entries when `id` is `None`.
    pub(crate) fn clear_error_log(id: Option<u64>, cx: &App) {
        if let Some(rt) = cx.try_global::<Self>() {
            rt.syncd.clear_error_log(id);
        }
    }

    /// Sends an explicit approve or reject/restore decision for a pending mass-delete alert.
    pub(crate) fn resolve_mass_delete(
        alert_id: u64,
        decision: arke_syncd::proto::MassDeleteDecision,
        cx: &App,
    ) {
        if let Some(rt) = cx.try_global::<Self>() {
            rt.syncd.resolve_mass_delete(alert_id, decision);
        }
    }

    /// Invokes Smart Sync `Free up space` for a local sync folder or ARC Drive path via `arke-syncd`.
    pub(crate) fn free_up_space(path: String, cx: &App) {
        if let Some(rt) = cx.try_global::<Self>() {
            rt.syncd.free_up_space(path);
        }
    }

    /// Invokes `Pin to device` for a file or folder (exempt from LRU eviction) via `arke-syncd`.
    pub(crate) fn pin_to_device(path: String, cx: &App) {
        if let Some(rt) = cx.try_global::<Self>() {
            rt.syncd.pin_to_device(path);
        }
    }

    /// Returns `true` when `path` is an enabled ARC Drive connected folder root, inside a
    /// Smart-Synced folder, or inside the currently mounted ARC Drive virtual volume.
    pub(crate) fn is_arc_drive_smart_sync_target(path: &Path, cx: &App) -> bool {
        let raw = path.display().to_string();
        let norm = arke_syncd::ignore::normalize_local_path_key(&raw);
        if norm.is_empty() {
            return false;
        }
        let daemon_status = Self::syncd_store(cx).and_then(|s| {
            let store = s.read(cx);
            store
                .is_connected()
                .then(|| store.status().cloned())
                .flatten()
        });
        let smart_keys: std::collections::HashSet<String> = daemon_status
            .as_ref()
            .map(|st| {
                st.smart_synced_folders
                    .iter()
                    .map(|p| arke_syncd::ignore::normalize_local_path_key(p))
                    .collect()
            })
            .unwrap_or_default();

        if let Some(global) = cx.try_global::<crate::settings::GlobalSettings>() {
            let settings = &global.0.read(cx).settings;
            for folder in &settings.arc_drive_sync_folders {
                if !folder.enabled {
                    continue;
                }
                let folder_key = arke_syncd::ignore::normalize_local_path_key(
                    &folder.local_path.display().to_string(),
                );
                if folder_key.is_empty() {
                    continue;
                }
                if norm == folder_key {
                    return true;
                }
                let is_smart = folder.smart_synced || smart_keys.contains(&folder_key);
                if is_smart {
                    let prefix = if folder_key.ends_with('/') {
                        folder_key.clone()
                    } else {
                        format!("{folder_key}/")
                    };
                    if norm.starts_with(&prefix) {
                        return true;
                    }
                }
            }
        }
        if let Some(mounted) = daemon_status.and_then(|st| st.mounted_drive) {
            let root_key = arke_syncd::ignore::normalize_local_path_key(&mounted);
            if !root_key.is_empty() {
                let prefix = if root_key.ends_with('/') {
                    root_key.clone()
                } else {
                    format!("{root_key}/")
                };
                if norm == root_key || norm.starts_with(&prefix) {
                    return true;
                }
            }
        }
        false
    }

    /// Dispatches Smart Sync (`Free up space` or `Pin to device`) for `paths` via `arke-syncd`.
    pub(crate) fn run_smart_sync_paths(
        paths: Vec<String>,
        free_up_space: bool,
        on_error: impl FnOnce(String) + Send + 'static,
        cx: &App,
    ) -> bool {
        if let Some(rt) = cx.try_global::<Self>() {
            rt.syncd
                .run_smart_sync_paths(paths, free_up_space, on_error);
            true
        } else {
            false
        }
    }

    /// Returns the reactive [`TgSessionStore`] entity for observation by views.
    pub(crate) fn session(cx: &App) -> Option<Entity<TgSessionStore>> {
        cx.try_global::<Self>().map(|rt| rt.session.clone())
    }

    /// Current [`TgSessionStatus`], or `SignedOut` when [`TgRuntime`] was not initialized (tests).
    pub(crate) fn status(cx: &App) -> TgSessionStatus {
        cx.try_global::<Self>()
            .map_or(TgSessionStatus::SignedOut { expired: false }, |rt| {
                rt.session.read(cx).status().clone()
            })
    }

    /// Returns `true` only when TDLib has verified an active `AuthState::Ready` session.
    pub(crate) fn is_connected(cx: &App) -> bool {
        cx.try_global::<Self>()
            .is_some_and(|rt| rt.session.read(cx).status().is_connected())
    }

    /// Returns `true` when ARC Drive can be browsed right now (live Telegram session or a
    /// verified offline `Metadata Cache`).
    pub(crate) fn has_session_or_cache(cx: &App) -> bool {
        cx.try_global::<Self>()
            .is_some_and(|rt| rt.session.read(cx).status().can_browse_drive())
    }

    /// Returns `true` when local account data exists on disk that Sign Out can wipe.
    pub(crate) fn has_local_account_data(cx: &App) -> bool {
        cx.try_global::<Self>().is_some_and(|rt| {
            rt.session.read(cx).status().is_connected()
                || has_verified_offline_cache(&rt.coordinator.account_dir)
        })
    }

    /// Returns the signed-in account label when connected (`@username`, full name, or phone).
    pub(crate) fn account_label(cx: &App) -> Option<String> {
        cx.try_global::<Self>().and_then(|rt| {
            rt.session
                .read(cx)
                .status()
                .account_label()
                .map(str::to_owned)
        })
    }

    /// Returns the active [`TgAuthBridge`] if [`Self::init`] ran.
    pub(crate) fn bridge(cx: &App) -> Option<Arc<dyn TgAuthBridge>> {
        cx.try_global::<Self>().map(|rt| Arc::clone(&rt.bridge))
    }

    /// Returns the active [`TelegramDrive`], if TDLib loaded.
    pub(crate) fn drive(cx: &App) -> Option<Arc<TelegramDrive>> {
        cx.try_global::<Self>()
            .and_then(|rt| rt.coordinator.drive())
    }

    /// Wakes the background upload/manifest worker immediately (e.g., after live-edit save-back
    /// or upload enqueue).
    pub(crate) fn wake_worker(cx: &App) {
        if let Some(rt) = cx.try_global::<Self>() {
            rt.coordinator.wake_worker();
        }
    }

    /// Detaches from `arke-syncd` without stopping the background daemon, and flushes any local
    /// in-process `Manifest` changes cleanly on app exit.
    pub(crate) fn shutdown(cx: &App) {
        if let Some(rt) = cx.try_global::<Self>() {
            rt.syncd.detach();
            rt.coordinator.shutdown();
        }
    }
}

fn map_daemon_connection(state: &arke_syncd::proto::ConnectionState) -> Option<TgSessionStatus> {
    use arke_syncd::proto::ConnectionState;
    match state {
        ConnectionState::Connected { account_label } => Some(TgSessionStatus::Connected {
            account_label: account_label.clone(),
        }),
        ConnectionState::Offline { has_cached_session } => Some(TgSessionStatus::Offline {
            has_cached_session: *has_cached_session,
            reason: None,
        }),
        ConnectionState::SignedOut { expired: true } => {
            Some(TgSessionStatus::SignedOut { expired: true })
        }
        ConnectionState::Checking
        | ConnectionState::SignedOut { expired: false }
        | ConnectionState::Error { .. } => None,
    }
}

/// Checks whether a local directory has a persisted ARC Drive SQLite `Metadata Cache`.
#[cfg(test)]
pub(crate) fn has_metadata_db(account_dir: &std::path::Path) -> bool {
    account_dir.join("metadata.db").is_file()
}

#[cfg(test)]
mod tests {
    use super::*;
    use arke_remote::tg_ffi::{MockTdJson, TdClientConfig, TdJsonTransport};
    use arke_remote::tg_store::{CollisionPolicy, EnqueueUpload};
    use serde_json::{Value, json};
    use std::path::Path;

    fn test_client_config() -> TdClientConfig {
        TdClientConfig {
            request_timeout: Duration::from_millis(200),
            receive_poll_secs: 0.01,
        }
    }

    fn test_drive(mock: &Arc<MockTdJson>, account_dir: &Path) -> Arc<TelegramDrive> {
        let mut cfg = TelegramDriveConfig::new(account_dir);
        cfg.sleep_on_flood_wait = false;
        Arc::new(
            TelegramDrive::with_transport(
                Arc::clone(mock) as Arc<dyn TdJsonTransport>,
                test_client_config(),
                cfg,
            )
            .unwrap(),
        )
    }

    fn signed_in_test_drive(mock: &Arc<MockTdJson>, account_dir: &Path) -> Arc<TelegramDrive> {
        let drive = test_drive(mock, account_dir);
        mock.push_update(json!({
            "@type": "updateAuthorizationState",
            "authorization_state": { "@type": "authorizationStateReady" }
        }));
        mock.push_response("getMe", user_json(1, "Test", "test", false));
        assert_eq!(drive.poll_auth_state(0.01).unwrap(), AuthState::Ready);
        drive
    }

    fn user_json(id: i64, first_name: &str, username: &str, is_premium: bool) -> Value {
        json!({
            "@type": "user",
            "id": id,
            "first_name": first_name,
            "last_name": "",
            "usernames": { "active_usernames": [username] },
            "phone_number": "+15550100199",
            "is_premium": is_premium,
        })
    }

    #[test]
    fn live_bridge_drives_phone_otp_2fa_and_attaches_remotes() {
        let tmp = tempfile::tempdir().unwrap();
        let mock = Arc::new(MockTdJson::new());
        let drive = test_drive(&mock, &tmp.path().join("acct_phone"));
        let remotes = crate::remote_shell::test_remotes();
        let bridge = LiveTgAuthBridge::new(Arc::clone(&drive), Some(Arc::clone(&remotes)));

        assert!(remotes.telegram().is_none());

        // Initial auth_state automatically initializes TDLib parameters.
        mock.push_response("setTdlibParameters", json!({ "@type": "ok" }));
        mock.push_response(
            "getAuthorizationState",
            json!({ "@type": "authorizationStateWaitPhoneNumber" }),
        );
        assert_eq!(bridge.auth_state().unwrap(), TgAuthState::WaitPhoneNumber);

        // Phone -> WaitCode
        mock.push_response("setAuthenticationPhoneNumber", json!({ "@type": "ok" }));
        mock.push_response(
            "getAuthorizationState",
            json!({
                "@type": "authorizationStateWaitCode",
                "code_info": { "type": { "@type": "authenticationCodeTypeTelegramMessage" } }
            }),
        );
        assert_eq!(
            bridge.submit_phone("+15550100199").unwrap(),
            TgAuthState::WaitCode {
                destination: "+15550100199".to_owned(),
            }
        );

        // Code -> WaitPassword
        mock.push_response("checkAuthenticationCode", json!({ "@type": "ok" }));
        mock.push_response(
            "getAuthorizationState",
            json!({
                "@type": "authorizationStateWaitPassword",
                "password_hint": "my hint",
                "has_recovery_email_address": true,
            }),
        );
        assert_eq!(
            bridge.submit_code("54321").unwrap(),
            TgAuthState::WaitPassword {
                hint: Some("my hint".to_owned()),
            }
        );

        // 2FA password -> Ready, loads profile, attaches to Remotes.
        mock.push_response("checkAuthenticationPassword", json!({ "@type": "ok" }));
        mock.push_response(
            "getAuthorizationState",
            json!({ "@type": "authorizationStateReady" }),
        );
        mock.push_response("getMe", user_json(99, "Alice", "alice_arc", true));

        let ready = bridge.submit_password("correct-horse").unwrap();
        assert_eq!(
            ready,
            TgAuthState::Ready {
                account_label: "@alice_arc".to_owned(),
            }
        );
        assert!(remotes.telegram().is_some());
    }

    #[test]
    fn live_bridge_drives_qr_login_and_logout_wipes_and_detaches() {
        let tmp = tempfile::tempdir().unwrap();
        let acct_dir = tmp.path().join("acct_qr");
        let mock = Arc::new(MockTdJson::new());
        let drive = test_drive(&mock, &acct_dir);
        let remotes = crate::remote_shell::test_remotes();
        let bridge = LiveTgAuthBridge::new(Arc::clone(&drive), Some(Arc::clone(&remotes)));

        // First advance past WaitTdlibParameters, then request QR code login URI.
        mock.push_response("setTdlibParameters", json!({ "@type": "ok" }));
        mock.push_response(
            "getAuthorizationState",
            json!({ "@type": "authorizationStateWaitPhoneNumber" }),
        );
        assert_eq!(bridge.auth_state().unwrap(), TgAuthState::WaitPhoneNumber);

        mock.push_response("requestQrCodeAuthentication", json!({ "@type": "ok" }));
        mock.push_update(json!({
            "@type": "updateAuthorizationState",
            "authorization_state": {
                "@type": "authorizationStateWaitOtherDeviceConfirmation",
                "link": "tg://login?token=qr-bridge-test"
            }
        }));
        assert_eq!(
            bridge.request_qr_code().unwrap(),
            TgAuthState::WaitQrCode {
                link: "tg://login?token=qr-bridge-test".to_owned(),
            }
        );

        // Poll confirms QR scan -> Ready.
        mock.push_update(json!({
            "@type": "updateAuthorizationState",
            "authorization_state": { "@type": "authorizationStateReady" }
        }));
        mock.push_response("getMe", user_json(7, "Bob", "", false));
        assert_eq!(
            bridge.poll_qr_status().unwrap(),
            TgAuthState::Ready {
                account_label: "Bob".to_owned(),
            }
        );
        assert!(remotes.telegram().is_some());

        // Enqueue an upload and verify pending_upload_count reports it.
        let src = tmp.path().join("queued.bin");
        std::fs::write(&src, b"queued payload").unwrap();
        drive
            .enqueue_upload(EnqueueUpload {
                local_source_path: src,
                target_drive_path: "/queued.bin".to_owned(),
                collision_policy: CollisionPolicy::Replace,
                is_live_edit: false,
            })
            .unwrap();
        assert_eq!(bridge.pending_upload_count().unwrap(), 1);
        assert!(has_metadata_db(&acct_dir));

        // Logout wipes local account data and detaches from Remotes.
        mock.push_response("logOut", json!({ "@type": "ok" }));
        mock.push_update(json!({
            "@type": "updateAuthorizationState",
            "authorization_state": { "@type": "authorizationStateClosed" }
        }));
        bridge.log_out_and_wipe().unwrap();
        assert!(remotes.telegram().is_none());
        assert!(!acct_dir.exists());
    }

    #[test]
    fn request_qr_code_waits_for_tdlib_to_leave_wait_tdlib_parameters() {
        let tmp = tempfile::tempdir().unwrap();
        let acct_dir = tmp.path().join("acct_qr_after_logout");
        let mock = Arc::new(MockTdJson::new());
        let drive = test_drive(&mock, &acct_dir);
        let bridge = LiveTgAuthBridge::new(Arc::clone(&drive), None);

        // Simulate `setTdlibParameters` succeeding while the initial `getAuthorizationState`
        // briefly still reports `WaitTdlibParameters`, followed asynchronously by
        // `updateAuthorizationState(WaitPhoneNumber)` before `requestQrCodeAuthentication`.
        mock.set_handler(Arc::new(|req| {
            let extra = req["@extra"].clone();
            match req["@type"].as_str().unwrap_or("") {
                "setTdlibParameters" => vec![json!({ "@type": "ok", "@extra": extra })],
                "getAuthorizationState" => vec![
                    json!({
                        "@type": "authorizationStateWaitTdlibParameters",
                        "@extra": extra
                    }),
                    json!({
                        "@type": "updateAuthorizationState",
                        "authorization_state": { "@type": "authorizationStateWaitPhoneNumber" }
                    }),
                ],
                "requestQrCodeAuthentication" => vec![
                    json!({ "@type": "ok", "@extra": extra }),
                    json!({
                        "@type": "updateAuthorizationState",
                        "authorization_state": {
                            "@type": "authorizationStateWaitOtherDeviceConfirmation",
                            "link": "tg://login?token=qr-after-logout"
                        }
                    }),
                ],
                _ => Vec::new(),
            }
        }));

        assert_eq!(
            bridge.request_qr_code().unwrap(),
            TgAuthState::WaitQrCode {
                link: "tg://login?token=qr-after-logout".to_owned(),
            }
        );
    }

    #[test]
    fn unavailable_bridge_reports_library_missing_and_still_wipes_local_cache() {
        let tmp = tempfile::tempdir().unwrap();
        let acct_dir = tmp.path().join("acct_missing_dll");
        std::fs::create_dir_all(&acct_dir).unwrap();
        std::fs::write(acct_dir.join("metadata.db"), b"stale cache").unwrap();
        write_session_marker(&acct_dir, "@stale");

        let bridge = LiveTgAuthBridge::unavailable_in("tdjson.dll not found", acct_dir.clone());
        assert_eq!(
            bridge.auth_state().unwrap(),
            TgAuthState::LibraryMissing {
                reason: Some("tdjson.dll not found".to_owned()),
            }
        );
        assert_eq!(bridge.pending_upload_count().unwrap(), 0);
        assert!(bridge.submit_phone("+15550100199").is_err());

        // Even when tdjson.dll is missing, signing out cleanly wipes local cached data instead
        // of blocking the user with a DLL load error.
        bridge.log_out_and_wipe().unwrap();
        assert!(!acct_dir.exists());
    }

    #[test]
    fn empty_metadata_db_alone_does_not_count_as_verified_offline_cache() {
        let tmp = tempfile::tempdir().unwrap();
        let acct_dir = tmp.path().join("acct_unsigned");
        std::fs::create_dir_all(&acct_dir).unwrap();
        std::fs::write(acct_dir.join("metadata.db"), b"").unwrap();

        assert!(
            !has_verified_offline_cache(&acct_dir),
            "metadata.db without verified session marker must not spoof a signed-in session"
        );

        write_session_marker(&acct_dir, "@alice");
        assert!(has_verified_offline_cache(&acct_dir));

        clear_session_marker(&acct_dir);
        assert!(!has_verified_offline_cache(&acct_dir));
    }

    #[test]
    fn startup_verify_marks_signed_out_and_detects_remote_session_revocation() {
        let tmp = tempfile::tempdir().unwrap();
        let acct_dir = tmp.path().join("acct_lifecycle");
        let mock = Arc::new(MockTdJson::new());
        let drive = test_drive(&mock, &acct_dir);
        let remotes = crate::remote_shell::test_remotes();
        let (tx, rx) = flume::unbounded();

        // Simulate a prior verified marker on disk whose TDLib session was revoked remotely.
        write_session_marker(&acct_dir, "@alice");
        let coord = Arc::new(TgCoordinator {
            remotes: Some(Arc::clone(&remotes)),
            account_dir: acct_dir.clone(),
            search_config: TdLibSearchConfig::default(),
            status_tx: Some(tx),
            provision_lock: Mutex::new(()),
            inner: Mutex::new(CoordinatorInner {
                drive: Some(Arc::clone(&drive)),
                worker: None,
                status: TgSessionStatus::Checking,
                init_error: None,
                last_phone: None,
                dynamic_factory: false,
            }),
        });

        mock.push_response("setTdlibParameters", json!({ "@type": "ok" }));
        mock.push_response(
            "getAuthorizationState",
            json!({ "@type": "authorizationStateWaitPhoneNumber" }),
        );
        // Because a verified session marker existed on disk, WaitPhoneNumber means the prior
        // session expired or was signed out externally (`expired: true`).
        let status = coord.verify_startup(false);
        assert_eq!(status, TgSessionStatus::SignedOut { expired: true });
        assert!(remotes.telegram().is_none());
        assert!(!has_session_marker(&acct_dir));
        assert_eq!(
            rx.try_recv().unwrap(),
            TgSessionStatus::SignedOut { expired: true }
        );

        // Subsequent startup check with no marker reports a clean fresh sign-out (`expired: false`).
        mock.push_response(
            "getAuthorizationState",
            json!({ "@type": "authorizationStateWaitPhoneNumber" }),
        );
        let status = coord.verify_startup(false);
        assert_eq!(status, TgSessionStatus::SignedOut { expired: false });
        assert_eq!(
            rx.try_recv().unwrap(),
            TgSessionStatus::SignedOut { expired: false }
        );

        // Now verify an active session -> Connected without prompting.
        mock.push_response(
            "getAuthorizationState",
            json!({ "@type": "authorizationStateReady" }),
        );
        mock.push_response("getMe", user_json(42, "Alice", "alice_live", false));
        let status = coord.verify_startup(false);
        assert_eq!(
            status,
            TgSessionStatus::Connected {
                account_label: "@alice_live".to_owned(),
            }
        );
        assert!(remotes.telegram().is_some());
        assert!(has_session_marker(&acct_dir));

        // Simulate remote revocation: TDLib pushes authorizationStateLoggingOut -> worker detects
        // and transitions status to SignedOut { expired: true } and detaches Remotes.
        mock.push_update(json!({
            "@type": "updateAuthorizationState",
            "authorization_state": { "@type": "authorizationStateLoggingOut" }
        }));
        let mut was_ready = true;
        assert!(check_session_revoked(&drive, &mut was_ready));
        coord.handle_remote_session_revoked();
        assert_eq!(coord.status(), TgSessionStatus::SignedOut { expired: true });
        assert!(remotes.telegram().is_none());
        assert!(!has_session_marker(&acct_dir));
        coord.shutdown();
    }

    #[test]
    fn search_config_includes_managed_tdlib_directory() {
        let cfg = tdlib_search_config();
        assert!(
            cfg.extra_search_dirs.contains(&managed_tdlib_dir()),
            "expected managed tdlib dir in search config: {:?}",
            cfg.extra_search_dirs
        );
    }

    #[test]
    fn retry_after_startup_offline_re_enables_online_and_connects() {
        let tmp = tempfile::tempdir().unwrap();
        let acct_dir = tmp.path().join("acct_retry_online");
        let mock = Arc::new(MockTdJson::new());
        let drive = test_drive(&mock, &acct_dir);
        let remotes = crate::remote_shell::test_remotes();
        let (tx, _rx) = flume::unbounded();

        let coord = Arc::new(TgCoordinator {
            remotes: Some(Arc::clone(&remotes)),
            account_dir: acct_dir.clone(),
            search_config: TdLibSearchConfig::default(),
            status_tx: Some(tx),
            provision_lock: Mutex::new(()),
            inner: Mutex::new(CoordinatorInner {
                drive: Some(Arc::clone(&drive)),
                worker: None,
                status: TgSessionStatus::Checking,
                init_error: None,
                last_phone: None,
                dynamic_factory: false,
            }),
        });

        // Simulate verified cache + startup failure (e.g. transient lock or timeout) that put
        // `drive` into offline cache mode (`drive.set_online(false)`).
        std::fs::create_dir_all(&acct_dir).unwrap();
        std::fs::write(acct_dir.join("metadata.db"), b"cached").unwrap();
        write_session_marker(&acct_dir, "@alice");
        let offline = coord.enter_offline_state(Some("Can't lock td.binlog".into()), &drive);
        assert!(matches!(
            offline,
            TgSessionStatus::Offline {
                has_cached_session: true,
                ..
            }
        ));
        assert!(!drive.is_online());

        // Clicking Retry via LiveTgAuthBridge::auth_state() must re-enable online mode and
        // complete TDLib initialization instead of short-circuiting on `!drive.is_online()`.
        mock.push_response("setTdlibParameters", json!({ "@type": "ok" }));
        mock.push_response(
            "getAuthorizationState",
            json!({ "@type": "authorizationStateReady" }),
        );
        mock.push_response("getMe", user_json(9, "Alice", "alice_retry", false));

        let bridge = LiveTgAuthBridge::from_coordinator(Arc::clone(&coord));
        let state = bridge.auth_state().unwrap();
        assert_eq!(
            state,
            TgAuthState::Ready {
                account_label: "@alice_retry".to_owned(),
            }
        );
        assert!(drive.is_online());
        assert_eq!(
            coord.status(),
            TgSessionStatus::Connected {
                account_label: "@alice_retry".to_owned(),
            }
        );
        coord.shutdown();
    }

    fn doc_message_json(id: i64, chat_id: i64, file_name: &str, size: u64) -> Value {
        json!({
            "@type": "message",
            "id": id,
            "chat_id": chat_id,
            "date": 1_700_000_000,
            "content": {
                "@type": "messageDocument",
                "caption": { "text": "" },
                "document": {
                    "@type": "document",
                    "file_name": file_name,
                    "mime_type": "text/plain",
                    "document": {
                        "@type": "file",
                        "id": 10,
                        "size": size,
                        "expected_size": size,
                        "local": {
                            "path": "",
                            "is_downloading_active": false,
                            "is_downloading_completed": false,
                            "downloaded_size": 0
                        },
                        "remote": {
                            "id": "remote-note-1",
                            "unique_id": "uniq-1",
                            "is_uploading_active": false,
                            "is_uploading_completed": true,
                            "uploaded_size": size
                        }
                    }
                }
            }
        })
    }

    #[test]
    fn worker_drains_upload_queue_and_flushes_manifest_on_shutdown() {
        let tmp = tempfile::tempdir().unwrap();
        let mock = Arc::new(MockTdJson::new());
        let drive = test_drive(&mock, &tmp.path().join("acct_worker"));

        // Authenticate to Ready.
        mock.push_response("setTdlibParameters", json!({ "@type": "ok" }));
        mock.push_response(
            "getAuthorizationState",
            json!({ "@type": "authorizationStateReady" }),
        );
        mock.push_response("getMe", user_json(11, "Worker", "worker", false));
        assert_eq!(drive.init_tdlib().unwrap(), AuthState::Ready);

        // Set up existing Drive Channel & pinned Manifest responses for upload + flush.
        let chat_id = -100_999_001_i64;
        mock.push_response(
            "getChats",
            json!({ "@type": "chats", "chat_ids": [chat_id] }),
        );
        mock.push_response(
            "getChat",
            json!({
                "@type": "chat",
                "id": chat_id,
                "title": "ARC Drive",
                "type": { "@type": "chatTypeSupergroup", "supergroup_id": 999_001, "is_channel": true }
            }),
        );
        mock.push_response(
            "getSupergroupFullInfo",
            json!({
                "@type": "supergroupFullInfo",
                "description": "ARC Drive [arc-drive:v1]"
            }),
        );
        mock.push_response(
            "sendMessage",
            doc_message_json(5001, chat_id, "note.txt", 11),
        );
        // Manifest flush on shutdown: getChatPinnedMessage (none), sendMessage (manifest), pinChatMessage.
        mock.push_response(
            "getChatPinnedMessage",
            json!({ "@type": "error", "code": 404, "message": "Not Found" }),
        );
        mock.push_response(
            "sendMessage",
            json!({
                "@type": "message",
                "id": 5002,
                "chat_id": chat_id,
                "date": 1_700_000_001,
                "content": { "@type": "messageText", "text": { "text": "{}" } }
            }),
        );
        mock.push_response("pinChatMessage", json!({ "@type": "ok" }));

        let src = tmp.path().join("note.txt");
        std::fs::write(&src, b"hello world").unwrap();
        drive
            .enqueue_upload(EnqueueUpload {
                local_source_path: src,
                target_drive_path: "/note.txt".to_owned(),
                collision_policy: CollisionPolicy::Replace,
                is_live_edit: false,
            })
            .unwrap();
        assert_eq!(drive.pending_uploads_count().unwrap(), 1);

        let worker = TgWorkerHandle::start(Arc::clone(&drive), Duration::from_millis(25));
        worker.wake();

        // Wait up to 2s for worker to drain the upload queue.
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while drive.pending_uploads_count().unwrap() > 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(15));
        }
        assert_eq!(drive.pending_uploads_count().unwrap(), 0);
        assert!(drive.stat("/note.txt").is_ok());

        // Graceful shutdown flushes the pinned Manifest cleanly.
        worker.flush_and_stop(Duration::from_secs(2));
        let methods: Vec<String> = mock
            .sent_requests()
            .into_iter()
            .filter_map(|(_, v)| v.get("@type").and_then(Value::as_str).map(str::to_owned))
            .collect();
        assert!(
            methods.iter().any(|m| m == "pinChatMessage"),
            "expected shutdown flush to pin Manifest, saw: {methods:?}"
        );
    }

    #[test]
    fn startup_location_uses_tg_drive_when_local_drives_disabled() {
        assert_eq!(
            default_startup_location(false, true),
            PathBuf::from(TG_DRIVE_ROOT)
        );
        assert_eq!(
            default_startup_location(false, false),
            PathBuf::from(TG_DRIVE_ROOT)
        );
        assert_eq!(
            default_startup_location(true, false),
            crate::platform::paths::home()
        );
    }

    #[test]
    fn parent_drive_url_maps_nested_and_root_paths() {
        assert_eq!(
            parent_drive_url("/Docs/2026/report.pdf"),
            PathBuf::from("tg://drive/Docs/2026")
        );
        assert_eq!(parent_drive_url("/readme.md"), PathBuf::from("tg://drive"));
    }

    #[test]
    fn global_search_routes_to_telegram_sqlite_fts5_without_indexd() {
        let tmp = tempfile::tempdir().unwrap();
        let mock = Arc::new(MockTdJson::new());
        let drive = signed_in_test_drive(&mock, &tmp.path().join("acct_fts"));

        // Hydrate SQLite Metadata Cache + FTS5 via a pinned Manifest sync.
        let chat_id = -100_888_001_i64;
        let ts = 1_700_000_000_000_i64;
        let mut manifest = arke_remote::tg_store::Manifest::empty(ts);
        manifest.revision = 1;
        manifest
            .folders
            .push(arke_remote::tg_store::FolderEntry::new("/Docs", ts, ts).unwrap());
        manifest
            .folders
            .push(arke_remote::tg_store::FolderEntry::new("/Photos", ts, ts).unwrap());
        manifest.files.push(
            arke_remote::tg_store::FileReference::new(
                "/Docs/annual_report.pdf",
                4096,
                ts,
                None,
                101,
                "fid-101",
                None,
            )
            .unwrap(),
        );
        manifest.files.push(
            arke_remote::tg_store::FileReference::new(
                "/Photos/beach.jpg",
                8192,
                ts,
                None,
                102,
                "fid-102",
                None,
            )
            .unwrap(),
        );
        let manifest_json = manifest.to_json().unwrap();

        mock.push_response(
            "getChats",
            json!({ "@type": "chats", "chat_ids": [chat_id] }),
        );
        mock.push_response(
            "getChat",
            json!({
                "@type": "chat",
                "id": chat_id,
                "title": "ARC Drive",
                "type": { "@type": "chatTypeSupergroup", "supergroup_id": 888_001, "is_channel": true }
            }),
        );
        mock.push_response(
            "getSupergroupFullInfo",
            json!({
                "@type": "supergroupFullInfo",
                "description": "ARC Drive [arc-drive:v1]"
            }),
        );
        mock.push_response(
            "getChatPinnedMessage",
            json!({
                "@type": "message",
                "id": 900,
                "chat_id": chat_id,
                "date": 1_700_000_000,
                "content": {
                    "@type": "messageText",
                    "text": { "text": manifest_json }
                }
            }),
        );
        drive.sync().unwrap();

        // Works completely offline (no arke-indexd, no network).
        drive.set_online(false);
        let text_hits = crate::global_search::search_telegram_drive(&drive, "annual", None, 20);
        assert_eq!(text_hits.exact.len(), 1);
        assert_eq!(
            text_hits.exact[0].path,
            PathBuf::from("tg://drive/Docs/annual_report.pdf")
        );

        let ext_hits = crate::global_search::search_telegram_drive(&drive, "ext:jpg", None, 20);
        assert_eq!(ext_hits.exact.len(), 1);
        assert_eq!(
            ext_hits.exact[0].path,
            PathBuf::from("tg://drive/Photos/beach.jpg")
        );

        // Search scope labels as ARC Drive via locale key.
        rust_i18n::set_locale("en");
        assert_eq!(
            crate::explorer::scope::Scope::Computer.label_for(true),
            rust_i18n::t!("tg_drive.search_scope")
        );
        assert_eq!(
            crate::explorer::scope::Scope::Computer.label_for(true),
            "ARC Drive"
        );
    }

    #[test]
    fn collision_policy_maps_conflict_choices_and_landings() {
        use crate::explorer::Choice;
        use crate::remote_shell::{collision_policy_for_choice, collision_policy_for_landing};
        use crate::shell::Landing;

        assert_eq!(
            collision_policy_for_choice(Choice::KeepBoth),
            CollisionPolicy::KeepBoth
        );
        assert_eq!(
            collision_policy_for_choice(Choice::Replace),
            CollisionPolicy::Replace
        );
        assert_eq!(
            collision_policy_for_choice(Choice::Skip),
            CollisionPolicy::Skip
        );

        assert_eq!(
            collision_policy_for_landing(&Landing::Replaces),
            CollisionPolicy::Replace
        );
        assert_eq!(
            collision_policy_for_landing(&Landing::Duplicate),
            CollisionPolicy::KeepBoth
        );
        assert_eq!(
            collision_policy_for_landing(&Landing::Free),
            CollisionPolicy::KeepBoth
        );
        assert_eq!(
            collision_policy_for_landing(&Landing::Renamed("a (2).txt".into())),
            CollisionPolicy::KeepBoth
        );
    }

    #[test]
    fn telegram_scheme_dispatches_in_dnd_and_media_thumbnails() {
        use crate::explorer::dest_kind;
        use crate::explorer::drop_policy::DestKind;

        assert_eq!(dest_kind(Path::new("tg://drive/Docs")), DestKind::Remote);
        assert_eq!(dest_kind(Path::new("tg://drive/Inbox")), DestKind::Remote);

        let photo = arke_core::Entry::new("sunset.jpg", arke_core::EntryKind::File, 2048, None, 0);
        let key = crate::media::MediaKey::unread(Path::new("tg://drive/Photos"), &photo, true);
        assert!(
            key.is_some(),
            "tg:// media files should produce a thumbnail key"
        );
    }

    #[test]
    fn upload_tree_telegram_only_marks_completed_when_enqueued_job_finishes() {
        use crate::remote_shell::upload_tree_telegram;
        use crate::shell::OpProgress;
        use arke_core::remote::RemoteUrl;

        let tmp = tempfile::tempdir().unwrap();
        let mock = Arc::new(MockTdJson::new());
        let drive = signed_in_test_drive(&mock, &tmp.path().join("acct_move_safety"));
        let progress = OpProgress::default();

        // 1. Offline upload: must return completed = false so Move never deletes the local file.
        drive.set_online(false);
        let offline_src = tmp.path().join("offline.txt");
        std::fs::write(&offline_src, b"offline payload").unwrap();
        let offline_url = RemoteUrl::from_path(Path::new("tg://drive/offline.txt")).unwrap();
        let offline_res = upload_tree_telegram(
            &drive,
            &offline_src,
            &offline_url,
            CollisionPolicy::Replace,
            &progress,
        )
        .unwrap();
        assert!(!offline_res.completed);
        assert!(!offline_res.skipped_symlink);
        assert_eq!(drive.pending_uploads_count().unwrap(), 1);

        // 2. Online with earlier FIFO job + FLOOD_WAIT DeferredRetry on our new job:
        //    earlier job succeeds, our new job hits FLOOD_WAIT -> must return completed = false!
        drive.set_online(true);
        let chat_id = -100_777_001_i64;
        mock.push_response(
            "getChats",
            json!({ "@type": "chats", "chat_ids": [chat_id] }),
        );
        mock.push_response(
            "getChat",
            json!({
                "@type": "chat",
                "id": chat_id,
                "title": "ARC Drive",
                "type": { "@type": "chatTypeSupergroup", "supergroup_id": 777_001, "is_channel": true }
            }),
        );
        mock.push_response(
            "getSupergroupFullInfo",
            json!({
                "@type": "supergroupFullInfo",
                "description": "ARC Drive [arc-drive:v1]"
            }),
        );
        // First sendMessage completes the earlier FIFO job (`offline.txt`),
        // second sendMessage hits FLOOD_WAIT on `deferred.txt`.
        mock.push_response(
            "sendMessage",
            doc_message_json(7001, chat_id, "offline.txt", 15),
        );
        mock.push_response(
            "sendMessage",
            json!({ "@type": "error", "code": 420, "message": "FLOOD_WAIT_30" }),
        );

        let deferred_src = tmp.path().join("deferred.txt");
        std::fs::write(&deferred_src, b"deferred payload").unwrap();
        let deferred_url = RemoteUrl::from_path(Path::new("tg://drive/deferred.txt")).unwrap();
        let deferred_res = upload_tree_telegram(
            &drive,
            &deferred_src,
            &deferred_url,
            CollisionPolicy::Replace,
            &progress,
        )
        .unwrap();
        assert!(
            !deferred_res.completed,
            "DeferredRetry on the moved file must not report completed"
        );
        assert!(!deferred_res.skipped_symlink);

        // 3. Online success for the newly enqueued job itself returns completed = true.
        mock.push_response(
            "sendMessage",
            doc_message_json(7002, chat_id, "done.txt", 12),
        );
        let ok_src = tmp.path().join("done.txt");
        std::fs::write(&ok_src, b"done payload").unwrap();
        let ok_url = RemoteUrl::from_path(Path::new("tg://drive/done.txt")).unwrap();
        let ok_res = upload_tree_telegram(
            &drive,
            &ok_src,
            &ok_url,
            CollisionPolicy::Replace,
            &progress,
        )
        .unwrap();
        assert!(ok_res.completed);
        assert!(!ok_res.skipped_symlink);
    }
}
