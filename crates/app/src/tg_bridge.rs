//! Live ARC Drive runtime bridge connecting `crates/app` to [`arke_remote::tg::TelegramDrive`].
//!
//! Owns:
//! - Per-account [`TelegramDrive`] initialization at app startup (gracefully handling a missing
//!   `tdjson.dll` / `libtdjson` without crashing, per ADR-0004).
//! - [`LiveTgAuthBridge`], the concrete [`TgAuthBridge`] implementation driving Phone OTP -> 2FA
//!   and QR authentication, Drive Channel hydration, `pending_upload_count`, and
//!   `log_out_and_wipe`.
//! - [`TgWorkerHandle`], the background worker thread that drains the durable SQLite
//!   `Upload Queue` (`process_upload_queue_once`) on periodic/reconnect ticks, runs throttled
//!   `Manifest` commits (`maybe_flush_manifest`), and flushes pending `Manifest` changes on
//!   graceful app exit (`flush_manifest_now`).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use arke_remote::tg::{QueueStepOutcome, TelegramDrive, TelegramDriveConfig};
use arke_remote::tg_ffi::{AuthState, TdLibSearchConfig, UserProfile};
use arke_remote::{RemoteError, Remotes};
use gpui::{App, Global};
use parking_lot::Mutex;

use crate::tg_auth::{TgAuthBridge, TgAuthError, TgAuthState};

/// Canonical root URL for the user's ARC Drive (`Drive Channel`).
pub(crate) const TG_DRIVE_ROOT: &str = "tg://drive";

/// Canonical virtual `/Inbox` URL for unmanaged files posted directly to the `Drive Channel`.
pub(crate) const TG_INBOX_PATH: &str = "tg://drive/Inbox";

/// Canonical virtual `/.trash` URL inside the `Manifest`.
pub(crate) const TG_TRASH_PATH: &str = "tg://drive/.trash";

/// Periodic interval for background `Upload Queue` retry and throttled `Manifest` flushing.
const DEFAULT_WORKER_TICK: Duration = Duration::from_secs(5);

/// Maximum time app exit waits for a final `Manifest` flush so quitting never hangs.
const SHUTDOWN_FLUSH_TIMEOUT: Duration = Duration::from_secs(3);

/// Short poll window used by [`TgAuthBridge::poll_qr_status`] off the UI thread.
const QR_POLL_TIMEOUT_SECS: f64 = 0.25;

/// Default per-account directory under Arke's local data directory (`%LOCALAPPDATA%\Arke\arc-drive\default`
/// on Windows, `$XDG_STATE_HOME/arke/arc-drive/default` on Linux, or portable `data/arc-drive/default`).
pub(crate) fn default_account_dir() -> PathBuf {
    crate::paths::local_dir()
        .unwrap_or_else(|| std::env::temp_dir().join("arke"))
        .join("arc-drive")
        .join("default")
}

/// Builds the ADR-0004 `tdjson` library search configuration: optional `ARC_DRIVE_TDJSON_PATH` /
/// `TDJSON_PATH` override, then executable directory, then system `PATH`.
pub(crate) fn tdlib_search_config() -> TdLibSearchConfig {
    let configured = std::env::var_os("ARC_DRIVE_TDJSON_PATH")
        .or_else(|| std::env::var_os("TDJSON_PATH"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    TdLibSearchConfig::with_configured_path(configured)
}

/// Resolves the startup location when no explicit path or restored session was requested.
///
/// When `enable_local_drives` is `false` (default ARC Drive mode) and the user is signed in or
/// has an offline `Metadata Cache`, opens `tg://drive`; otherwise falls back to the local user
/// profile folder (or `tg://drive` if local drives are disabled so the auth gate can prompt).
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

/// Real [`TgAuthBridge`] implementation backed by [`Arc<TelegramDrive>`] (or a graceful
/// unavailable state when `tdjson.dll` is missing).
pub(crate) struct LiveTgAuthBridge {
    drive: Option<Arc<TelegramDrive>>,
    remotes: Option<Arc<Remotes>>,
    init_error: Option<String>,
    last_phone: Mutex<Option<String>>,
}

impl LiveTgAuthBridge {
    /// Wraps a live [`TelegramDrive`] (including `MockTdJson`-backed instances in tests).
    pub(crate) fn new(drive: Arc<TelegramDrive>, remotes: Option<Arc<Remotes>>) -> Self {
        Self {
            drive: Some(drive),
            remotes,
            init_error: None,
            last_phone: Mutex::new(None),
        }
    }

    /// Creates a bridge that reports a clean error when `tdjson.dll` could not be loaded so the
    /// app starts normally without crashing.
    pub(crate) fn unavailable(reason: impl Into<String>) -> Self {
        Self {
            drive: None,
            remotes: None,
            init_error: Some(reason.into()),
            last_phone: Mutex::new(None),
        }
    }

    fn require_drive(&self) -> Result<&Arc<TelegramDrive>, TgAuthError> {
        self.drive.as_ref().ok_or_else(|| {
            TgAuthError::Backend(
                self.init_error
                    .clone()
                    .unwrap_or_else(|| "Telegram Drive backend is unavailable".to_owned()),
            )
        })
    }

    fn ensure_initialized(drive: &TelegramDrive) -> Result<AuthState, TgAuthError> {
        if !drive.is_online() {
            return Ok(drive.auth_state());
        }
        if drive.auth_state() == AuthState::WaitTdlibParameters {
            return drive.init_tdlib().map_err(map_remote_error);
        }
        Ok(drive.auth_state())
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
                    .last_phone
                    .lock()
                    .clone()
                    .or(code_type)
                    .unwrap_or_else(|| "Telegram".to_owned());
                Ok(TgAuthState::WaitCode { destination })
            }
            AuthState::WaitPassword { password_hint, .. } => Ok(TgAuthState::WaitPassword {
                hint: (!password_hint.trim().is_empty()).then_some(password_hint),
            }),
            AuthState::Ready => {
                if let Some(remotes) = &self.remotes {
                    remotes.set_telegram(Some(Arc::clone(drive)));
                }
                if drive.is_online()
                    && drive.drive_channel().is_none()
                    && let Err(err) = drive.sync()
                {
                    log::warn!("initial ARC Drive sync deferred: {err}");
                }
                let profile = drive.user_profile();
                Ok(TgAuthState::Ready {
                    account_label: format_account_label(profile.as_ref()),
                })
            }
            AuthState::LoggingOut
            | AuthState::Closing
            | AuthState::Closed
            | AuthState::Unknown(_) => Ok(TgAuthState::WaitPhoneNumber),
        }
    }
}

impl TgAuthBridge for LiveTgAuthBridge {
    fn auth_state(&self) -> Result<TgAuthState, TgAuthError> {
        let Some(drive) = &self.drive else {
            return Ok(TgAuthState::Offline {
                reason: self.init_error.clone(),
            });
        };
        if !drive.is_online() {
            return Ok(TgAuthState::Offline { reason: None });
        }
        let state = if drive.auth_state() == AuthState::WaitTdlibParameters {
            drive.init_tdlib()
        } else {
            drive.refresh_auth_state()
        };
        match state {
            Ok(state) => self.map_auth_state(drive, state),
            Err(RemoteError::Unreachable(reason) | RemoteError::NoSuchHost(reason)) => {
                Ok(TgAuthState::Offline {
                    reason: Some(reason),
                })
            }
            Err(err @ (RemoteError::Timeout | RemoteError::Lost)) => Ok(TgAuthState::Offline {
                reason: Some(err.to_string()),
            }),
            Err(err) => Err(map_remote_error(err)),
        }
    }

    fn submit_phone(&self, phone: &str) -> Result<TgAuthState, TgAuthError> {
        let drive = self.require_drive()?;
        *self.last_phone.lock() = Some(phone.to_owned());
        let _ = Self::ensure_initialized(drive)?;
        let state = drive.submit_phone_number(phone).map_err(map_remote_error)?;
        self.map_auth_state(drive, state)
    }

    fn request_qr_code(&self) -> Result<TgAuthState, TgAuthError> {
        let drive = self.require_drive()?;
        let _ = Self::ensure_initialized(drive)?;
        let link = drive.request_qr_login().map_err(map_remote_error)?;
        Ok(TgAuthState::WaitQrCode { link })
    }

    fn poll_qr_status(&self) -> Result<TgAuthState, TgAuthError> {
        let drive = self.require_drive()?;
        let state = drive
            .poll_auth_state(QR_POLL_TIMEOUT_SECS)
            .map_err(map_remote_error)?;
        self.map_auth_state(drive, state)
    }

    fn submit_code(&self, code: &str) -> Result<TgAuthState, TgAuthError> {
        let drive = self.require_drive()?;
        let state = drive.submit_auth_code(code).map_err(map_remote_error)?;
        self.map_auth_state(drive, state)
    }

    fn submit_password(&self, password: &str) -> Result<TgAuthState, TgAuthError> {
        let drive = self.require_drive()?;
        let state = drive
            .submit_2fa_password(password)
            .map_err(map_remote_error)?;
        self.map_auth_state(drive, state)
    }

    fn pending_upload_count(&self) -> Result<usize, TgAuthError> {
        let Some(drive) = &self.drive else {
            return Ok(0);
        };
        let count = drive.pending_uploads_count().map_err(map_remote_error)?;
        Ok(usize::try_from(count).unwrap_or(usize::MAX))
    }

    fn log_out_and_wipe(&self) -> Result<(), TgAuthError> {
        let drive = self.require_drive()?;
        let _ = drive.logout(true).map_err(map_remote_error)?;
        if let Some(remotes) = &self.remotes {
            remotes.set_telegram(None);
        }
        *self.last_phone.lock() = None;
        Ok(())
    }
}

enum WorkerCmd {
    Wake,
    Shutdown(flume::Sender<()>),
}

/// Handle to the ARC Drive background worker thread that processes the durable SQLite
/// `Upload Queue` and flushes throttled `Manifest` commits.
pub(crate) struct TgWorkerHandle {
    tx: flume::Sender<WorkerCmd>,
}

impl TgWorkerHandle {
    /// Spawns the background worker thread on `drive` ticking every `tick`.
    pub(crate) fn start(drive: Arc<TelegramDrive>, tick: Duration) -> Self {
        let (tx, rx) = flume::unbounded::<WorkerCmd>();
        crate::explorer::spawn_thread("tg-drive-worker", move || {
            run_worker_loop(&drive, tick, &rx);
        });
        Self { tx }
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

fn run_worker_loop(drive: &TelegramDrive, tick: Duration, rx: &flume::Receiver<WorkerCmd>) {
    loop {
        match rx.recv_timeout(tick) {
            Ok(WorkerCmd::Wake) | Err(flume::RecvTimeoutError::Timeout) => {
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
    bridge: Arc<dyn TgAuthBridge>,
    drive: Option<Arc<TelegramDrive>>,
    worker: Option<TgWorkerHandle>,
    has_cached_metadata: bool,
}

impl Global for TgRuntime {}

impl TgRuntime {
    /// Initializes [`TelegramDrive`] at startup, wires it into `remotes`, spawns the background
    /// upload/manifest worker, and stores [`TgRuntime`] as a GPUI global.
    ///
    /// Never panics or aborts startup if `tdjson.dll` / `libtdjson` is missing: instead records
    /// an unavailable [`LiveTgAuthBridge`] so the UI can show a clean diagnostic and offline
    /// option.
    pub(crate) fn init(remotes: &Arc<Remotes>, cx: &mut App) {
        let account_dir = default_account_dir();
        let has_cached_metadata = account_dir.join("metadata.db").is_file();
        let search = tdlib_search_config();
        let config = TelegramDriveConfig::new(&account_dir);

        match TelegramDrive::from_dynamic(&search, config) {
            Ok(drive) => {
                let drive = Arc::new(drive);
                if let Err(err) = drive.init_tdlib() {
                    log::warn!("ARC Drive TDLib init at startup: {err}");
                }
                remotes.set_telegram(Some(Arc::clone(&drive)));
                let worker = TgWorkerHandle::start(Arc::clone(&drive), DEFAULT_WORKER_TICK);
                let bridge: Arc<dyn TgAuthBridge> = Arc::new(LiveTgAuthBridge::new(
                    Arc::clone(&drive),
                    Some(Arc::clone(remotes)),
                ));
                cx.set_global(Self {
                    bridge,
                    drive: Some(drive),
                    worker: Some(worker),
                    has_cached_metadata,
                });
            }
            Err(err) => {
                let reason = err.to_string();
                log::warn!("ARC Drive TDLib unavailable at startup: {reason}");
                let bridge: Arc<dyn TgAuthBridge> = Arc::new(LiveTgAuthBridge::unavailable(reason));
                cx.set_global(Self {
                    bridge,
                    drive: None,
                    worker: None,
                    has_cached_metadata,
                });
            }
        }
    }

    /// Returns the active [`TgAuthBridge`] if [`Self::init`] ran.
    pub(crate) fn bridge(cx: &App) -> Option<Arc<dyn TgAuthBridge>> {
        cx.try_global::<Self>().map(|rt| Arc::clone(&rt.bridge))
    }

    /// Returns the active [`TelegramDrive`], if TDLib loaded.
    pub(crate) fn drive(cx: &App) -> Option<Arc<TelegramDrive>> {
        cx.try_global::<Self>()
            .and_then(|rt| rt.drive.as_ref().map(Arc::clone))
    }

    /// Whether the user is already authenticated (`AuthState::Ready`) or has an offline
    /// `Metadata Cache` on disk so `tg://drive` can open directly.
    pub(crate) fn has_session_or_cache(cx: &App) -> bool {
        cx.try_global::<Self>().is_some_and(|rt| {
            rt.has_cached_metadata
                || rt
                    .drive
                    .as_ref()
                    .is_some_and(|d| d.auth_state() == AuthState::Ready)
        })
    }

    /// Whether startup should present the Telegram sign-in gate (`TgAuthView`): true when
    /// `TgRuntime` is active, local drives are disabled, and the user is neither authenticated
    /// nor holding an offline `Metadata Cache`.
    pub(crate) fn needs_auth_gate(local_drives: bool, cx: &App) -> bool {
        if local_drives {
            return false;
        }
        let Some(rt) = cx.try_global::<Self>() else {
            return false;
        };
        match rt.drive.as_ref() {
            // TDLib loaded: the gate shows until the session is Ready. The sign-in view starts
            // TDLib (`setTdlibParameters`), which restores a saved session by itself; a cached
            // `metadata.db` alone proves no session (an earlier unsigned run leaves one too).
            Some(drive) => drive.auth_state() != AuthState::Ready,
            // TDLib missing: only an offline Metadata Cache makes the drive browsable.
            None => !rt.has_cached_metadata,
        }
    }

    /// Wakes the background upload/manifest worker immediately (e.g., after live-edit save-back
    /// or upload enqueue).
    pub(crate) fn wake_worker(cx: &App) {
        if let Some(worker) = cx.try_global::<Self>().and_then(|rt| rt.worker.as_ref()) {
            worker.wake();
        }
    }

    /// Flushes any dirty `Manifest` changes to Telegram and stops the background worker cleanly
    /// on app exit.
    pub(crate) fn shutdown(cx: &App) {
        if let Some(worker) = cx.try_global::<Self>().and_then(|rt| rt.worker.as_ref()) {
            worker.flush_and_stop(SHUTDOWN_FLUSH_TIMEOUT);
        }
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
        bridge.log_out_and_wipe().unwrap();
        assert!(remotes.telegram().is_none());
        assert!(!acct_dir.exists());
    }

    #[test]
    fn unavailable_bridge_reports_offline_without_panicking() {
        let bridge = LiveTgAuthBridge::unavailable("tdjson.dll not found");
        assert_eq!(
            bridge.auth_state().unwrap(),
            TgAuthState::Offline {
                reason: Some("tdjson.dll not found".to_owned()),
            }
        );
        assert_eq!(bridge.pending_upload_count().unwrap(), 0);
        assert!(bridge.submit_phone("+15550100199").is_err());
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
