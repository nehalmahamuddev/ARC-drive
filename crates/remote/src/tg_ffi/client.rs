//! High-level typed Telegram protocol client built on top of [`TdJsonTransport`].
//!
//! Covers authentication (phone + OTP + 2FA + QR + logout), `getMe` Premium detection (2 GB vs
//! 4 GB limit per ADR-0003), Drive Channel discovery & auto-creation (ADR-0001), and lossless
//! document / Manifest operations.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use parking_lot::{Condvar, Mutex};
use serde_json::{Value, json};

use crate::tg_ffi::error::{TdError, TdResult, max_file_size, validate_file_size};
use crate::tg_ffi::loader::{DynamicTdJson, TdLibSearchConfig};
use crate::tg_ffi::transport::{ClientId, TdJsonTransport};
use crate::tg_ffi::types::{
    AuthState, DEFAULT_DRIVE_CHANNEL_DESCRIPTION, DRIVE_CHANNEL_SIGNATURE, DRIVE_CHANNEL_TITLE,
    DownloadOptions, DriveChannel, TdFile, TdMessage, TdlibParameters, UploadDocumentRequest,
    UserProfile,
};

/// Maximum number of unsolicited TDLib updates buffered before dropping the oldest entry.
const MAX_BUFFERED_UPDATES: usize = 1024;

/// Maximum number of early `updateMessageSendSucceeded`/`Failed` outcomes retained in
/// `recent_sends` so noisy channels cannot evict them from the shared `updates` ring buffer.
const MAX_RECENT_SENDS: usize = 256;

/// Maximum number of non-title-matching channels probed via `getSupergroupFullInfo` during Drive
/// Channel discovery so accounts subscribed to hundreds of public channels do not stall for 30s.
const MAX_FALLBACK_CHANNEL_PROBES: usize = 15;

/// Extended transfer timeout (30 minutes) used for real document uploads and synchronous downloads.
const LARGE_TRANSFER_TIMEOUT: Duration = Duration::from_mins(30);

type PendingSendOutcome = Result<Value, TdError>;

/// Timing configuration for [`TdClient`] request/response polling.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TdClientConfig {
    /// Maximum wall-clock time to wait for a correlated `@extra` response.
    pub request_timeout: Duration,
    /// Per-call timeout (seconds) passed to `td_receive` inside the polling loop.
    pub receive_poll_secs: f64,
}

impl Default for TdClientConfig {
    fn default() -> Self {
        Self {
            request_timeout: Duration::from_secs(30),
            receive_poll_secs: 0.25,
        }
    }
}

/// Real-time byte progress and cancellation observer for an in-flight TDLib document upload.
pub trait UploadProgressObserver: Send + Sync {
    /// Called monotonically as TDLib streams `updateFile` upload progress (`uploaded <= total`).
    fn on_progress(&self, uploaded: u64, total: u64);

    /// Returns `true` when the user has requested cancellation of this upload.
    fn is_cancelled(&self) -> bool;
}

struct ClientState {
    auth_state: AuthState,
    is_premium: Option<bool>,
    updates: VecDeque<Value>,
    /// In-flight `@extra` request keys mapped to their delivered response (`None` while waiting).
    pending: HashMap<String, Option<Value>>,
    /// In-flight `(chat_id, provisional_message_id)` sends awaiting `updateMessageSendSucceeded`
    /// or `updateMessageSendFailed`.
    pending_sends: HashMap<(i64, i64), Option<PendingSendOutcome>>,
    /// Early `updateMessageSendSucceeded`/`Failed` outcomes that arrived before `pending_sends`
    /// was registered, isolated from `updates` so noisy channels cannot evict them.
    recent_sends: HashMap<(i64, i64), PendingSendOutcome>,
    recent_send_order: VecDeque<(i64, i64)>,
    /// In-flight TDLib `file_id` uploads mapped to their monotonic `uploaded_size` atomic counter.
    pending_uploads: HashMap<i32, Arc<AtomicU64>>,
    /// True while a thread is actively blocked inside `transport.receive(...)`.
    receiving: bool,
}

/// Thread-safe, blocking high-level Telegram client over [`TdJsonTransport`].
///
/// Blocking calls are intended to run on background worker threads (matching `arke-remote`'s
/// architecture); every request enforces [`TdClientConfig::request_timeout`], and concurrent
/// requests across threads are safely correlated by `@extra`.
pub struct TdClient {
    transport: Arc<dyn TdJsonTransport>,
    client_id: ClientId,
    next_extra: AtomicU64,
    config: TdClientConfig,
    state: Mutex<ClientState>,
    notify: Condvar,
}

/// Ensures an in-flight `@extra` key is removed from `ClientState::pending` even on error/timeout.
struct PendingGuard<'a> {
    client: &'a TdClient,
    extra: String,
    active: bool,
}

impl<'a> PendingGuard<'a> {
    fn new(client: &'a TdClient, extra: String) -> Self {
        Self {
            client,
            extra,
            active: true,
        }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let mut state = self.client.state.lock();
            state.pending.remove(&self.extra);
            drop(state);
        }
    }
}

/// Ensures an in-flight `(chat_id, old_message_id)` key is removed from `pending_sends` on drop.
struct PendingSendGuard<'a> {
    client: &'a TdClient,
    key: (i64, i64),
    active: bool,
}

impl<'a> PendingSendGuard<'a> {
    fn new(client: &'a TdClient, key: (i64, i64)) -> Self {
        Self {
            client,
            key,
            active: true,
        }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for PendingSendGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let mut state = self.client.state.lock();
            state.pending_sends.remove(&self.key);
            drop(state);
        }
    }
}

/// Ensures an in-flight `file_id` progress counter is removed from `pending_uploads` on drop.
struct PendingUploadGuard<'a> {
    client: &'a TdClient,
    file_id: i32,
}

impl Drop for PendingUploadGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.client.state.lock();
        state.pending_uploads.remove(&self.file_id);
        drop(state);
    }
}

/// Ensures `ClientState::receiving` is always cleared and waiters notified when a receive call
/// exits (including on error or panic).
struct ReceivingGuard<'a> {
    client: &'a TdClient,
}

impl Drop for ReceivingGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.client.state.lock();
        state.receiving = false;
        drop(state);
        self.client.notify.notify_all();
    }
}

impl std::fmt::Debug for TdClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.state.lock();
        f.debug_struct("TdClient")
            .field("client_id", &self.client_id)
            .field("auth_state", &state.auth_state)
            .field("is_premium", &state.is_premium)
            .finish_non_exhaustive()
    }
}

impl TdClient {
    /// Creates a new client backed by `transport` with default timeouts.
    pub fn new(transport: Arc<dyn TdJsonTransport>) -> TdResult<Self> {
        Self::with_config(transport, TdClientConfig::default())
    }

    /// Creates a new client backed by `transport` with explicit timeout configuration.
    pub fn with_config(
        transport: Arc<dyn TdJsonTransport>,
        config: TdClientConfig,
    ) -> TdResult<Self> {
        let client_id = transport.create_client_id()?;
        Ok(Self {
            transport,
            client_id,
            next_extra: AtomicU64::new(1),
            config,
            state: Mutex::new(ClientState {
                auth_state: AuthState::WaitTdlibParameters,
                is_premium: None,
                updates: VecDeque::new(),
                pending: HashMap::new(),
                pending_sends: HashMap::new(),
                recent_sends: HashMap::new(),
                recent_send_order: VecDeque::new(),
                pending_uploads: HashMap::new(),
                receiving: false,
            }),
            notify: Condvar::new(),
        })
    }

    /// Dynamically loads TDLib using the default ADR-0004 search order and creates a client.
    pub fn from_dynamic_default() -> TdResult<Self> {
        let dynamic = DynamicTdJson::load_default()?;
        Self::new(Arc::new(dynamic))
    }

    /// Dynamically loads TDLib using `search` configuration and creates a client.
    pub fn from_dynamic(search: &TdLibSearchConfig) -> TdResult<Self> {
        let dynamic = DynamicTdJson::load(search)?;
        Self::new(Arc::new(dynamic))
    }

    /// Returns the TDLib client ID allocated by `td_create_client_id`.
    pub const fn client_id(&self) -> ClientId {
        self.client_id
    }

    /// Returns the most recently observed [`AuthState`].
    pub fn auth_state(&self) -> AuthState {
        self.state.lock().auth_state.clone()
    }

    /// Returns whether the authenticated account is known to have Telegram Premium.
    ///
    /// Defaults to `false` (2 GB limit) until [`Self::get_me`] reports `is_premium == true`.
    pub fn is_premium(&self) -> bool {
        self.state.lock().is_premium.unwrap_or(false)
    }

    /// Returns the active per-file upload size limit in bytes (2 GB standard vs 4 GB Premium).
    pub fn max_file_size(&self) -> u64 {
        max_file_size(self.is_premium())
    }

    /// Sets TDLib's internal log verbosity synchronously via `td_execute`.
    pub fn set_log_verbosity(&self, new_verbosity_level: i32) -> TdResult<()> {
        let resp = self.execute_raw(json!({
            "@type": "setLogVerbosityLevel",
            "new_verbosity_level": new_verbosity_level,
        }))?;
        if let Some(val) = resp {
            check_td_error(&val)?;
        }
        Ok(())
    }

    /// Executes a synchronous TDLib JSON request (`td_execute`).
    pub fn execute_raw(&self, request: Value) -> TdResult<Option<Value>> {
        let payload = serde_json::to_string(&request)?;
        let Some(raw) = self.transport.execute(&payload)? else {
            return Ok(None);
        };
        let parsed: Value = serde_json::from_str(&raw)?;
        check_td_error(&parsed)?;
        Ok(Some(parsed))
    }

    /// Sends a JSON request tagged with a unique `@extra` token and waits for the correlated
    /// response, safely routing concurrent in-flight responses and unsolicited updates across
    /// threads.
    pub fn request_raw(&self, method: &str, request: Value) -> TdResult<Value> {
        self.request_raw_with_timeout(method, request, self.config.request_timeout)
    }

    fn upload_timeout(&self) -> Duration {
        if self.config.request_timeout >= Duration::from_secs(5) {
            self.config.request_timeout.max(LARGE_TRANSFER_TIMEOUT)
        } else {
            self.config.request_timeout
        }
    }

    fn request_raw_with_timeout(
        &self,
        method: &str,
        mut request: Value,
        timeout: Duration,
    ) -> TdResult<Value> {
        let seq = self.next_extra.fetch_add(1, Ordering::Relaxed);
        let extra = format!("arc-{seq}");

        if let Some(obj) = request.as_object_mut() {
            obj.entry("@type".to_owned())
                .or_insert_with(|| Value::from(method));
            obj.insert("@extra".to_owned(), Value::from(extra.clone()));
        } else {
            return Err(TdError::InvalidRequest(
                "TDLib request payload must be a JSON object".to_owned(),
            ));
        }

        let payload = serde_json::to_string(&request)?;

        // Register `@extra` before sending so any concurrent receiver thread immediately routes
        // the correlated response to us rather than treating it as an unsolicited update.
        {
            let mut state = self.state.lock();
            state.pending.insert(extra.clone(), None);
        }
        let mut pending_guard = PendingGuard::new(self, extra.clone());

        self.transport.send(self.client_id, &payload)?;

        let deadline = Instant::now() + timeout;
        loop {
            let received_now = {
                let mut state = self.state.lock();
                if let Some(resp) = state.pending.get_mut(&extra).and_then(Option::take) {
                    state.pending.remove(&extra);
                    drop(state);
                    pending_guard.disarm();
                    check_td_error(&resp)?;
                    return Ok(resp);
                }

                let now = Instant::now();
                if now >= deadline {
                    return Err(TdError::Timeout {
                        method: method.to_owned(),
                    });
                }

                if state.receiving {
                    self.notify.wait_until(&mut state, deadline);
                    continue;
                }

                state.receiving = true;
                drop(state);
                let remaining = deadline.saturating_duration_since(now);
                remaining.as_secs_f64().min(self.config.receive_poll_secs)
            };

            let got_message = self.pump_receive_holding_flag(received_now)?;
            if !got_message {
                let now = Instant::now();
                if now >= deadline {
                    return Err(TdError::Timeout {
                        method: method.to_owned(),
                    });
                }
                let sleep_for = deadline
                    .saturating_duration_since(now)
                    .min(Duration::from_millis(1));
                std::thread::sleep(sleep_for);
            }
        }
    }

    /// Polls `td_receive` once (plus any immediately queued messages) to process incoming updates
    /// such as `updateAuthorizationState` or `updateFile`.
    ///
    /// Any incoming response matching an in-flight `@extra` request from another thread is routed
    /// to that waiter rather than returned here.
    pub fn poll_updates(&self, timeout_secs: f64) -> TdResult<Vec<Value>> {
        let mut received = Vec::new();
        let deadline = Instant::now()
            + Duration::from_secs_f64(if timeout_secs.is_finite() && timeout_secs > 0.0 {
                timeout_secs
            } else {
                0.0
            });

        // Wait briefly for our turn to receive if another thread is already polling `td_receive`.
        {
            let mut state = self.state.lock();
            while state.receiving {
                if Instant::now() >= deadline {
                    return Ok(received);
                }
                self.notify.wait_until(&mut state, deadline);
            }
            state.receiving = true;
        }
        let recv_guard = ReceivingGuard { client: self };

        let first_wait = deadline
            .saturating_duration_since(Instant::now())
            .as_secs_f64();
        if let Some(raw) = self.transport.receive(first_wait)? {
            let msg: Value = serde_json::from_str(&raw)?;
            if let Some(unsolicited) = self.route_incoming_message(msg) {
                received.push(unsolicited);
            }

            while let Some(next_raw) = self.transport.receive(0.0)? {
                let next_msg: Value = serde_json::from_str(&next_raw)?;
                if let Some(unsolicited) = self.route_incoming_message(next_msg) {
                    received.push(unsolicited);
                }
            }
        }

        drop(recv_guard);
        Ok(received)
    }

    /// Drains all buffered unsolicited updates collected during previous requests or polls.
    pub fn drain_updates(&self) -> Vec<Value> {
        let mut state = self.state.lock();
        state.updates.drain(..).collect()
    }

    // ─── Auth state machine ───────────────────────────────────────────────────────────────────

    /// Queries the current authorization state via `getAuthorizationState` and updates the cached
    /// state.
    pub fn get_authorization_state(&self) -> TdResult<AuthState> {
        let resp = self.request_raw(
            "getAuthorizationState",
            json!({ "@type": "getAuthorizationState" }),
        )?;
        let parsed = AuthState::from_td_json(&resp)?;
        self.state.lock().auth_state = parsed.clone();
        Ok(parsed)
    }

    /// Configures TDLib with the application's API credentials and per-account database directory
    /// (`setTdlibParameters`).
    pub fn set_tdlib_parameters(&self, params: &TdlibParameters) -> TdResult<()> {
        let files_directory = params
            .files_directory
            .as_ref()
            .map_or_default(|p| p.to_string_lossy().into_owned());

        let resp = self.request_raw(
            "setTdlibParameters",
            json!({
                "@type": "setTdlibParameters",
                "use_test_dc": params.use_test_dc,
                "database_directory": params.database_directory.to_string_lossy(),
                "files_directory": files_directory,
                "database_encryption_key": "",
                "use_file_database": params.use_file_database,
                "use_chat_info_database": params.use_chat_info_database,
                "use_message_database": params.use_message_database,
                "use_secret_chats": params.use_secret_chats,
                "api_id": params.api_id,
                "api_hash": params.api_hash,
                "system_language_code": params.system_language_code,
                "device_model": params.device_model,
                "application_version": params.application_version,
            }),
        )?;
        expect_ok(&resp)
    }

    /// Submits the user's phone number (`setAuthenticationPhoneNumber`).
    pub fn set_authentication_phone_number(&self, phone_number: &str) -> TdResult<()> {
        let resp = self.request_raw(
            "setAuthenticationPhoneNumber",
            json!({
                "@type": "setAuthenticationPhoneNumber",
                "phone_number": phone_number,
                "settings": {
                    "@type": "phoneNumberAuthenticationSettings",
                    "allow_flash_call": false,
                    "allow_missed_call": false,
                    "is_current_phone_number": false,
                    "allow_sms_retriever_api": false,
                },
            }),
        )?;
        expect_ok(&resp)
    }

    /// Submits the SMS/Telegram OTP verification code (`checkAuthenticationCode`).
    pub fn check_authentication_code(&self, code: &str) -> TdResult<()> {
        let resp = self.request_raw(
            "checkAuthenticationCode",
            json!({
                "@type": "checkAuthenticationCode",
                "code": code,
            }),
        )?;
        expect_ok(&resp)
    }

    /// Submits the account's 2FA cloud password (`checkAuthenticationPassword`).
    pub fn check_authentication_password(&self, password: &str) -> TdResult<()> {
        let resp = self.request_raw(
            "checkAuthenticationPassword",
            json!({
                "@type": "checkAuthenticationPassword",
                "password": password,
            }),
        )?;
        expect_ok(&resp)
    }

    /// Requests QR code authentication (`requestQrCodeAuthentication`) and waits until TDLib
    /// emits `authorizationStateWaitOtherDeviceConfirmation` carrying the `tg://login?token=...`
    /// URL.
    pub fn request_qr_code_authentication(&self, other_user_ids: &[i64]) -> TdResult<String> {
        let resp = self.request_raw(
            "requestQrCodeAuthentication",
            json!({
                "@type": "requestQrCodeAuthentication",
                "other_user_ids": other_user_ids,
            }),
        )?;
        expect_ok(&resp)?;

        if let AuthState::WaitOtherDeviceConfirmation { link } = self.auth_state()
            && !link.is_empty()
        {
            return Ok(link);
        }

        let deadline = Instant::now() + self.config.request_timeout;
        loop {
            let poll_secs = {
                let mut state = self.state.lock();
                if let AuthState::WaitOtherDeviceConfirmation { link } = &state.auth_state
                    && !link.is_empty()
                {
                    return Ok(link.clone());
                }

                let now = Instant::now();
                if now >= deadline {
                    return Err(TdError::Timeout {
                        method: "requestQrCodeAuthentication(link)".to_owned(),
                    });
                }

                if state.receiving {
                    self.notify.wait_until(&mut state, deadline);
                    continue;
                }

                state.receiving = true;
                drop(state);
                deadline
                    .saturating_duration_since(now)
                    .as_secs_f64()
                    .min(self.config.receive_poll_secs)
            };

            let got_message = self.pump_receive_holding_flag(poll_secs)?;
            if !got_message {
                let now = Instant::now();
                if now >= deadline {
                    return Err(TdError::Timeout {
                        method: "requestQrCodeAuthentication(link)".to_owned(),
                    });
                }
                let sleep_for = deadline
                    .saturating_duration_since(now)
                    .min(Duration::from_millis(1));
                std::thread::sleep(sleep_for);
            }
        }
    }

    /// Logs out of the current Telegram account (`logOut`) and clears cached user state.
    pub fn log_out(&self) -> TdResult<()> {
        let resp = self.request_raw("logOut", json!({ "@type": "logOut" }))?;
        expect_ok(&resp)?;
        let mut state = self.state.lock();
        state.is_premium = None;
        if state.auth_state == AuthState::Ready {
            state.auth_state = AuthState::LoggingOut;
        }
        drop(state);
        Ok(())
    }

    /// Requests TDLib to close this client instance (`close`) without revoking the session.
    pub fn close(&self) -> TdResult<()> {
        let resp = self.request_raw("close", json!({ "@type": "close" }))?;
        expect_ok(&resp)?;
        let mut state = self.state.lock();
        if state.auth_state != AuthState::Closed {
            state.auth_state = AuthState::Closing;
        }
        drop(state);
        Ok(())
    }

    /// Pumps incoming TDLib updates until this client reaches [`AuthState::Closed`] or `timeout`
    /// elapses.
    ///
    /// Should be called after [`Self::log_out`] or [`Self::close`] before deleting `<account_dir>`
    /// or creating a new client on the same database directory, so TDLib finishes flushing and
    /// releasing `td.binlog` and drains its shutdown `updateAuthorizationState` events.
    pub fn wait_until_closed(&self, timeout: Duration) -> bool {
        if self.auth_state() == AuthState::Closed {
            return true;
        }
        let deadline = Instant::now() + timeout;
        loop {
            if self.auth_state() == AuthState::Closed {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let remaining = deadline.saturating_duration_since(now);
            let poll_secs = remaining.as_secs_f64().min(self.config.receive_poll_secs);
            match self.poll_updates(poll_secs) {
                Ok(updates) => {
                    if self.auth_state() == AuthState::Closed {
                        return true;
                    }
                    if updates.is_empty() {
                        let sleep_for = deadline
                            .saturating_duration_since(Instant::now())
                            .min(Duration::from_millis(5));
                        if sleep_for.is_zero() {
                            return self.auth_state() == AuthState::Closed;
                        }
                        std::thread::sleep(sleep_for);
                    }
                }
                Err(_) => return self.auth_state() == AuthState::Closed,
            }
        }
    }

    /// Fetches the authenticated user's profile (`getMe`) and caches `is_premium` so subsequent
    /// uploads enforce Telegram's 2 GB vs 4 GB native limit (ADR-0003).
    pub fn get_me(&self) -> TdResult<UserProfile> {
        let resp = self.request_raw("getMe", json!({ "@type": "getMe" }))?;
        let profile = UserProfile::from_td_json(&resp)?;
        self.state.lock().is_premium = Some(profile.is_premium);
        Ok(profile)
    }

    // ─── Drive Channel discovery & creation (ADR-0001) ────────────────────────────────────────

    /// Scans the user's chats (`getChats` -> `getChat` -> `getSupergroupFullInfo`) to locate an
    /// existing private Drive Channel whose description contains `[arc-drive:v1]` (ADR-0001).
    pub fn discover_drive_channel(&self, chat_list_limit: i32) -> TdResult<Option<DriveChannel>> {
        let chat_list_resp = self.request_raw(
            "getChats",
            json!({
                "@type": "getChats",
                "chat_list": { "@type": "chatListMain" },
                "limit": chat_list_limit,
            }),
        )?;

        let chat_ids = chat_list_resp
            .get("chat_ids")
            .and_then(Value::as_array)
            .ok_or_else(|| TdError::UnexpectedResponse {
                expected: "chats.chat_ids",
                actual: chat_list_resp.to_string(),
            })?;

        let mut title_matches = Vec::new();
        let mut fallbacks = Vec::new();

        for id_val in chat_ids {
            let Some(chat_id) = id_val.as_i64() else {
                continue;
            };

            let chat_info = self.request_raw(
                "getChat",
                json!({
                    "@type": "getChat",
                    "chat_id": chat_id,
                }),
            )?;

            let Some(chat_type) = chat_info.get("type") else {
                continue;
            };
            let is_supergroup =
                chat_type.get("@type").and_then(Value::as_str) == Some("chatTypeSupergroup");
            let is_channel = chat_type
                .get("is_channel")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !is_supergroup || !is_channel {
                continue;
            }

            let Some(supergroup_id) = chat_type.get("supergroup_id").and_then(Value::as_i64) else {
                continue;
            };
            let title = chat_info
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or(DRIVE_CHANNEL_TITLE)
                .to_owned();

            if title
                .to_ascii_lowercase()
                .contains(&DRIVE_CHANNEL_TITLE.to_ascii_lowercase())
            {
                title_matches.push((chat_id, supergroup_id, title));
            } else if fallbacks.len() < MAX_FALLBACK_CHANNEL_PROBES {
                fallbacks.push((chat_id, supergroup_id, title));
            }
        }

        for (chat_id, supergroup_id, title) in title_matches.into_iter().chain(fallbacks) {
            let Ok(full_info) = self.request_raw(
                "getSupergroupFullInfo",
                json!({
                    "@type": "getSupergroupFullInfo",
                    "supergroup_id": supergroup_id,
                }),
            ) else {
                continue;
            };
            let description = full_info
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();

            if description.contains(DRIVE_CHANNEL_SIGNATURE) {
                return Ok(Some(DriveChannel {
                    chat_id,
                    supergroup_id,
                    title,
                    description,
                }));
            }
        }

        Ok(None)
    }

    /// Creates a new dedicated private Drive Channel (`createNewSupergroupChat` with
    /// `is_channel: true`, title `"ARC Drive"`, and description containing `[arc-drive:v1]`).
    pub fn create_drive_channel(
        &self,
        title: Option<&str>,
        description: Option<&str>,
    ) -> TdResult<DriveChannel> {
        let final_title = title.unwrap_or(DRIVE_CHANNEL_TITLE);
        let final_description = match description {
            Some(desc) if desc.contains(DRIVE_CHANNEL_SIGNATURE) => desc.to_owned(),
            Some(desc) if !desc.is_empty() => format!("{desc} {DRIVE_CHANNEL_SIGNATURE}"),
            _ => DEFAULT_DRIVE_CHANNEL_DESCRIPTION.to_owned(),
        };

        let chat_resp = self.request_raw(
            "createNewSupergroupChat",
            json!({
                "@type": "createNewSupergroupChat",
                "title": final_title,
                "is_forum": false,
                "is_channel": true,
                "description": final_description,
                "message_auto_delete_time": 0,
                "for_import": false,
            }),
        )?;

        let chat_id = chat_resp.get("id").and_then(Value::as_i64).ok_or_else(|| {
            TdError::UnexpectedResponse {
                expected: "chat.id",
                actual: chat_resp.to_string(),
            }
        })?;
        let supergroup_id = chat_resp
            .get("type")
            .and_then(|t| t.get("supergroup_id"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let returned_title = chat_resp
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or(final_title)
            .to_owned();

        Ok(DriveChannel {
            chat_id,
            supergroup_id,
            title: returned_title,
            description: final_description,
        })
    }

    /// Discovers an existing Drive Channel or automatically creates one if none exists.
    pub fn find_or_create_drive_channel(&self, chat_list_limit: i32) -> TdResult<DriveChannel> {
        if let Some(existing) = self.discover_drive_channel(chat_list_limit)? {
            return Ok(existing);
        }
        self.create_drive_channel(None, None)
    }

    // ─── File & Manifest operations (ADR-0001, ADR-0003) ──────────────────────────────────────

    /// Uploads a file as a plain, unchunked, lossless Telegram document (`inputMessageDocument`,
    /// ADR-0003) with a Caption Metadata string.
    ///
    /// Rejects files larger than Telegram's native limit (2 GB standard / 4 GB Premium) with
    /// [`TdError::FileTooLarge`] before invoking the transport.
    pub fn send_document(&self, req: &UploadDocumentRequest) -> TdResult<TdMessage> {
        self.send_document_with_progress(req, None)
    }

    /// Uploads a lossless Telegram document with real-time byte-level progress from TDLib
    /// `updateFile` events and cooperative cancellation (`cancelUploadFile` + provisional delete).
    pub fn send_document_with_progress(
        &self,
        req: &UploadDocumentRequest,
        observer: Option<&dyn UploadProgressObserver>,
    ) -> TdResult<TdMessage> {
        if observer.is_some_and(UploadProgressObserver::is_cancelled) {
            return Err(TdError::Cancelled);
        }
        validate_file_size(req.file_size, self.is_premium())?;

        let resp = self.request_raw(
            "sendMessage",
            json!({
                "@type": "sendMessage",
                "chat_id": req.chat_id,
                "options": {
                    "@type": "messageSendOptions",
                    "disable_notification": req.disable_notification,
                },
                "input_message_content": {
                    "@type": "inputMessageDocument",
                    "document": {
                        "@type": "inputDocument",
                        "document": {
                            "@type": "inputFileLocal",
                            "path": req.local_path.to_string_lossy(),
                        },
                        "disable_content_type_detection": true,
                    },
                    "caption": {
                        "@type": "formattedText",
                        "text": req.caption,
                    },
                },
            }),
        )?;
        self.await_sent_message_with_progress(
            "sendMessage(document)",
            resp,
            req.file_size,
            self.upload_timeout(),
            observer,
        )
    }

    /// Sends a plain text message (`inputMessageText`) to `chat_id`.
    pub fn send_text_message(
        &self,
        chat_id: i64,
        text: &str,
        disable_notification: bool,
    ) -> TdResult<TdMessage> {
        let resp = self.request_raw(
            "sendMessage",
            json!({
                "@type": "sendMessage",
                "chat_id": chat_id,
                "options": {
                    "@type": "messageSendOptions",
                    "disable_notification": disable_notification,
                },
                "input_message_content": {
                    "@type": "inputMessageText",
                    "text": {
                        "@type": "formattedText",
                        "text": text,
                    },
                },
            }),
        )?;
        self.await_sent_message("sendMessage(text)", resp, self.config.request_timeout)
    }

    /// Pins a message (such as the Drive Channel's Manifest message) via `pinChatMessage`.
    pub fn pin_chat_message(
        &self,
        chat_id: i64,
        message_id: i64,
        disable_notification: bool,
    ) -> TdResult<()> {
        let resp = self.request_raw(
            "pinChatMessage",
            json!({
                "@type": "pinChatMessage",
                "chat_id": chat_id,
                "message_id": message_id,
                "disable_notification": disable_notification,
                "only_for_self": false,
            }),
        )?;
        expect_ok(&resp)
    }

    /// Retrieves the Drive Channel's pinned Manifest message (`getChatPinnedMessage`).
    ///
    /// Returns `Ok(None)` when the channel currently has no pinned message (TDLib 404).
    pub fn get_chat_pinned_message(&self, chat_id: i64) -> TdResult<Option<TdMessage>> {
        match self.request_raw(
            "getChatPinnedMessage",
            json!({
                "@type": "getChatPinnedMessage",
                "chat_id": chat_id,
            }),
        ) {
            Ok(resp) => Ok(Some(TdMessage::from_td_json(&resp)?)),
            Err(TdError::Api { code: 404, .. }) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Fetches a page of channel message history (`getChatHistory`) for Manifest recovery from
    /// Caption Metadata or `/Inbox` scanning.
    pub fn get_chat_history(
        &self,
        chat_id: i64,
        from_message_id: i64,
        offset: i32,
        limit: i32,
    ) -> TdResult<Vec<TdMessage>> {
        let resp = self.request_raw(
            "getChatHistory",
            json!({
                "@type": "getChatHistory",
                "chat_id": chat_id,
                "from_message_id": from_message_id,
                "offset": offset,
                "limit": limit,
                "only_local": false,
            }),
        )?;

        let arr = resp
            .get("messages")
            .and_then(Value::as_array)
            .ok_or_else(|| TdError::UnexpectedResponse {
                expected: "messages.messages",
                actual: resp.to_string(),
            })?;

        let mut messages = Vec::with_capacity(arr.len());
        for item in arr {
            if item.is_null() {
                continue;
            }
            messages.push(TdMessage::from_td_json(item)?);
        }
        Ok(messages)
    }

    /// Fetches a single message by ID (`getMessage`).
    pub fn get_message(&self, chat_id: i64, message_id: i64) -> TdResult<TdMessage> {
        let resp = self.request_raw(
            "getMessage",
            json!({
                "@type": "getMessage",
                "chat_id": chat_id,
                "message_id": message_id,
            }),
        )?;
        TdMessage::from_td_json(&resp)
    }

    /// Downloads a file via TDLib's `downloadFile`.
    pub fn download_file(&self, options: DownloadOptions) -> TdResult<TdFile> {
        let timeout = if options.synchronous {
            self.upload_timeout()
        } else {
            self.config.request_timeout
        };
        let resp = self.request_raw_with_timeout(
            "downloadFile",
            json!({
                "@type": "downloadFile",
                "file_id": options.file_id,
                "priority": options.priority,
                "offset": options.offset,
                "limit": options.limit,
                "synchronous": options.synchronous,
            }),
            timeout,
        )?;
        TdFile::from_td_json(&resp)
    }

    /// Queries the current metadata and download/upload status of a file (`getFile`).
    pub fn get_file(&self, file_id: i32) -> TdResult<TdFile> {
        let resp = self.request_raw(
            "getFile",
            json!({
                "@type": "getFile",
                "file_id": file_id,
            }),
        )?;
        TdFile::from_td_json(&resp)
    }

    /// Permanently deletes one or more messages from `chat_id` (`deleteMessages`).
    ///
    /// Callers must verify File Reference counts reached zero before invoking this (ADR-0005).
    pub fn delete_messages(&self, chat_id: i64, message_ids: &[i64], revoke: bool) -> TdResult<()> {
        if message_ids.is_empty() {
            return Ok(());
        }

        let resp = self.request_raw(
            "deleteMessages",
            json!({
                "@type": "deleteMessages",
                "chat_id": chat_id,
                "message_ids": message_ids,
                "revoke": revoke,
            }),
        )?;
        expect_ok(&resp)
    }

    // ─── Internal helpers ─────────────────────────────────────────────────────────────────────

    /// Waits for TDLib's `updateMessageSendSucceeded` (or `updateMessageSendFailed`) whenever
    /// `sendMessage` returns a provisional pending message (`sending_state` object), so callers
    /// receive the permanent server `message.id` and `remote.id` before pinning or persisting.
    fn await_sent_message(
        &self,
        method: &str,
        provisional: Value,
        timeout: Duration,
    ) -> TdResult<TdMessage> {
        self.await_sent_message_with_progress(method, provisional, 0, timeout, None)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "waits across provisional send confirmations, upload progress, and cancellation"
    )]
    fn await_sent_message_with_progress(
        &self,
        method: &str,
        provisional: Value,
        total_bytes: u64,
        timeout: Duration,
        observer: Option<&dyn UploadProgressObserver>,
    ) -> TdResult<TdMessage> {
        let is_pending = provisional
            .get("sending_state")
            .is_some_and(Value::is_object);
        if !is_pending {
            if let Some(obs) = observer
                && total_bytes > 0
            {
                obs.on_progress(total_bytes, total_bytes);
            }
            return TdMessage::from_td_json(&provisional);
        }

        let old_id = provisional
            .get("id")
            .and_then(Value::as_i64)
            .ok_or_else(|| TdError::UnexpectedResponse {
                expected: "message.id",
                actual: provisional.to_string(),
            })?;
        let chat_id = provisional
            .get("chat_id")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let key = (chat_id, old_id);

        // Track TDLib's provisional document `file_id` so `updateFile` events stream real
        // `uploaded_size` bytes lock-free during the upload.
        let tracked_file = provisional
            .pointer("/content/document/document/id")
            .and_then(Value::as_i64)
            .and_then(|id| i32::try_from(id).ok())
            .filter(|&id| id > 0);
        let initial_uploaded = provisional
            .pointer("/content/document/document/remote/uploaded_size")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let upload_counter = tracked_file.map(|_| Arc::new(AtomicU64::new(initial_uploaded)));
        let _upload_guard = tracked_file.zip(upload_counter.as_ref()).map(|(fid, ctr)| {
            let mut state = self.state.lock();
            state.pending_uploads.insert(fid, Arc::clone(ctr));
            drop(state);
            PendingUploadGuard {
                client: self,
                file_id: fid,
            }
        });

        let mut last_reported = 0u64;
        if let Some(obs) = observer
            && initial_uploaded > 0
        {
            let clamped = if total_bytes > 0 {
                initial_uploaded.min(total_bytes)
            } else {
                initial_uploaded
            };
            obs.on_progress(clamped, total_bytes);
            last_reported = clamped;
        }

        {
            let mut state = self.state.lock();
            if let Some(outcome) = state.recent_sends.remove(&key) {
                drop(state);
                let msg = TdMessage::from_td_json(&outcome?)?;
                if let Some(obs) = observer
                    && total_bytes > 0
                {
                    obs.on_progress(total_bytes, total_bytes);
                }
                return Ok(msg);
            }
            state.pending_sends.insert(key, None);
        }
        let mut send_guard = PendingSendGuard::new(self, key);

        let deadline = Instant::now() + timeout;
        loop {
            if let (Some(obs), Some(ctr)) = (observer, &upload_counter) {
                let current = ctr.load(Ordering::Relaxed);
                let clamped = if total_bytes > 0 {
                    current.min(total_bytes)
                } else {
                    current
                };
                if clamped > last_reported {
                    obs.on_progress(clamped, total_bytes);
                    last_reported = clamped;
                }
            }

            if observer.is_some_and(UploadProgressObserver::is_cancelled) {
                if let Some(fid) = tracked_file {
                    let cancel_req = json!({
                        "@type": "cancelUploadFile",
                        "file_id": fid,
                    })
                    .to_string();
                    let _ = self.transport.send(self.client_id, &cancel_req);
                }
                if chat_id != 0 && old_id != 0 {
                    let del_req = json!({
                        "@type": "deleteMessages",
                        "chat_id": chat_id,
                        "message_ids": [old_id],
                        "revoke": true,
                    })
                    .to_string();
                    let _ = self.transport.send(self.client_id, &del_req);
                }
                return Err(TdError::Cancelled);
            }

            let poll_secs = {
                let mut state = self.state.lock();
                if let Some(outcome) = state.pending_sends.get_mut(&key).and_then(Option::take) {
                    state.pending_sends.remove(&key);
                    drop(state);
                    send_guard.disarm();
                    let msg = TdMessage::from_td_json(&outcome?)?;
                    if let Some(obs) = observer
                        && total_bytes > 0
                    {
                        obs.on_progress(total_bytes, total_bytes);
                    }
                    return Ok(msg);
                }

                let now = Instant::now();
                if now >= deadline {
                    return Err(TdError::Timeout {
                        method: method.to_owned(),
                    });
                }

                let max_wait = if observer.is_some() {
                    Duration::from_millis(80)
                } else {
                    Duration::from_secs_f64(self.config.receive_poll_secs)
                };

                if state.receiving {
                    let wait_until = (now + max_wait).min(deadline);
                    self.notify.wait_until(&mut state, wait_until);
                    continue;
                }

                state.receiving = true;
                drop(state);
                deadline
                    .saturating_duration_since(now)
                    .min(max_wait)
                    .as_secs_f64()
            };

            let got_message = self.pump_receive_holding_flag(poll_secs)?;
            if !got_message {
                let now = Instant::now();
                if now >= deadline {
                    return Err(TdError::Timeout {
                        method: method.to_owned(),
                    });
                }
                let sleep_for = deadline
                    .saturating_duration_since(now)
                    .min(Duration::from_millis(1));
                std::thread::sleep(sleep_for);
            }
        }
    }

    /// Performs one `transport.receive` while `ClientState::receiving` is held by the caller,
    /// routes any received message to its pending waiter or unsolicited queue, and clears
    /// `receiving` + wakes all waiters via [`ReceivingGuard`].
    fn pump_receive_holding_flag(&self, poll_secs: f64) -> TdResult<bool> {
        let _recv_guard = ReceivingGuard { client: self };
        let Some(raw) = self.transport.receive(poll_secs)? else {
            return Ok(false);
        };
        let msg: Value = serde_json::from_str(&raw)?;
        let _unsolicited = self.route_incoming_message(msg);
        Ok(true)
    }

    /// Routes an incoming TDLib JSON message:
    /// - If it matches `self.client_id` and a registered in-flight `@extra`, stores it in
    ///   `ClientState::pending`, notifies waiters, and returns `None`.
    /// - Otherwise records it as an unsolicited event (updating `auth_state` if applicable),
    ///   notifies waiters, and returns `Some(msg)` for callers like `poll_updates`.
    fn route_incoming_message(&self, msg: Value) -> Option<Value> {
        let client_matches = msg
            .get("@client_id")
            .and_then(Value::as_i64)
            .is_none_or(|id| id == i64::from(self.client_id));
        if !client_matches {
            // `td_receive` is process-wide across all TDLib client IDs. Ignore responses and
            // unsolicited updates (including `updateAuthorizationState` from a previously logged-
            // out client) that belong to a different client ID so they cannot poison this
            // client's state.
            return None;
        }
        let extra_key = msg.get("@extra").and_then(Value::as_str).map(str::to_owned);

        let msg_type = msg.get("@type").and_then(Value::as_str).unwrap_or("");
        let new_auth = if msg_type == "updateAuthorizationState" {
            msg.get("authorization_state")
                .and_then(|s| AuthState::from_td_json(s).ok())
        } else {
            None
        };

        let send_update = parse_send_update(&msg);

        let file_upload_update = if msg_type == "updateFile" {
            let file_id = msg
                .pointer("/file/id")
                .and_then(Value::as_i64)
                .and_then(|id| i32::try_from(id).ok());
            let uploaded = msg
                .pointer("/file/remote/uploaded_size")
                .and_then(Value::as_u64);
            file_id.zip(uploaded)
        } else {
            None
        };

        let result = {
            let mut state = self.state.lock();
            if let Some(extra) = extra_key
                && let Some(slot) = state.pending.get_mut(&extra)
            {
                *slot = Some(msg);
                None
            } else if let Some((send_key, outcome)) = send_update {
                if let Some(slot) = state.pending_sends.get_mut(&send_key) {
                    *slot = Some(outcome);
                } else {
                    if state.recent_send_order.len() >= MAX_RECENT_SENDS
                        && let Some(oldest) = state.recent_send_order.pop_front()
                    {
                        state.recent_sends.remove(&oldest);
                    }
                    state.recent_send_order.push_back(send_key);
                    state.recent_sends.insert(send_key, outcome);
                }
                None
            } else if let Some((file_id, uploaded)) = file_upload_update
                && let Some(counter) = state.pending_uploads.get(&file_id)
            {
                counter.fetch_max(uploaded, Ordering::Relaxed);
                None
            } else {
                if let Some(auth) = new_auth {
                    state.auth_state = auth;
                }
                if state.updates.len() >= MAX_BUFFERED_UPDATES {
                    state.updates.pop_front();
                }
                state.updates.push_back(msg.clone());
                drop(state);
                Some(msg)
            }
        };

        self.notify.notify_all();
        result
    }
}

fn parse_send_update(value: &Value) -> Option<((i64, i64), PendingSendOutcome)> {
    let kind = value.get("@type").and_then(Value::as_str)?;
    match kind {
        "updateMessageSendSucceeded" => {
            let old_id = value.get("old_message_id").and_then(Value::as_i64)?;
            let final_msg = value.get("message")?;
            let chat_id = final_msg
                .get("chat_id")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            Some(((chat_id, old_id), Ok(final_msg.clone())))
        }
        "updateMessageSendFailed" => {
            let old_id = value.get("old_message_id").and_then(Value::as_i64)?;
            let chat_id = value
                .get("message")
                .and_then(|m| m.get("chat_id"))
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let err_val = value.get("error");
            let code = err_val
                .and_then(|e| e.get("code"))
                .and_then(Value::as_i64)
                .and_then(|c| i32::try_from(c).ok())
                .unwrap_or(400);
            let message = err_val
                .and_then(|e| e.get("message"))
                .and_then(Value::as_str)
                .unwrap_or("message send failed")
                .to_owned();
            Some((
                (chat_id, old_id),
                Err(TdError::classify_td_error(code, message)),
            ))
        }
        _ => None,
    }
}

fn check_td_error(value: &Value) -> TdResult<()> {
    if value.get("@type").and_then(Value::as_str) == Some("error") {
        let code = value
            .get("code")
            .and_then(Value::as_i64)
            .and_then(|c| i32::try_from(c).ok())
            .unwrap_or(0);
        let message = value
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unknown TDLib error")
            .to_owned();
        return Err(TdError::classify_td_error(code, message));
    }
    Ok(())
}

fn expect_ok(value: &Value) -> TdResult<()> {
    let kind = value.get("@type").and_then(Value::as_str).unwrap_or("");
    if kind != "ok" {
        return Err(TdError::UnexpectedResponse {
            expected: "ok",
            actual: kind.to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::tg_ffi::error::{PREMIUM_MAX_FILE_SIZE, STANDARD_MAX_FILE_SIZE};
    use crate::tg_ffi::mock::MockTdJson;
    use crate::tg_ffi::types::TdMessageContent;

    fn test_client(mock: &Arc<MockTdJson>) -> TdClient {
        TdClient::with_config(
            Arc::clone(mock) as Arc<dyn TdJsonTransport>,
            TdClientConfig {
                request_timeout: Duration::from_millis(80),
                receive_poll_secs: 0.01,
            },
        )
        .unwrap()
    }

    fn sample_doc_message_json(id: i64, chat_id: i64, file_id: i32, caption: &str) -> Value {
        json!({
            "@type": "message",
            "id": id,
            "chat_id": chat_id,
            "date": 1_760_000_000,
            "content": {
                "@type": "messageDocument",
                "document": {
                    "@type": "document",
                    "file_name": "report.pdf",
                    "mime_type": "application/pdf",
                    "document": {
                        "@type": "file",
                        "id": file_id,
                        "size": 4096,
                        "expected_size": 4096,
                        "local": {
                            "path": "",
                            "is_downloading_active": false,
                            "is_downloading_completed": false,
                            "downloaded_size": 0
                        },
                        "remote": {
                            "id": "BQACAgIAAxkBA",
                            "unique_id": "AgAD_unique_1",
                            "is_uploading_active": false,
                            "is_uploading_completed": true,
                            "uploaded_size": 4096
                        }
                    }
                },
                "caption": {
                    "@type": "formattedText",
                    "text": caption
                }
            }
        })
    }

    #[test]
    fn auth_phone_otp_2fa_and_logout_flow() {
        let mock = Arc::new(MockTdJson::new());
        let client = test_client(&mock);

        // setTdlibParameters -> ok + unsolicited WaitPhoneNumber update
        mock.push_update(json!({
            "@type": "updateAuthorizationState",
            "authorization_state": { "@type": "authorizationStateWaitPhoneNumber" }
        }));
        mock.push_response("setTdlibParameters", json!({ "@type": "ok" }));

        let params = TdlibParameters::new(12345, "hash_secret", PathBuf::from("/tmp/tg-acc-1"));
        client.set_tdlib_parameters(&params).unwrap();
        assert_eq!(client.auth_state(), AuthState::WaitPhoneNumber);

        // Phone number -> ok + WaitCode
        mock.push_response("setAuthenticationPhoneNumber", json!({ "@type": "ok" }));
        client
            .set_authentication_phone_number("+15551234567")
            .unwrap();
        mock.push_update(json!({
            "@type": "updateAuthorizationState",
            "authorization_state": {
                "@type": "authorizationStateWaitCode",
                "code_info": { "type": { "@type": "authenticationCodeTypeTelegramMessage" } }
            }
        }));
        client.poll_updates(0.0).unwrap();
        assert_eq!(
            client.auth_state(),
            AuthState::WaitCode {
                code_type: Some("authenticationCodeTypeTelegramMessage".to_owned()),
            }
        );

        // OTP -> ok + WaitPassword (2FA)
        mock.push_response("checkAuthenticationCode", json!({ "@type": "ok" }));
        client.check_authentication_code("54321").unwrap();
        mock.push_update(json!({
            "@type": "updateAuthorizationState",
            "authorization_state": {
                "@type": "authorizationStateWaitPassword",
                "password_hint": "first pet",
                "has_recovery_email_address": true
            }
        }));
        client.poll_updates(0.0).unwrap();
        assert_eq!(
            client.auth_state(),
            AuthState::WaitPassword {
                password_hint: "first pet".to_owned(),
                has_recovery_email_address: true,
            }
        );

        // 2FA -> ok + Ready
        mock.push_response("checkAuthenticationPassword", json!({ "@type": "ok" }));
        client.check_authentication_password("s3cr3t").unwrap();
        mock.push_update(json!({
            "@type": "updateAuthorizationState",
            "authorization_state": { "@type": "authorizationStateReady" }
        }));
        client.poll_updates(0.0).unwrap();
        assert_eq!(client.auth_state(), AuthState::Ready);

        // Logout
        mock.push_response("logOut", json!({ "@type": "ok" }));
        client.log_out().unwrap();
        assert_eq!(client.auth_state(), AuthState::LoggingOut);

        // Verify payloads sent over FFI
        let sent = mock.sent_requests();
        assert_eq!(sent[0].1["@type"], "setTdlibParameters");
        assert_eq!(sent[0].1["api_id"], 12345);
        assert_eq!(sent[0].1["api_hash"], "hash_secret");
        assert_eq!(sent[0].1["use_secret_chats"], false);
        assert_eq!(sent[1].1["@type"], "setAuthenticationPhoneNumber");
        assert_eq!(sent[1].1["phone_number"], "+15551234567");
        assert_eq!(sent[2].1["@type"], "checkAuthenticationCode");
        assert_eq!(sent[2].1["code"], "54321");
        assert_eq!(sent[3].1["@type"], "checkAuthenticationPassword");
        assert_eq!(sent[3].1["password"], "s3cr3t");
        assert_eq!(sent[4].1["@type"], "logOut");
    }

    #[test]
    fn auth_qr_code_returns_login_url() {
        let mock = Arc::new(MockTdJson::new());
        let client = test_client(&mock);

        // Simulate TDLib responding `ok` and immediately emitting QR confirmation link update.
        mock.set_handler(Arc::new(|req| {
            if req["@type"] == "requestQrCodeAuthentication" {
                vec![
                    json!({
                        "@type": "ok",
                        "@extra": req["@extra"],
                    }),
                    json!({
                        "@type": "updateAuthorizationState",
                        "authorization_state": {
                            "@type": "authorizationStateWaitOtherDeviceConfirmation",
                            "link": "tg://login?token=AQIDBAUGBwg"
                        }
                    }),
                ]
            } else {
                vec![]
            }
        }));

        let link = client.request_qr_code_authentication(&[]).unwrap();
        assert_eq!(link, "tg://login?token=AQIDBAUGBwg");
        assert_eq!(
            client.auth_state(),
            AuthState::WaitOtherDeviceConfirmation {
                link: "tg://login?token=AQIDBAUGBwg".to_owned(),
            }
        );
    }

    #[test]
    fn get_me_enforces_standard_2gb_and_premium_4gb_upload_limits() {
        let mock = Arc::new(MockTdJson::new());
        let client = test_client(&mock);

        // Standard (non-Premium) user
        mock.push_response(
            "getMe",
            json!({
                "@type": "user",
                "id": 99,
                "first_name": "Ada",
                "last_name": "Lovelace",
                "usernames": { "active_usernames": ["ada"] },
                "phone_number": "15550001111",
                "is_premium": false
            }),
        );
        let standard = client.get_me().unwrap();
        assert!(!standard.is_premium);
        assert_eq!(standard.username.as_deref(), Some("ada"));
        assert_eq!(standard.max_file_size(), STANDARD_MAX_FILE_SIZE);
        assert_eq!(client.max_file_size(), STANDARD_MAX_FILE_SIZE);

        // Uploading a 2.5 GiB file as a standard user is rejected BEFORE hitting transport
        let oversized_for_standard = UploadDocumentRequest::new(
            -100123456,
            "/tmp/big.iso",
            STANDARD_MAX_FILE_SIZE + 512,
            "[arc-drive:v1] path=/big.iso",
        );
        let err = client.send_document(&oversized_for_standard).unwrap_err();
        assert!(matches!(
            err,
            TdError::FileTooLarge {
                is_premium: false,
                limit: STANDARD_MAX_FILE_SIZE,
                ..
            }
        ));
        assert_eq!(mock.sent_requests().len(), 1); // only getMe was sent

        // Upgrade to Premium user
        mock.push_response(
            "getMe",
            json!({
                "@type": "user",
                "id": 99,
                "first_name": "Ada",
                "last_name": "Lovelace",
                "is_premium": true
            }),
        );
        let premium = client.get_me().unwrap();
        assert!(premium.is_premium);
        assert_eq!(premium.max_file_size(), PREMIUM_MAX_FILE_SIZE);

        // Same 2.5 GiB file now succeeds on Premium!
        mock.push_response(
            "sendMessage",
            sample_doc_message_json(700, -100123456, 42, "[arc-drive:v1] path=/big.iso"),
        );
        let msg = client.send_document(&oversized_for_standard).unwrap();
        assert_eq!(msg.id, 700);

        // But >4000 MiB is still rejected on Premium
        let oversized_for_premium = UploadDocumentRequest::new(
            -100123456,
            "/tmp/huge.iso",
            PREMIUM_MAX_FILE_SIZE + 1,
            "[arc-drive:v1] path=/huge.iso",
        );
        let err = client.send_document(&oversized_for_premium).unwrap_err();
        assert!(matches!(
            err,
            TdError::FileTooLarge {
                is_premium: true,
                limit: PREMIUM_MAX_FILE_SIZE,
                ..
            }
        ));
    }

    #[test]
    fn discovers_existing_drive_channel_by_signature() {
        let mock = Arc::new(MockTdJson::new());
        let client = test_client(&mock);

        mock.push_response(
            "getChats",
            json!({
                "@type": "chats",
                "chat_ids": [101, -100202, -100303]
            }),
        );
        // Chat 101: private chat (skip)
        mock.push_response(
            "getChat",
            json!({
                "@type": "chat",
                "id": 101,
                "title": "Saved Messages",
                "type": { "@type": "chatTypePrivate", "user_id": 101 }
            }),
        );
        // Chat -100202: unrelated channel without "ARC Drive" title (probed only after title matches)
        mock.push_response(
            "getChat",
            json!({
                "@type": "chat",
                "id": -100202,
                "title": "News",
                "type": {
                    "@type": "chatTypeSupergroup",
                    "supergroup_id": 202,
                    "is_channel": true
                }
            }),
        );
        // Chat -100303: ARC Drive private channel with [arc-drive:v1] (checked first by title!)
        mock.push_response(
            "getChat",
            json!({
                "@type": "chat",
                "id": -100303,
                "title": "ARC Drive",
                "type": {
                    "@type": "chatTypeSupergroup",
                    "supergroup_id": 303,
                    "is_channel": true
                }
            }),
        );
        mock.push_response(
            "getSupergroupFullInfo",
            json!({
                "@type": "supergroupFullInfo",
                "description": "ARC Drive personal cloud storage [arc-drive:v1]"
            }),
        );

        let found = client.find_or_create_drive_channel(100).unwrap();
        assert_eq!(found.chat_id, -100303);
        assert_eq!(found.supergroup_id, 303);
        assert_eq!(found.title, "ARC Drive");
        assert!(found.has_signature());
    }

    #[test]
    fn auto_creates_private_drive_channel_when_missing() {
        let mock = Arc::new(MockTdJson::new());
        let client = test_client(&mock);

        mock.push_response(
            "getChats",
            json!({
                "@type": "chats",
                "chat_ids": []
            }),
        );
        mock.push_response(
            "createNewSupergroupChat",
            json!({
                "@type": "chat",
                "id": -100999,
                "title": "ARC Drive",
                "type": {
                    "@type": "chatTypeSupergroup",
                    "supergroup_id": 999,
                    "is_channel": true
                }
            }),
        );

        let created = client.find_or_create_drive_channel(100).unwrap();
        assert_eq!(created.chat_id, -100999);
        assert_eq!(created.supergroup_id, 999);
        assert_eq!(created.title, DRIVE_CHANNEL_TITLE);
        assert!(created.has_signature());

        let sent = mock.sent_requests();
        let create_req = &sent[1].1;
        assert_eq!(create_req["@type"], "createNewSupergroupChat");
        assert_eq!(create_req["is_channel"], true);
        assert_eq!(create_req["title"], DRIVE_CHANNEL_TITLE);
        assert!(
            create_req["description"]
                .as_str()
                .unwrap()
                .contains(DRIVE_CHANNEL_SIGNATURE)
        );
    }

    #[test]
    fn document_upload_manifest_pin_and_history_operations() {
        let mock = Arc::new(MockTdJson::new());
        let client = test_client(&mock);
        let chat_id = -100303;

        // 1. Upload lossless document with Caption Metadata
        mock.push_response(
            "sendMessage",
            sample_doc_message_json(10, chat_id, 501, "[arc-drive:v1] path=/docs/report.pdf"),
        );
        let req = UploadDocumentRequest::new(
            chat_id,
            "/local/report.pdf",
            4096,
            "[arc-drive:v1] path=/docs/report.pdf",
        );
        let uploaded = client.send_document(&req).unwrap();
        assert_eq!(uploaded.id, 10);
        assert_eq!(
            uploaded.caption.as_deref(),
            Some("[arc-drive:v1] path=/docs/report.pdf")
        );
        let doc = uploaded.document().unwrap();
        assert_eq!(doc.file_name, "report.pdf");
        assert_eq!(doc.file.id, 501);

        // Verify ADR-0003 lossless document parameters in raw request
        let upload_req = &mock.sent_requests()[0].1;
        assert_eq!(
            upload_req["input_message_content"]["@type"],
            "inputMessageDocument"
        );
        assert_eq!(
            upload_req["input_message_content"]["document"]["@type"],
            "inputDocument"
        );
        assert_eq!(
            upload_req["input_message_content"]["document"]["disable_content_type_detection"],
            true
        );

        // 2. Pin Manifest message & retrieve pinned message
        mock.push_response("pinChatMessage", json!({ "@type": "ok" }));
        client.pin_chat_message(chat_id, 10, true).unwrap();

        mock.push_response(
            "getChatPinnedMessage",
            json!({
                "@type": "message",
                "id": 10,
                "chat_id": chat_id,
                "date": 1_760_000_000,
                "content": {
                    "@type": "messageText",
                    "text": { "@type": "formattedText", "text": "{\"version\":1}" }
                }
            }),
        );
        let pinned = client.get_chat_pinned_message(chat_id).unwrap().unwrap();
        assert_eq!(pinned.id, 10);
        assert_eq!(pinned.text(), Some("{\"version\":1}"));

        // Missing pinned message (404) returns Ok(None)
        mock.push_response(
            "getChatPinnedMessage",
            json!({ "@type": "error", "code": 404, "message": "Message not found" }),
        );
        assert_eq!(client.get_chat_pinned_message(chat_id).unwrap(), None);

        // 3. History scan & getMessage
        mock.push_response(
            "getChatHistory",
            json!({
                "@type": "messages",
                "total_count": 1,
                "messages": [sample_doc_message_json(10, chat_id, 501, "[arc-drive:v1] path=/docs/report.pdf")]
            }),
        );
        let history = client.get_chat_history(chat_id, 0, 0, 50).unwrap();
        assert_eq!(history.len(), 1);
        assert!(matches!(history[0].content, TdMessageContent::Document(_)));

        mock.push_response(
            "getMessage",
            sample_doc_message_json(10, chat_id, 501, "[arc-drive:v1] path=/docs/report.pdf"),
        );
        let single = client.get_message(chat_id, 10).unwrap();
        assert_eq!(single.id, 10);
    }

    #[test]
    fn download_file_get_file_and_delete_messages_operations() {
        let mock = Arc::new(MockTdJson::new());
        let client = test_client(&mock);
        let chat_id = -100303;

        let downloaded_file_json = json!({
            "@type": "file",
            "id": 501,
            "size": 4096,
            "expected_size": 4096,
            "local": {
                "path": "/cache/report.pdf",
                "is_downloading_active": false,
                "is_downloading_completed": true,
                "downloaded_size": 4096
            },
            "remote": {
                "id": "BQACAgIAAxkBA",
                "unique_id": "AgAD_unique_1",
                "is_uploading_active": false,
                "is_uploading_completed": true,
                "uploaded_size": 4096
            }
        });
        mock.push_response("downloadFile", downloaded_file_json.clone());
        let dl = client
            .download_file(DownloadOptions::full_sync(501))
            .unwrap();
        assert!(dl.local.is_downloading_completed);
        assert_eq!(dl.local.path, Some(PathBuf::from("/cache/report.pdf")));
        assert_eq!(dl.remote.unique_id, "AgAD_unique_1");

        mock.push_response("getFile", downloaded_file_json);
        let file = client.get_file(501).unwrap();
        assert_eq!(file.size, 4096);

        // Empty delete list is a no-op
        client.delete_messages(chat_id, &[], true).unwrap();
        assert_eq!(mock.sent_requests().len(), 2);

        // Non-empty deleteMessages revokes in the Drive Channel
        mock.push_response("deleteMessages", json!({ "@type": "ok" }));
        client.delete_messages(chat_id, &[10, 11], true).unwrap();
        let last_sent = mock.sent_requests().pop().unwrap().1;
        assert_eq!(last_sent["@type"], "deleteMessages");
        assert_eq!(last_sent["revoke"], true);
        assert_eq!(last_sent["message_ids"], json!([10, 11]));
    }

    #[test]
    fn send_text_message_and_get_authorization_state() {
        let mock = Arc::new(MockTdJson::new());
        let client = test_client(&mock);

        mock.push_response(
            "getAuthorizationState",
            json!({ "@type": "authorizationStateReady" }),
        );
        assert_eq!(client.get_authorization_state().unwrap(), AuthState::Ready);
        assert_eq!(client.auth_state(), AuthState::Ready);

        mock.push_response(
            "sendMessage",
            json!({
                "@type": "message",
                "id": 88,
                "chat_id": -100303,
                "date": 1_760_000_010,
                "content": {
                    "@type": "messageText",
                    "text": { "@type": "formattedText", "text": "{\"manifest\":1}" }
                }
            }),
        );
        let msg = client
            .send_text_message(-100303, "{\"manifest\":1}", true)
            .unwrap();
        assert_eq!(msg.id, 88);
        assert_eq!(msg.text(), Some("{\"manifest\":1}"));
    }

    #[test]
    fn propagates_flood_wait_and_timeout_errors() {
        let mock = Arc::new(MockTdJson::new());
        let client = test_client(&mock);

        mock.push_response(
            "pinChatMessage",
            json!({
                "@type": "error",
                "code": 429,
                "message": "Too Many Requests: retry after 19"
            }),
        );
        let err = client.pin_chat_message(-100303, 10, true).unwrap_err();
        assert!(err.is_retryable());
        assert_eq!(err.flood_wait_secs(), Some(19));

        // No scripted response -> request times out cleanly
        let timeout_err = client.get_file(999).unwrap_err();
        assert!(timeout_err.is_retryable());
        assert!(matches!(timeout_err, TdError::Timeout { .. }));
    }

    #[test]
    fn synchronous_execute_sets_log_verbosity() {
        let mock = Arc::new(MockTdJson::new());
        let client = test_client(&mock);

        mock.push_execute_response("setLogVerbosityLevel", json!({ "@type": "ok" }));
        client.set_log_verbosity(1).unwrap();

        let executed = mock.executed_requests();
        assert_eq!(executed.len(), 1);
        assert_eq!(executed[0]["@type"], "setLogVerbosityLevel");
        assert_eq!(executed[0]["new_verbosity_level"], 1);
    }

    #[test]
    fn concurrent_requests_route_out_of_order_responses_to_correct_threads() {
        let mock = Arc::new(MockTdJson::new());
        let client = Arc::new(
            TdClient::with_config(
                Arc::clone(&mock) as Arc<dyn TdJsonTransport>,
                TdClientConfig {
                    request_timeout: Duration::from_secs(2),
                    receive_poll_secs: 0.02,
                },
            )
            .unwrap(),
        );

        // Hold incoming requests until all 4 concurrent callers have sent their requests,
        // then emit responses in reverse order with an interleaved auth-state update.
        let buffered: Arc<Mutex<Vec<(i64, Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let buffered_cb = Arc::clone(&buffered);
        mock.set_handler(Arc::new(move |req| {
            let file_id = req["file_id"].as_i64().unwrap();
            let extra = req["@extra"].clone();
            let mut guard = buffered_cb.lock();
            guard.push((file_id, extra));
            if guard.len() < 4 {
                return Vec::new();
            }

            let mut out = vec![json!({
                "@type": "updateAuthorizationState",
                "authorization_state": { "@type": "authorizationStateReady" }
            })];
            // Deliver in reverse order so the thread that receives first gets another thread's response.
            for (fid, ex) in guard.drain(..).rev() {
                out.push(json!({
                    "@type": "file",
                    "@extra": ex,
                    "id": fid,
                    "size": fid * 100,
                    "expected_size": fid * 100,
                    "local": {},
                    "remote": { "id": format!("remote-{fid}"), "unique_id": format!("uniq-{fid}") }
                }));
            }
            drop(guard);
            out
        }));

        let barrier = Arc::new(std::sync::Barrier::new(4));
        let mut handles = Vec::new();
        for file_id in 1..=4_i32 {
            let c = Arc::clone(&client);
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                let file = c.get_file(file_id).unwrap();
                (file_id, file)
            }));
        }

        for handle in handles {
            let (expected_id, file) = handle.join().unwrap();
            assert_eq!(file.id, expected_id);
            assert_eq!(file.size, u64::try_from(expected_id).unwrap() * 100);
            assert_eq!(file.remote.id, format!("remote-{expected_id}"));
        }
        assert_eq!(client.auth_state(), AuthState::Ready);
        assert_eq!(client.drain_updates().len(), 1);
    }

    #[test]
    fn poll_updates_routes_inflight_response_to_waiting_request() {
        let mock = Arc::new(MockTdJson::new());
        let client = Arc::new(
            TdClient::with_config(
                Arc::clone(&mock) as Arc<dyn TdJsonTransport>,
                TdClientConfig {
                    request_timeout: Duration::from_secs(2),
                    receive_poll_secs: 0.01,
                },
            )
            .unwrap(),
        );

        let captured_extra: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
        let captured_cb = Arc::clone(&captured_extra);
        mock.set_handler(Arc::new(move |req| {
            *captured_cb.lock() = Some(req["@extra"].clone());
            // Do not enqueue immediately; the second thread will push both an unsolicited update
            // and the correlated response, then call `poll_updates`.
            Vec::new()
        }));

        let c_req = Arc::clone(&client);
        let req_handle = std::thread::spawn(move || c_req.get_file(77).unwrap());

        // Wait until the request thread has sent and registered its `@extra`.
        let extra = loop {
            let captured = captured_extra.lock().clone();
            if let Some(ex) = captured {
                break ex;
            }
            std::thread::sleep(Duration::from_millis(2));
        };

        // Push an unsolicited update followed by the correlated response.
        mock.push_update(json!({
            "@type": "updateAuthorizationState",
            "authorization_state": { "@type": "authorizationStateReady" }
        }));
        mock.push_update(json!({
            "@type": "file",
            "@client_id": client.client_id(),
            "@extra": extra,
            "id": 77,
            "size": 7700,
            "expected_size": 7700,
            "local": {},
            "remote": { "id": "r77", "unique_id": "u77" }
        }));

        // Even if `poll_updates` drains the queue first, the correlated response is routed to
        // `req_handle` and NEVER leaked into `poll_updates`'s return list.
        let updates = client.poll_updates(0.05).unwrap();
        assert!(
            updates.iter().all(|u| u["@type"] != "file"),
            "correlated response must not leak into unsolicited updates: {updates:?}"
        );

        let file = req_handle.join().unwrap();
        assert_eq!(file.id, 77);
        assert_eq!(file.size, 7700);
        assert_eq!(client.auth_state(), AuthState::Ready);
    }

    #[test]
    fn pending_send_message_waits_for_update_message_send_succeeded() {
        let mock = Arc::new(MockTdJson::new());
        let client = test_client(&mock);
        let chat_id = -100_999_888_i64;

        mock.push_response(
            "sendMessage",
            json!({
                "@type": "message",
                "id": 1_048_576,
                "chat_id": chat_id,
                "date": 1_760_000_000,
                "sending_state": { "@type": "messageSendingStatePending", "sending_id": 0 },
                "content": {
                    "@type": "messageText",
                    "text": { "@type": "formattedText", "text": "manifest" }
                }
            }),
        );
        mock.push_update(json!({
            "@type": "updateMessageSendSucceeded",
            "old_message_id": 1_048_576,
            "message": {
                "@type": "message",
                "id": 9_437_184_000_i64,
                "chat_id": chat_id,
                "date": 1_760_000_001,
                "content": {
                    "@type": "messageText",
                    "text": { "@type": "formattedText", "text": "manifest" }
                }
            }
        }));

        let sent = client.send_text_message(chat_id, "manifest", true).unwrap();
        assert_eq!(sent.id, 9_437_184_000_i64);
    }

    #[test]
    fn send_succeeded_update_is_not_evicted_by_noisy_channel_flood() {
        let mock = Arc::new(MockTdJson::new());
        let client = test_client(&mock);
        let chat_id = -100_999_888_i64;
        let old_id = 2_097_152_i64;

        // Early confirmation arrives BEFORE `await_sent_message_with_progress` registers
        // `pending_sends`, followed by > MAX_BUFFERED_UPDATES unrelated channel updates.
        mock.push_update(json!({
            "@type": "updateMessageSendSucceeded",
            "old_message_id": old_id,
            "message": {
                "@type": "message",
                "id": 9_999_000_000_i64,
                "chat_id": chat_id,
                "date": 1_760_000_002,
                "content": {
                    "@type": "messageText",
                    "text": { "@type": "formattedText", "text": "confirmed" }
                }
            }
        }));
        for i in 0..(MAX_BUFFERED_UPDATES + 200) {
            mock.push_update(json!({
                "@type": "updateNewMessage",
                "message": {
                    "@type": "message",
                    "id": i64::try_from(i).unwrap_or(0),
                    "chat_id": -1_004_318_090_518_i64
                }
            }));
        }

        // Drain all updates via `poll_updates`, which overflows `state.updates` but must preserve
        // the send confirmation in `recent_sends`.
        let _ = client.poll_updates(0.05).unwrap();

        mock.push_response(
            "sendMessage",
            json!({
                "@type": "message",
                "id": old_id,
                "chat_id": chat_id,
                "date": 1_760_000_000,
                "sending_state": { "@type": "messageSendingStatePending", "sending_id": 0 },
                "content": {
                    "@type": "messageText",
                    "text": { "@type": "formattedText", "text": "confirmed" }
                }
            }),
        );

        let sent = client
            .send_text_message(chat_id, "confirmed", true)
            .unwrap();
        assert_eq!(sent.id, 9_999_000_000_i64);
    }

    #[test]
    fn foreign_client_auth_state_updates_do_not_poison_new_client() {
        let mock = Arc::new(MockTdJson::new());
        let client = test_client(&mock);
        let foreign_id = client.client_id() + 99;

        // Simulate stale shutdown events emitted by a previously logged-out TDLib client on the
        // process-wide `td_receive` queue.
        for state_type in [
            "authorizationStateLoggingOut",
            "authorizationStateClosing",
            "authorizationStateClosed",
        ] {
            mock.push_update(json!({
                "@type": "updateAuthorizationState",
                "@client_id": foreign_id,
                "authorization_state": { "@type": state_type }
            }));
        }

        let updates = client.poll_updates(0.05).unwrap();
        assert!(
            updates.is_empty(),
            "updates from another client_id must be ignored: {updates:?}"
        );
        assert_eq!(client.auth_state(), AuthState::WaitTdlibParameters);
        assert!(client.drain_updates().is_empty());
    }

    #[test]
    fn wait_until_closed_drains_shutdown_updates_until_closed() {
        let mock = Arc::new(MockTdJson::new());
        let client = test_client(&mock);

        mock.push_response("logOut", json!({ "@type": "ok" }));
        mock.push_update(json!({
            "@type": "updateAuthorizationState",
            "@client_id": client.client_id(),
            "authorization_state": { "@type": "authorizationStateLoggingOut" }
        }));
        mock.push_update(json!({
            "@type": "updateAuthorizationState",
            "@client_id": client.client_id(),
            "authorization_state": { "@type": "authorizationStateClosing" }
        }));
        mock.push_update(json!({
            "@type": "updateAuthorizationState",
            "@client_id": client.client_id(),
            "authorization_state": { "@type": "authorizationStateClosed" }
        }));

        client.log_out().unwrap();
        assert!(client.wait_until_closed(Duration::from_secs(1)));
        assert_eq!(client.auth_state(), AuthState::Closed);
    }
}
